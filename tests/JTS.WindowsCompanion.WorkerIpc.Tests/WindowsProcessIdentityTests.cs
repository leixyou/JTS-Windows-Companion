using System.Diagnostics;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Principal;
using Xunit;

namespace JTS.WindowsCompanion.WorkerIpc.Tests;

public sealed class WindowsProcessIdentityTests
{
    [Fact]
    public void ReadTokenInt32AndIsUnprivilegedMediumServiceTokenQueryLiveWindowsToken()
    {
        if (!OperatingSystem.IsWindows())
            return;

        VerifyLiveTokenScalarAndServiceQueriesWindows();
    }

    [Fact]
    public async Task VerifiedWindowsProcessAndLeaseAttestLiveUnprivilegedWindowsProcess()
    {
        if (!OperatingSystem.IsWindows())
            return;

        await VerifyLiveProcessIdentityAndLeaseWindowsAsync();
    }

    [SupportedOSPlatform("windows")]
    private static void VerifyLiveTokenScalarAndServiceQueriesWindows()
    {
        using var selfHandle = WindowsIpcNative.OpenProcess(0x00101000, false, (uint)Environment.ProcessId);
        Assert.False(selfHandle.IsInvalid);
        Assert.True(WindowsIpcNative.OpenProcessToken(selfHandle, 8, out var token));
        using (token)
        {
            var elevationType = VerifiedWindowsProcess.ReadTokenInt32(token, 18);
            var elevation = VerifiedWindowsProcess.ReadTokenInt32(token, 20);
            Assert.InRange(elevationType, 1, 3);
            Assert.InRange(elevation, 0, 1);

            // Interactive user tokens do not contain S-1-5-6 (NT AUTHORITY\SERVICE), so this exercises
            // TokenElevationType (18), TokenIntegrityLevel (25), and TokenGroups (2) against real NtQueryInformationToken.
            Assert.False(VerifiedWindowsProcess.IsUnprivilegedMediumServiceToken(token));
        }
    }

    [SupportedOSPlatform("windows")]
    private static async Task VerifyLiveProcessIdentityAndLeaseWindowsAsync()
    {
        using var selfHandle = WindowsIpcNative.OpenProcess(0x00101000, false, (uint)Environment.ProcessId);
        Assert.False(selfHandle.IsInvalid);
        Assert.True(WindowsIpcNative.OpenProcessToken(selfHandle, 8, out var token));
        int currentElevation;
        using (token)
        {
            currentElevation = VerifiedWindowsProcess.ReadTokenInt32(token, 20);
        }

        var expectedSid = WindowsIdentity.GetCurrent().User?.Value;
        Assert.False(string.IsNullOrWhiteSpace(expectedSid));

        if (currentElevation != 0)
        {
            // Under an elevated interactive runner, ReadAccount must reject via IsUnprivilegedMediumServiceToken (not ERROR_BAD_LENGTH).
            Assert.Throws<WorkerIpcException>(() => new VerifiedWindowsProcess((uint)Environment.ProcessId, 0));
            foreach (var explorer in Process.GetProcessesByName("explorer"))
            {
                using (explorer)
                {
                    try
                    {
                        using var verifiedExplorer = new VerifiedWindowsProcess((uint)explorer.Id, 0);
                        Assert.Equal((uint)explorer.Id, verifiedExplorer.Identity.ProcessId);
                        Assert.Equal(64, verifiedExplorer.Identity.ImageSha256.Length);
                        return;
                    }
                    catch (WorkerIpcException)
                    {
                    }
                }
            }
            return;
        }

        using var self = new VerifiedWindowsProcess((uint)Environment.ProcessId, 0);
        Assert.Equal((uint)Environment.ProcessId, self.Identity.ProcessId);
        Assert.True(self.Identity.StartedFileTime > 0);
        Assert.Equal(expectedSid, self.Identity.AccountSid);
        Assert.Equal(Path.GetFullPath(Environment.ProcessPath!), Path.GetFullPath(self.Identity.ImagePath), StringComparer.OrdinalIgnoreCase);
        Assert.Equal(64, self.Identity.ImageSha256.Length);

        using var reattested = new VerifiedWindowsProcess((uint)Environment.ProcessId, 0, self.Identity);
        Assert.Equal(self.Identity, reattested.Identity);

        Assert.Throws<WorkerIpcException>(() =>
            new VerifiedWindowsProcess((uint)Environment.ProcessId, 0, self.Identity with { StartedFileTime = self.Identity.StartedFileTime + 1 }));
        Assert.Throws<WorkerIpcException>(() =>
            new VerifiedWindowsProcess((uint)Environment.ProcessId, 0, self.Identity with { ImageSha256 = new string('0', 64) }));

        var cmdPath = Path.Combine(Environment.SystemDirectory, "cmd.exe");
        string cmdSha256;
        using (var cmdStream = new FileStream(cmdPath, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            cmdSha256 = Convert.ToHexString(SHA256.HashData(cmdStream)).ToLowerInvariant();
        }

        var startedNotBefore = DateTime.UtcNow.AddMilliseconds(-100).ToFileTimeUtc();
        using var child = Process.Start(new ProcessStartInfo
        {
            FileName = cmdPath,
            Arguments = "/c ping -n 30 127.0.0.1 >nul",
            UseShellExecute = false,
            CreateNoWindow = true,
        })!;
        Assert.NotNull(child);
        try
        {
            using var lease = WindowsWorkerProcessLease.AttachNewServiceProcess(
                (uint)child.Id,
                startedNotBefore,
                expectedSid!,
                cmdPath,
                cmdSha256);
            Assert.Equal((uint)child.Id, lease.Worker.Identity.ProcessId);
            Assert.Equal(expectedSid, lease.Worker.Identity.AccountSid);
            await lease.StopAndConfirmAsync();
            Assert.True(child.WaitForExit(3000));
        }
        finally
        {
            if (!child.HasExited)
                child.Kill(entireProcessTree: true);
        }
    }
}
