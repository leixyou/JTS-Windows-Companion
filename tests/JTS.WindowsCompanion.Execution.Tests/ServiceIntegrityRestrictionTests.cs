using Xunit;

namespace JTS.WindowsCompanion.Execution.Tests;

public sealed class ServiceIntegrityRestrictionTests
{
    private const string Sid = ExecutionContractTests.WorkerSid;
    private static WorkerTokenFacts Good(int integrity = 8192)
        => new(Sid, false, integrity, ["S-1-5-32-545", "S-1-5-6"], ["SeChangeNotifyPrivilege"]);

    [Theory]
    [InlineData(12288)]
    [InlineData(16384)]
    public void LowersOnlyValidatedServiceIntegrityAndRereadsBeforeReturning(int initialIntegrity)
    {
        var facts = Good(initialIntegrity); var operations = new List<string>();
        ServiceIntegrityRestriction.Apply(Sid, () => { operations.Add("read"); return facts; }, () =>
        { operations.Add("lower"); facts = facts with { IntegrityRid = 8192 }; });
        Assert.Equal(new[] { "read", "lower", "read" }, operations);
        WorkerAccountPolicy.Validate(Sid, facts);
    }
    [Fact]
    public void MediumIsVerifiedWithoutWritingToken()
    {
        var reads = 0;
        ServiceIntegrityRestriction.Apply(Sid, () => { reads++; return Good(); }, () => Assert.Fail("must not rewrite medium token"));
        Assert.Equal(2, reads);
    }
    [Theory]
    [InlineData(0)]
    [InlineData(4096)]
    [InlineData(8191)]
    [InlineData(8193)]
    [InlineData(8448)]
    [InlineData(12289)]
    [InlineData(20480)]
    public void UnexpectedOrLowerIntegrityNeverCausesTokenWrite(int integrity)
        => AssertRejectedBeforeWrite(Good(integrity));

    [Fact]
    public void EveryExistingSecurityCheckPrecedesIntegrityWrite()
    {
        foreach (var facts in new[]
        {
            Good(16384) with { UserSid = "S-1-5-21-123-456-789-1002" },
            Good(16384) with { UserSid = "S-1-5-18" },
            Good(16384) with { Elevated = true },
            Good(16384) with { Groups = ["S-1-5-32-544"] },
            Good(16384) with { Groups = ["S-1-5-32-547"] },
            Good(16384) with { Groups = ["S-1-5-32-548"] },
            Good(16384) with { Groups = ["S-1-5-32-549"] },
            Good(16384) with { Groups = ["S-1-5-32-550"] },
            Good(16384) with { Groups = ["S-1-5-32-551"] },
            Good(16384) with { Privileges = ["SeImpersonatePrivilege"] },
            Good(16384) with { Privileges = ["SeCreateGlobalPrivilege"] },
            Good(16384) with { Privileges = ["SeDebugPrivilege"] },
            Good(16384) with { Privileges = ["SeAssignPrimaryTokenPrivilege"] },
        }) AssertRejectedBeforeWrite(facts);
    }
    [Theory]
    [InlineData("S-1-5-18")]
    [InlineData("S-1-5-21-123-456-789-500")]
    [InlineData("S-1-5-21-123-456-789-01001")]
    public void InvalidConfiguredAccountNeverCausesWrite(string sid)
    {
        var writes = 0;
        Assert.Throws<ArgumentException>(() => ServiceIntegrityRestriction.Apply(sid, () => Good(16384), () => writes++));
        Assert.Equal(0, writes);
    }
    [Fact]
    public void NativeWriteFailureDoesNotClaimSuccessfulReduction()
    {
        var reads = 0;
        Assert.Throws<IOException>(() => ServiceIntegrityRestriction.Apply(Sid,
            () => { reads++; return Good(16384); }, () => throw new IOException("write refused")));
        Assert.Equal(1, reads);
    }
    [Theory]
    [InlineData(16384)]
    [InlineData(12288)]
    [InlineData(4096)]
    public void NativeSuccessWithoutExactMediumReadbackFails(int observed)
    {
        var reads = 0;
        Assert.Throws<InvalidOperationException>(() => ServiceIntegrityRestriction.Apply(Sid,
            () => ++reads == 1 ? Good(16384) : Good(observed), () => { }));
        Assert.Equal(2, reads);
    }
    [Fact]
    public void PostWriteRechecksIdentityElevationGroupsAndPrivileges()
    {
        foreach (var after in new[]
        {
            Good() with { UserSid = "S-1-5-21-123-456-789-1002" }, Good() with { Elevated = true },
            Good() with { Groups = ["S-1-5-32-544"] }, Good() with { Privileges = ["SeImpersonatePrivilege"] },
        })
        {
            var reads = 0;
            Assert.Throws<InvalidOperationException>(() => ServiceIntegrityRestriction.Apply(Sid,
                () => ++reads == 1 ? Good(16384) : after, () => { }));
        }
    }
    [Fact]
    public void OrdinaryWorkerValidatorStillRejectsHighAndSystemIntegrity()
    {
        Assert.Throws<InvalidOperationException>(() => WorkerAccountPolicy.Validate(Sid, Good(12288)));
        Assert.Throws<InvalidOperationException>(() => WorkerAccountPolicy.Validate(Sid, Good(16384)));
    }
    [Theory]
    [InlineData(16384)]
    [InlineData(12288)]
    [InlineData(8192)]
    public void UnprivilegedDefaultElevationServiceTokenIsNotTreatedAsAdminElevated(int integrity)
    {
        if (!OperatingSystem.IsWindows()) return;
        Assert.False(EvaluateEffectiveTokenElevatedWindows(true, 1, integrity, ["S-1-5-32-545", "S-1-5-6"]));
        Assert.True(EvaluateEffectiveTokenElevatedWindows(true, 2, integrity, ["S-1-5-32-545", "S-1-5-6"]));
        Assert.True(EvaluateEffectiveTokenElevatedWindows(true, 1, integrity, ["S-1-5-32-545"]));
        Assert.True(EvaluateEffectiveTokenElevatedWindows(true, 1, integrity, ["S-1-5-6", "S-1-5-32-544"]));
    }
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static bool EvaluateEffectiveTokenElevatedWindows(bool elevated, int elevationType, int integrity, string[] groups)
        => WindowsWorkerToken.IsEffectiveTokenElevated(elevated, elevationType, integrity, groups);
    [Fact]
    public async Task ProcessAndTokenObjectMandatoryLabelRelabel_PreservesSelfWriteDacAndSupervisionAfterTokenIntegrityLowering()
    {
        if (!OperatingSystem.IsWindowsVersionAtLeast(10) || !Environment.Is64BitProcess)
            return;

        var psExe = Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe");
        if (!File.Exists(psExe))
            return;

        // Spawn an isolated child process that relabels its EPROCESS and TOKEN mandatory labels to Low (S:(ML;;NWNR;;;LW)),
        // lowers its primary token integrity to Low (S-1-16-4096), and proves OpenProcess(WRITE_DAC), OpenProcess(SUPERVISE),
        // and OpenProcessToken(WRITE_DAC | TOKEN_QUERY) all succeed post-reduction (mirroring System -> Medium in SCM services).
        const string probeScript = """
            $cs = @'
            using System;
            using System.ComponentModel;
            using System.Runtime.InteropServices;
            using System.Security.Principal;
            using Microsoft.Win32.SafeHandles;
            public static class MicRelabelCheck {
                [StructLayout(LayoutKind.Sequential)] public struct MandatoryLabel { public IntPtr Sid; public uint Attributes; }
                [DllImport("kernel32.dll")] public static extern IntPtr GetCurrentProcess();
                [DllImport("kernel32.dll")] public static extern uint GetCurrentProcessId();
                [DllImport("kernel32.dll", SetLastError = true)] public static extern SafeFileHandle OpenProcess(uint access, bool inherit, uint pid);
                [DllImport("kernel32.dll")] public static extern IntPtr LocalFree(IntPtr p);
                [DllImport("advapi32.dll", SetLastError = true)] public static extern bool OpenProcessToken(IntPtr proc, uint access, out SafeFileHandle tok);
                [DllImport("advapi32.dll", SetLastError = true)] public static extern bool SetTokenInformation(SafeFileHandle tok, int cls, IntPtr info, int len);
                [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] public static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(string sddl, uint rev, out IntPtr sd, out uint size);
                [DllImport("advapi32.dll", SetLastError = true)] public static extern bool GetSecurityDescriptorSacl(IntPtr sd, out bool present, out IntPtr sacl, out bool defaulted);
                [DllImport("advapi32.dll")] public static extern uint SetSecurityInfo(SafeHandle h, int type, uint info, IntPtr owner, IntPtr grp, IntPtr dacl, IntPtr sacl);

                public static void Verify() {
                    IntPtr sd; uint sz;
                    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW("S:(ML;;NWNR;;;LW)", 1, out sd, out sz))
                        throw new Win32Exception(Marshal.GetLastWin32Error());
                    try {
                        bool present, defaulted; IntPtr sacl;
                        if (!GetSecurityDescriptorSacl(sd, out present, out sacl, out defaulted) || !present || sacl == IntPtr.Zero)
                            throw new InvalidOperationException("Missing SACL");
                        using (SafeFileHandle procOwner = OpenProcess(0x00080000, false, GetCurrentProcessId())) {
                            if (procOwner.IsInvalid || SetSecurityInfo(procOwner, 6, 0x10, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, sacl) != 0)
                                throw new InvalidOperationException("Process relabel failed");
                        }
                        SafeFileHandle tokOwner;
                        if (!OpenProcessToken(GetCurrentProcess(), 0x00080008, out tokOwner))
                            throw new Win32Exception(Marshal.GetLastWin32Error());
                        using (tokOwner) {
                            if (SetSecurityInfo(tokOwner, 6, 0x10, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, sacl) != 0)
                                throw new InvalidOperationException("Token relabel failed");
                        }
                    } finally { LocalFree(sd); }

                    SafeFileHandle tok;
                    if (!OpenProcessToken(GetCurrentProcess(), 0x0088, out tok))
                        throw new Win32Exception(Marshal.GetLastWin32Error());
                    using (tok) {
                        SecurityIdentifier lowSid = new SecurityIdentifier("S-1-16-4096");
                        byte[] bytes = new byte[lowSid.BinaryLength]; lowSid.GetBinaryForm(bytes, 0);
                        int hdr = Marshal.SizeOf(typeof(MandatoryLabel));
                        IntPtr buf = Marshal.AllocHGlobal(hdr + bytes.Length);
                        try {
                            MandatoryLabel lbl = new MandatoryLabel(); lbl.Sid = IntPtr.Add(buf, hdr); lbl.Attributes = 0x20;
                            Marshal.StructureToPtr(lbl, buf, false); Marshal.Copy(bytes, 0, lbl.Sid, bytes.Length);
                            if (!SetTokenInformation(tok, 25, buf, hdr + bytes.Length))
                                throw new Win32Exception(Marshal.GetLastWin32Error());
                        } finally { Marshal.FreeHGlobal(buf); }
                    }

                    using (SafeFileHandle pWriteDac = OpenProcess(0x00061000, false, GetCurrentProcessId())) {
                        if (pWriteDac.IsInvalid) throw new InvalidOperationException("OpenProcess(WRITE_DAC) failed after lowering");
                    }
                    using (SafeFileHandle pSupervise = OpenProcess(0x00101101, false, GetCurrentProcessId())) {
                        if (pSupervise.IsInvalid) throw new InvalidOperationException("OpenProcess(SUPERVISE) failed after lowering");
                    }
                    SafeFileHandle tokWriteDac;
                    if (!OpenProcessToken(GetCurrentProcess(), 0x00060008, out tokWriteDac))
                        throw new InvalidOperationException("OpenProcessToken(WRITE_DAC) failed after lowering");
                    tokWriteDac.Dispose();
                    Console.Write("MIC_RELABEL_OK");
                }
            }
            '@
            Add-Type -TypeDefinition $cs
            [MicRelabelCheck]::Verify()
            """;

        var encoded = Convert.ToBase64String(System.Text.Encoding.Unicode.GetBytes(probeScript));
        var psi = new System.Diagnostics.ProcessStartInfo(psExe, $"-NoLogo -NoProfile -NonInteractive -EncodedCommand {encoded}")
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        using var child = System.Diagnostics.Process.Start(psi)!;
        var stdout = await child.StandardOutput.ReadToEndAsync();
        var stderr = await child.StandardError.ReadToEndAsync();
        await child.WaitForExitAsync();
        Assert.True(child.ExitCode == 0, $"MIC relabel child failed (exit={child.ExitCode}): {stderr}");
        Assert.Contains("MIC_RELABEL_OK", stdout, StringComparison.Ordinal);
    }

    [NonWindowsServiceFact]
    public void PublicServiceEntryHasNoNonWindowsFallback()
    {
        Assert.Throws<PlatformNotSupportedException>(() => WindowsStandardAccount.RestrictServiceCurrent(Sid));
    }
    private static void AssertRejectedBeforeWrite(WorkerTokenFacts facts)
    {
        var writes = 0;
        Assert.Throws<InvalidOperationException>(() => ServiceIntegrityRestriction.Apply(Sid, () => facts, () => writes++));
        Assert.Equal(0, writes);
    }
}

internal sealed class NonWindowsServiceFactAttribute : FactAttribute
{
    public NonWindowsServiceFactAttribute()
    {
        if (OperatingSystem.IsWindows()) Skip = "Non-Windows refusal contract; native service startup requires separate acceptance.";
    }
}
