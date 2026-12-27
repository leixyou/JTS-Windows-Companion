using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;
using JTS.WindowsCompanion.Security;
using JTS.WindowsCompanion.Updates;

namespace JTS.WindowsCompanion.DesktopService;

internal interface IDetachedSelfUpdateLauncher
{
    void LaunchApplyUpdate(string stagingDirectory, string signedManifestEnvelopePath, string programDirectory);
}

/// <summary>
/// Copies the currently verified DesktopService runner + adjacent native DLLs + release manifest into a
/// protected .update\runner-&lt;guid&gt; directory and launches it detached (outside any Job Object) as LocalSystem
/// so stopping JTSCompanionDesktop25 neither kills the updater nor holds image locks on Program Files.
/// </summary>
[SupportedOSPlatform("windows")]
internal sealed class Win32DetachedSelfUpdateLauncher : IDetachedSelfUpdateLauncher
{
    private const uint CreateBreakawayFromJob = 0x01000000u;
    private const uint CreateNoWindow = 0x08000000u;
    private const uint DetachedProcess = 0x00000008u;

    private readonly string _updateRootDirectory;

    public Win32DetachedSelfUpdateLauncher(string updateRootDirectory)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(updateRootDirectory);
        _updateRootDirectory = Path.GetFullPath(updateRootDirectory);
    }

    public void LaunchApplyUpdate(string stagingDirectory, string signedManifestEnvelopePath, string programDirectory)
    {
        Win32TokenHelpers.RequireLocalSystemServiceIdentity(requireSessionZero: true);

        var fullProgram = Path.GetFullPath(programDirectory);
        var fullStaging = Path.GetFullPath(stagingDirectory);
        var fullManifest = Path.GetFullPath(signedManifestEnvelopePath);

        Win32SelfUpdateServiceController.EnsureProtectedDirectory(_updateRootDirectory);
        var runnerDir = Path.Combine(_updateRootDirectory, $"runner-{Guid.NewGuid():N}");
        Win32SelfUpdateServiceController.EnsureProtectedDirectory(runnerDir);

        try
        {
            var desktopExeName = "JTS.WindowsCompanion.DesktopService.exe";
            CopyRunnerFile(Path.Combine(fullProgram, desktopExeName), Path.Combine(runnerDir, desktopExeName));
            CopyRunnerFile(Path.Combine(fullProgram, ReleaseManifestTrust.ManifestFileName), Path.Combine(runnerDir, ReleaseManifestTrust.ManifestFileName));

            foreach (var dllPath in Directory.EnumerateFiles(fullProgram, "*.dll"))
            {
                var dllName = Path.GetFileName(dllPath);
                if (!string.IsNullOrEmpty(dllName))
                    CopyRunnerFile(dllPath, Path.Combine(runnerDir, dllName));
            }

            var runnerExe = Path.Combine(runnerDir, desktopExeName);
            var commandLine = $"\"{runnerExe}\" --apply-update --staging \"{fullStaging}\" --manifest \"{fullManifest}\" --program-dir \"{fullProgram}\"";
            SpawnDetached(runnerExe, commandLine, runnerDir);
        }
        catch (Exception ex) when (ex is not SelfUpdateException)
        {
            try { Directory.Delete(runnerDir, recursive: true); } catch { }
            throw new SelfUpdateException(SelfUpdateErrorCodes.LaunchFailed, "Failed to launch detached self-update runner.", ex);
        }
    }

    private static void CopyRunnerFile(string source, string destination)
    {
        using (var input = new FileStream(source, FileMode.Open, FileAccess.Read, FileShare.Read))
        using (var output = new FileStream(destination, FileMode.CreateNew, FileAccess.Write, FileShare.None, 128 * 1024, FileOptions.WriteThrough))
        {
            input.CopyTo(output);
            output.Flush(flushToDisk: true);
        }
        Win32SelfUpdateServiceController.ApplyProtectedFileAcl(destination);
    }

    private static void SpawnDetached(string applicationPath, string commandLine, string workingDirectory)
    {
        var si = new StartupInfoW { Cb = Marshal.SizeOf<StartupInfoW>() };
        var cmd = new StringBuilder(commandLine);

        // Try with CREATE_BREAKAWAY_FROM_JOB first; if the service itself is not inside a job that allows breakaway,
        // fall back cleanly to CREATE_NO_WINDOW | DETACHED_PROCESS (Windows services run outside DesktopService's own child job).
        var flags = CreateBreakawayFromJob | CreateNoWindow | DetachedProcess;
        if (!CreateProcessW(applicationPath, cmd, IntPtr.Zero, IntPtr.Zero, bInheritHandles: false, flags, IntPtr.Zero, workingDirectory, ref si, out var pi))
        {
            var err = Marshal.GetLastWin32Error();
            if (err == 5) // ERROR_ACCESS_DENIED when job does not permit breakaway
            {
                cmd = new StringBuilder(commandLine);
                if (!CreateProcessW(applicationPath, cmd, IntPtr.Zero, IntPtr.Zero, bInheritHandles: false, CreateNoWindow | DetachedProcess, IntPtr.Zero, workingDirectory, ref si, out pi))
                {
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "CreateProcessW(--apply-update) failed.");
                }
            }
            else
            {
                throw new Win32Exception(err, "CreateProcessW(--apply-update) failed.");
            }
        }

        _ = CloseHandle(pi.ThreadHandle);
        _ = CloseHandle(pi.ProcessHandle);
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct StartupInfoW
    {
        public int Cb;
        public string? Reserved;
        public string? Desktop;
        public string? Title;
        public int X;
        public int Y;
        public int XSize;
        public int YSize;
        public int XCountChars;
        public int YCountChars;
        public int FillAttribute;
        public uint Flags;
        public short ShowWindow;
        public short CbReserved2;
        public IntPtr LpReserved2;
        public IntPtr StdInput;
        public IntPtr StdOutput;
        public IntPtr StdError;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ProcessInformation
    {
        public IntPtr ProcessHandle;
        public IntPtr ThreadHandle;
        public uint ProcessId;
        public uint ThreadId;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CreateProcessW(
        string? lpApplicationName,
        StringBuilder lpCommandLine,
        IntPtr lpProcessAttributes,
        IntPtr lpThreadAttributes,
        [MarshalAs(UnmanagedType.Bool)] bool bInheritHandles,
        uint dwCreationFlags,
        IntPtr lpEnvironment,
        string? lpCurrentDirectory,
        ref StartupInfoW lpStartupInfo,
        out ProcessInformation lpProcessInformation);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(IntPtr handle);
}
