using System.Diagnostics;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;
using Microsoft.Win32.SafeHandles;
using JTS.WindowsCompanion.Runtime;

namespace JTS.WindowsCompanion.Execution;

[SupportedOSPlatform("windows")]
internal sealed class WindowsWorkerPlatform(string expectedSid) : IWorkerExecutionPlatform
{
    public IWorkerProcess Start(string workingDirectory)
    {
        if (!OperatingSystem.IsWindowsVersionAtLeast(10) || !Environment.Is64BitProcess) throw new PlatformNotSupportedException();
        WindowsWorkerToken.Verify(WindowsNative.GetCurrentProcess(), expectedSid);
        var commonData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        workingDirectory = WorkerWorkingDirectory.Resolve(workingDirectory, commonData);
        if (!PowerShellRequest.IsLocalDirectory(workingDirectory) || !Directory.Exists(workingDirectory))
            throw new InvalidOperationException("WORKER_DIRECTORY_REJECTED");
        var system = Environment.SystemDirectory;
        var windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        var application = Path.Combine(system, "WindowsPowerShell", "v1.0", "powershell.exe");
        if (!File.Exists(application)) throw new InvalidOperationException("WORKER_POWERSHELL_UNAVAILABLE");
        var (profileDirectory, localAppDataDirectory) = WorkerExecutionDirectories.Resolve(
            Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            windows,
            commonData);
        var environment = PowerShellLaunchPlan.EnvironmentBlock(system, windows, profileDirectory, localAppDataDirectory);
        var process = new WindowsWorkerProcess();
        try
        {
            process.Create(application, environment, workingDirectory, expectedSid);
            return process;
        }
        catch
        {
            try { process.TerminateAndDrainAsync().GetAwaiter().GetResult(); }
            finally { process.Dispose(); }
            throw;
        }
    }
}

internal static class WorkerExecutionDirectories
{
    internal static (string ProfileDirectory, string LocalAppDataDirectory) Resolve(
        string? userProfile,
        string? localAppData,
        string windowsDirectory,
        string commonData)
    {
        if (TryPrepareCandidate(userProfile, localAppData, windowsDirectory, allowCreateProfileRoot: false, out var resolved))
            return resolved;

        if (PowerShellRequest.IsLocalDirectory(commonData))
        {
            var dedicatedWorkerProfile = Path.Combine(commonData, "JTS Terminal", "Companion25", "worker-profile");
            if (Directory.Exists(dedicatedWorkerProfile)
                && TryPrepareCandidate(
                    dedicatedWorkerProfile,
                    Path.Combine(dedicatedWorkerProfile, "AppData", "Local"),
                    windowsDirectory,
                    allowCreateProfileRoot: false,
                    out resolved))
            {
                return resolved;
            }

            var sharedRoot = Path.Combine(commonData, "JTS Terminal", "Companion25", "shared");
            if (Directory.Exists(sharedRoot))
            {
                var fallbackProfile = Path.Combine(sharedRoot, ".worker-profile");
                if (TryPrepareCandidate(
                    fallbackProfile,
                    Path.Combine(fallbackProfile, "AppData", "Local"),
                    windowsDirectory,
                    allowCreateProfileRoot: true,
                    out resolved))
                {
                    return resolved;
                }
            }
        }

        throw new InvalidOperationException("WORKER_ENVIRONMENT_INVALID");
    }

    private static bool TryPrepareCandidate(
        string? profile,
        string? localData,
        string windowsDirectory,
        bool allowCreateProfileRoot,
        out (string ProfileDirectory, string LocalAppDataDirectory) resolved)
    {
        resolved = default;
        if (!PowerShellRequest.IsLocalDirectory(profile) || !PowerShellRequest.IsLocalDirectory(localData))
            return false;

        var fullProfile = Path.GetFullPath(profile!).TrimEnd('\\');
        var fullLocalData = Path.GetFullPath(localData!).TrimEnd('\\');
        if (!string.IsNullOrWhiteSpace(windowsDirectory))
        {
            var fullWindows = Path.GetFullPath(windowsDirectory).TrimEnd('\\') + '\\';
            // Never treat C:\Windows\system32\config\systemprofile or C:\Windows\ServiceProfiles as a dedicated worker profile.
            if (fullProfile.StartsWith(fullWindows, StringComparison.OrdinalIgnoreCase)
                || fullLocalData.StartsWith(fullWindows, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }
        }

        var roamingData = Path.Combine(fullProfile, "AppData", "Roaming");
        var tempDirectory = Path.Combine(fullLocalData, "Temp");
        if (!PowerShellRequest.IsLocalDirectory(roamingData) || !PowerShellRequest.IsLocalDirectory(tempDirectory))
            return false;

        try
        {
            if (!allowCreateProfileRoot && !Directory.Exists(fullProfile))
                return false;

            RejectReparseAncestors(fullProfile);
            if (allowCreateProfileRoot && !Directory.Exists(fullProfile))
                Directory.CreateDirectory(fullProfile);

            Directory.CreateDirectory(roamingData);
            Directory.CreateDirectory(fullLocalData);
            Directory.CreateDirectory(tempDirectory);
            RejectReparseAncestors(roamingData);
            RejectReparseAncestors(tempDirectory);

            var probePath = Path.Combine(tempDirectory, $".jts-probe-{Guid.NewGuid():N}.tmp");
            using (new FileStream(probePath, FileMode.CreateNew, FileAccess.Write, FileShare.None, 16, FileOptions.DeleteOnClose))
            {
            }

            resolved = (fullProfile, fullLocalData);
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException)
        {
            return false;
        }
    }

    private static void RejectReparseAncestors(string path)
    {
        for (string? current = path; !string.IsNullOrEmpty(current); current = Path.GetDirectoryName(current))
        {
            if (Directory.Exists(current) && (File.GetAttributes(current) & FileAttributes.ReparsePoint) != 0)
                throw new InvalidOperationException("WORKER_ENVIRONMENT_INVALID");
        }
    }
}

[SupportedOSPlatform("windows")]
internal sealed class WindowsWorkerProcess : IWorkerProcess
{
    private readonly SafeFileHandle _job = WindowsNative.CreateJobObject(IntPtr.Zero, IntPtr.Zero);
    private SafeFileHandle? _process, _thread;
    private WindowsWorkerPipe? _input, _output, _error;
    private bool _drained, _resumed;
    public Stream Input => _input!.Parent;
    public Stream Output => _output!.Parent;
    public Stream Error => _error!.Parent;

    internal void Create(string application, string environment, string directory, string expectedSid)
    {
        WindowsNative.Require(!_job.IsInvalid);
        var limits = new WindowsNative.ExtendedLimit { Basic = new WindowsNative.BasicLimit { Flags = 0x2000 } };
        WindowsNative.Require(WindowsNative.SetInformationJobObject(_job, 9, ref limits, (uint)Marshal.SizeOf<WindowsNative.ExtendedLimit>()));
        _input = new WindowsWorkerPipe(PipeDirection.Out);
        _output = new WindowsWorkerPipe(PipeDirection.In);
        _error = new WindowsWorkerPipe(PipeDirection.In);
        var input = _input.Child.SafePipeHandle.DangerousGetHandle();
        var output = _output.Child.SafePipeHandle.DangerousGetHandle();
        var error = _error.Child.SafePipeHandle.DangerousGetHandle();
        using var attributes = new WindowsStartupAttributes(_job.DangerousGetHandle(), input, output, error);
        var startup = new WindowsNative.StartupInfoEx
        {
            Info = new WindowsNative.StartupInfo
            {
                Size = (uint)Marshal.SizeOf<WindowsNative.StartupInfoEx>(), Flags = 0x100,
                Input = input, Output = output, Error = error,
            },
            Attributes = attributes.Pointer,
        };
        var environmentPointer = Marshal.StringToHGlobalUni(environment);
        try
        {
            WindowsNative.Require(WindowsNative.CreateProcess(application,
                new StringBuilder('"' + application + "\" " + PowerShellLaunchPlan.Arguments),
                IntPtr.Zero, IntPtr.Zero, true, 0x00000004 | 0x00000400 | 0x00080000 | 0x08000000,
                environmentPointer, directory, ref startup, out var info));
            _process = new SafeFileHandle(info.Process, true); _thread = new SafeFileHandle(info.Thread, true);
        }
        finally
        {
            Marshal.FreeHGlobal(environmentPointer);
            // Only the child's inherited copies remain. EOF now reflects the actual process tree.
            _input.Child.Dispose(); _output.Child.Dispose(); _error.Child.Dispose();
        }
        WindowsWorkerToken.Verify(_process.DangerousGetHandle(), expectedSid);
    }
    public void Resume()
    {
        if (_resumed || _drained || _thread is null) throw new InvalidOperationException("WORKER_STATE_INVALID");
        if (WindowsNative.ResumeThread(_thread) != 1) throw new InvalidOperationException("WORKER_RESUME_FAILED");
        _resumed = true;
    }
    public async Task<uint> WaitForExitAsync(CancellationToken cancellationToken)
    {
        if (_process is null) throw new InvalidOperationException("WORKER_STATE_INVALID");
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var wait = WindowsNative.WaitForSingleObject(_process, 0);
            if (wait == 0) break;
            WindowsNative.Require(wait == 258);
            await Task.Delay(25, cancellationToken).ConfigureAwait(false);
        }
        WindowsNative.Require(WindowsNative.GetExitCodeProcess(_process, out var code));
        return code;
    }
    public async Task TerminateAndDrainAsync()
    {
        if (_drained) return;
        if (_process is null) { _drained = true; return; }
        try
        {
            WindowsNative.Require(WindowsNative.TerminateJobObject(_job, 1));
            var timeout = Stopwatch.StartNew();
            while (true)
            {
                WindowsNative.Require(WindowsNative.QueryInformationJobObject(_job, 1, out var accounting,
                    (uint)Marshal.SizeOf<WindowsNative.JobAccounting>(), IntPtr.Zero));
                if (accounting.ActiveProcesses == 0) { _drained = true; return; }
                if (timeout.Elapsed >= TimeSpan.FromSeconds(3)) throw new JobExecutionStateUnknownException();
                await Task.Delay(25).ConfigureAwait(false);
            }
        }
        catch (Exception) { throw new JobExecutionStateUnknownException(); }
    }
    public void Dispose()
    {
        // Last-resort kernel kill remains in place even when explicit drain could not be attested.
        _job.Dispose(); _thread?.Dispose(); _process?.Dispose();
        _input?.Dispose(); _output?.Dispose(); _error?.Dispose();
    }
}
