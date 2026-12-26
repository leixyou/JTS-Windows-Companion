using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace JTS.WindowsCompanion.UnattendedInstallation;

[SupportedOSPlatform("windows")]
internal sealed class ProvisioningProcess : IDisposable
{
    // CREATE_SUSPENDED (0x4) | CREATE_UNICODE_ENVIRONMENT (0x400) | CREATE_NO_WINDOW (0x08000000).
    // Never pass EXTENDED_STARTUPINFO_PRESENT (0x00080000): advapi32!CreateProcessWithTokenW rejects 0x8000B with ERROR_INVALID_PARAMETER (87).
    internal const uint CreationFlags = 0x4 | 0x400 | 0x08000000;

    private readonly SafeFileHandle _job = ProvisioningNative.CreateJobObject(IntPtr.Zero, IntPtr.Zero);
    private SafeFileHandle? _process, _thread;
    private bool _contained;

    internal void Start(SafeAccessTokenHandle token, string sid, string executable,
        string command, string environment, string desktop)
    {
        ProvisioningNative.Require(!_job.IsInvalid);
        var limits = new ProvisioningNative.ExtendedLimit
        { Basic = new ProvisioningNative.BasicLimit { Flags = 0x2000 } }; // KILL_ON_JOB_CLOSE; no breakaway.
        ProvisioningNative.Require(ProvisioningNative.SetInformationJobObject(_job, 9, ref limits,
            (uint)Marshal.SizeOf<ProvisioningNative.ExtendedLimit>()));
        var desktopPointer = Marshal.StringToHGlobalUni(desktop);
        var environmentPointer = Marshal.StringToHGlobalUni(environment);
        try
        {
            var startup = new ProvisioningNative.StartupInfo
            {
                Size = (uint)Marshal.SizeOf<ProvisioningNative.StartupInfo>(),
                Desktop = desktopPointer,
            };
            // No LOGON_NETCREDENTIALS_ONLY, automatic profile unload, inherited handles or ambient cwd/env.
            // Create suspended, assign to the kill-on-close job before the primary thread executes any code,
            // verify containment and restricted token identity, then resume.
            var info = ProvisioningPrivileges.Run(() =>
            {
                ProvisioningNative.Require(ProvisioningNative.CreateProcessWithToken(token, 0, executable,
                    new StringBuilder(command), CreationFlags,
                    environmentPointer, Path.GetDirectoryName(executable)!, ref startup, out var created),
                    "PROVISION_PROCESS_CREATE_FAILED");
                return created;
            }, "SeImpersonatePrivilege");
            _process = new SafeFileHandle(info.Process, true); _thread = new SafeFileHandle(info.Thread, true);
            ProvisioningNative.Require(ProvisioningNative.AssignProcessToJobObject(_job, _process),
                "PROVISION_PROCESS_CONTAINMENT_FAILED");
            ProvisioningNative.Require(ProvisioningNative.IsProcessInJob(_process, _job, out _contained)
                && _contained, "PROVISION_PROCESS_CONTAINMENT_FAILED");
            ProvisioningToken.VerifyProcess(_process, sid);
            ProvisioningNative.Require(ProvisioningNative.ResumeThread(_thread) == 1, "PROVISION_PROCESS_RESUME_FAILED");
        }
        finally { Marshal.FreeHGlobal(environmentPointer); Marshal.FreeHGlobal(desktopPointer); }
    }

    internal async Task WaitAsync(CancellationToken cancellationToken)
    {
        if (_process is null) throw new UnattendedInstallationException("PROVISION_PROCESS_NOT_STARTED");
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var result = ProvisioningNative.WaitForSingleObject(_process, 0);
            if (result == 0) break;
            ProvisioningNative.Require(result == 258);
            await Task.Delay(25, cancellationToken).ConfigureAwait(false);
        }
        ProvisioningNative.Require(ProvisioningNative.GetExitCodeProcess(_process, out var code));
        if (code != 0) throw new UnattendedInstallationException("PROVISION_PROCESS_FAILED");
        // The initializer is not an execution agent and is not allowed to leave detached children behind.
        if (ActiveCount() != 0) throw new UnattendedInstallationException("PROVISION_UNEXPECTED_CHILD_PROCESS");
    }

    internal async Task DrainAsync()
    {
        if (_process is null) return;
        try
        {
            if (!_contained)
            {
                // The initial thread has never been resumed if atomic containment verification failed.
                // Terminate that exact suspended process directly; it cannot have created descendants.
                ProvisioningNative.Require(ProvisioningNative.TerminateProcess(_process, 1));
                var unassigned = Stopwatch.StartNew();
                while (unassigned.Elapsed < ProvisioningLaunchPlan.DrainLimit)
                {
                    if (ProvisioningNative.WaitForSingleObject(_process, 0) == 0) return;
                    await Task.Delay(25).ConfigureAwait(false);
                }
                throw new UnattendedInstallationException("PROVISION_PROCESS_STOP_UNCONFIRMED");
            }
            if (ActiveCount() != 0)
                ProvisioningNative.Require(ProvisioningNative.TerminateJobObject(_job, 1));
            var elapsed = Stopwatch.StartNew();
            while (true)
            {
                if (ActiveCount() == 0 && ProvisioningNative.WaitForSingleObject(_process, 0) == 0) return;
                if (elapsed.Elapsed >= ProvisioningLaunchPlan.DrainLimit) break;
                await Task.Delay(25).ConfigureAwait(false);
            }
        }
        catch (Exception) { /* Every stop failure becomes the single non-rollbackable result below. */ }
        throw new UnattendedInstallationException("PROVISION_PROCESS_STOP_UNCONFIRMED");
    }

    private uint ActiveCount()
    {
        ProvisioningNative.Require(ProvisioningNative.QueryInformationJobObject(_job, 1, out var accounting,
            (uint)Marshal.SizeOf<ProvisioningNative.JobAccounting>(), IntPtr.Zero));
        return accounting.ActiveProcesses;
    }
    public void Dispose() { _job.Dispose(); _thread?.Dispose(); _process?.Dispose(); }
}
