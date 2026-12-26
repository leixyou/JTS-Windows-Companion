using JTS.WindowsCompanion.Pairing;

namespace JTS.WindowsCompanion.UnattendedInstallation;

internal sealed class FirstInstallation(InstallJournal journal, IInstallationActions actions)
{
    private int _used;
    internal async Task<InstallSnapshot> RunAsync(CancellationToken stop)
    {
        if (Interlocked.Exchange(ref _used, 1) != 0 || journal.Current.Phase != InstallPhase.Prepared)
            throw new UnattendedInstallationException("INSTALL_ALREADY_ATTEMPTED");
        try
        {
            Step(InstallPhase.CreatingAuthority, stop);
            var authority = actions.CreateAccount("authority");
            journal.Save(journal.Current with { Phase = InstallPhase.AuthorityCreated, Authority = authority });
            Step(InstallPhase.CreatingWorker, stop);
            var worker = actions.CreateAccount("worker");
            journal.Save(journal.Current with { Phase = InstallPhase.AccountsCreated, Worker = worker });
            Step(InstallPhase.ConfiguringAccounts, stop); actions.ConfigureAccounts(journal.Current);
            Step(InstallPhase.AccountsConfigured, stop);
            Step(InstallPhase.InitializingState, stop);
            var device = await actions.InitializeStateAsync(journal.Current, stop).ConfigureAwait(false);
            journal.Save(journal.Current with { Phase = InstallPhase.StatePrepared, DeviceId = device });
            Step(InstallPhase.RegisteringServices, stop); actions.RegisterDisabledServices(journal.Current);
            Step(InstallPhase.ServicesRegistered, stop);
            Step(InstallPhase.Publishing, stop); actions.Publish(journal.Current);
            Step(InstallPhase.Published, stop);
            // Durable point of no automatic destructive rollback, before any service may execute.
            Step(InstallPhase.Activating, stop);
            await actions.ActivateAsync(stop).ConfigureAwait(false);
            journal.Save(journal.Current with { Phase = InstallPhase.Active });
            return journal.Current;
        }
        catch (Exception error)
        {
            var phase = journal.Current.Phase;
            var failureCode = ExtractSafeFailureCode(error);
            if (error is UnattendedInstallationException { Code: "PROVISION_PROCESS_STOP_UNCONFIRMED" or "PROVISION_PROFILE_UNLOAD_UNCONFIRMED" })
            {
                TryRepairRequired(failureCode);
                throw new UnattendedInstallationException("INSTALL_PROVISIONING_REQUIRES_LOCAL_REPAIR", failureCode);
            }
            if (phase >= InstallPhase.Activating)
            {
                TryRepairRequired(failureCode);
                throw new UnattendedInstallationException("INSTALL_ACTIVATION_REQUIRES_LOCAL_REPAIR", failureCode);
            }
            // Creating-account phases have no durable SID receipt. Never guess ownership after an ambiguous native call/write.
            if (phase is InstallPhase.CreatingAuthority or InstallPhase.CreatingWorker)
            {
                TryRepairRequired(failureCode);
                throw new UnattendedInstallationException("INSTALL_ACCOUNT_OWNERSHIP_UNCERTAIN", failureCode);
            }
            try
            {
                journal.Save(journal.Current with { Phase = InstallPhase.RollbackStarted, FailureCode = failureCode });
                if (!await actions.RollbackNeverActivatedAsync(journal.Current).ConfigureAwait(false))
                    throw new UnattendedInstallationException("INSTALL_ROLLBACK_UNCONFIRMED");
                journal.Save(journal.Current with { Phase = InstallPhase.RolledBack, FailureCode = failureCode });
            }
            catch (Exception rollbackError)
            {
                TryRepairRequired(journal.Current.FailureCode ?? ExtractSafeFailureCode(rollbackError));
                throw new UnattendedInstallationException("INSTALL_ROLLBACK_REQUIRES_LOCAL_REPAIR", failureCode);
            }
            throw new UnattendedInstallationException("INSTALL_FAILED_ROLLED_BACK", failureCode);
        }
    }

    internal static string ExtractSafeFailureCode(Exception error) => error switch
    {
        UnattendedInstallationException u when InstallSnapshot.IsSafeDiagnosticCode(u.Code) => u.Code,
        RelayIdentityStoreException r when InstallSnapshot.IsSafeDiagnosticCode(r.Code) => r.Code,
        InvalidOperationException ioe when ioe.GetType().Namespace?.StartsWith("JTS.WindowsCompanion.", StringComparison.Ordinal) == true
            && InstallSnapshot.IsSafeDiagnosticCode(ioe.Message) => ioe.Message,
        OperationCanceledException => "INSTALL_CANCELLED",
        UnauthorizedAccessException uae when InstallSnapshot.IsSafeDiagnosticCode(uae.Message) => uae.Message,
        ArgumentException ae when InstallSnapshot.IsSafeDiagnosticCode(ae.Message) => ae.Message,
        _ => "INSTALL_STEP_FAILED",
    };

    private void Step(InstallPhase phase, CancellationToken stop)
    { stop.ThrowIfCancellationRequested(); journal.Save(journal.Current with { Phase = phase }); }
    private void TryRepairRequired(string failureCode)
    {
        try
        {
            journal.Save(journal.Current with
            {
                Phase = InstallPhase.RepairRequired,
                FailureCode = journal.Current.FailureCode ?? failureCode,
            });
        }
        catch { /* Original durable phase remains unresolved, never silently reset. */ }
    }
}
