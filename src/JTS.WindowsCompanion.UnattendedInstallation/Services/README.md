# First-install service registrations

`WindowsInstalledServices` creates the three fixed 2.5 services during an
explicit elevated first-install transaction (`JTSCompanionAuthority25`,
`JTSCompanionWorker25`, and `JTSCompanionDesktop25`). It neither modifies 2.0 services
nor adopts pre-existing registrations. It retains the original `CreateService`
handles immediately, before any subsequent configuration can fail.

`RegisterDisabled(authority, authorityPassword, worker, workerPassword,
programDirectory, enrollmentId)` validates distinct exact account/enrollment
bindings and all three protected manifest-verified executables. Password pointers are
used only for SCM calls on the dedicated standard accounts (`LocalSystem` uses
`IntPtr.Zero`); this object does not copy, persist or log passwords.
The caller owns their lifetime. All three services remain disabled and stopped.

`Authority` and `Worker` run own-process under their separate dedicated local accounts,
with an unrestricted service SID and `SeChangeNotifyPrivilege` only. `Desktop`
(`JTSCompanionDesktop25`, display name `JTS Companion 2.5 Desktop Broker`) runs as
`LocalSystem` (`S-1-5-18`) without token privilege reduction so it can supervise
per-session capture/injection hosts and `WTSQueryUserToken` interactive user agents.
SCM ACLs are protected, administrator-owned and grant SYSTEM/Administrators service
control. `Worker` grants its authority account `0x20035`; `Desktop` grants its authority
account only `SERVICE_QUERY_STATUS | SERVICE_START` (`0x14`, never `SERVICE_STOP`).
The implementation re-reads configuration, description, account SID, optional
settings and ACL after registration; settings are not considered correct merely
because write APIs succeeded.

Before `ActivateAsync(token)`, the caller must have completed publication and
durably journaled activation intent. The method irreversibly records an activation
attempt before enabling any service, changes Worker to demand-start and both
Desktop and Authority to automatic-start, starts **`JTSCompanionDesktop25` first**
(so its protected broker pipe is ready), then starts **`JTSCompanionAuthority25`**,
and observes both to local SCM `RUNNING (4)` with non-zero PIDs within 35 seconds each.
Cancellation or any ambiguous/failing start preserves the
installation; this method never attempts destructive cleanup or claims remote
online/pairing/business acceptance.

`RollbackNeverActivated()` refuses after an activation attempt. Before that, it
requires every owned service still disabled/stopped and uses only original
creation handles to mark deletion. It never reopens an arbitrary name to delete
it. Deletion may remain pending if another process retains a diagnostic handle.
If rollback fails, the outer transaction must preserve dependent accounts/state
for explicit recovery. A process crash loses these handle-based ownership proofs;
the enrollment marker alone is insufficient authority for automatic cleanup.
`Dispose()` closes handles only, and does not remove or stop a service.

Native installation remains unaccepted until tested on Windows. In particular,
SCM service token integrity/elevation must be reconciled with the existing strict
standard-account validator; this module deliberately does not weaken it. Service
startup, unattended boot, DPAPI/profile continuity, ACL negative tests, failed
activation, rollback and old/new coexistence need real acceptance.

## Native API references

- [CreateServiceW](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-createservicew): create-only handle ownership, quoted image path and service account.
- [Required privileges](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/ns-winsvc-service_required_privileges_infow): explicit list removes unneeded privileges at the next start.
- [Failure actions](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/ns-winsvc-service_failure_actionsw): clearing requires a non-null pointer with zero action count, not a null unchanged pointer.
- [Trigger configuration](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/ns-winsvc-service_trigger_info): clearing an already-empty trigger list is an invalid operation; fresh empty state is instead inspected.
- [SetSecurityInfo](https://learn.microsoft.com/en-us/windows/win32/api/aclapi/nf-aclapi-setsecurityinfo): protected DACL assignment uses the exact service handle.
- [DeleteService](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-deleteservice): marks deletion until all handles close and the service is stopped.
