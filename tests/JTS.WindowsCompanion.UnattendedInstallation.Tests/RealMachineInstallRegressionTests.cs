using System.Runtime.ExceptionServices;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Windows.Threading;
using JTS.WindowsCompanion.Enrollment;
using JTS.WindowsCompanion.Pairing;
using JTS.WindowsCompanion.UnattendedSetup;
using Microsoft.Win32.SafeHandles;
using Xunit;

namespace JTS.WindowsCompanion.UnattendedInstallation.Tests;

public sealed class RealMachineInstallRegressionTests
{
    private const string SampleCompanionDeviceId = "9f4c82a1e7b03d56c41289ab01ef7723456789abcdef0123456789abcdef0123";
    private const string SampleDirectInvitationCode =
        "jtswin://pair/eyJhbGxvd1dpbmRvd3MxMFRMUzEyIjpmYWxzZSwiZGV2aWNlSWQiOiI5ZjRjODJhMWU3YjAzZDU2YzQxMjg5YWIwMWVmNzcyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIzIiwiaG9zdCI6IjE5Mi4xNjguOC4xOTgiLCJpbnZpdGF0aW9uSWQiOiI3YzhmNGEyMS05YjNlLTRkMTItOGYxMC0yYTVjN2U5YjAzZDEiLCJuYW1lIjoiV0lOMTEtU1RVRElPIiwicG9ydCI6NDk4NzIsInNlY3JldCI6IlNFQ1JFVFNFRURUT0tFTjEyMzQ1In0";

    [Fact]
    public void ProvisioningLaunchContract_UsesStandard104ByteStartupInfoWithoutExtendedFlag()
    {
        if (!OperatingSystem.IsWindows())
            return;

        VerifyLaunchContractWindows();
    }

    [SupportedOSPlatform("windows")]
    private static void VerifyLaunchContractWindows()
    {
        // advapi32!CreateProcessWithTokenW rejects 0x0008000B (including EXTENDED_STARTUPINFO_PRESENT = 0x00080000) with ERROR_INVALID_PARAMETER (87).
        Assert.Equal(0u, ProvisioningProcess.CreationFlags & 0x0008000Bu);
        // CREATE_SUSPENDED (0x4) | CREATE_UNICODE_ENVIRONMENT (0x400) | CREATE_NO_WINDOW (0x08000000).
        Assert.Equal(0x08000404u, ProvisioningProcess.CreationFlags);

        if (Environment.Is64BitProcess)
            Assert.Equal(104, Marshal.SizeOf<ProvisioningNative.StartupInfo>());
    }

    [Fact]
    public void ProvisioningProfile_RequestsSeImpersonateAlongsideBackupAndRestore()
    {
        if (!OperatingSystem.IsWindows())
            return;

        VerifyProfilePrivilegesWindows();
    }

    [SupportedOSPlatform("windows")]
    private static void VerifyProfilePrivilegesWindows()
    {
        // userenv!LoadUserProfileW and UnloadUserProfile internally call ImpersonateLoggedOnUser(hTargetToken) before the ProfSvc RPC.
        Assert.Equal(
            ["SeBackupPrivilege", "SeRestorePrivilege", "SeImpersonatePrivilege"],
            ProvisioningProfile.RequiredPrivileges);
    }

    [Fact]
    public void ProvisioningPrivileges_EnablesAndRestoresPrivilegeOnTokenEvenOnException()
    {
        if (!OperatingSystem.IsWindows())
            return;

        VerifyScopedTokenPrivilegeRestoreWindows();
    }

    [SupportedOSPlatform("windows")]
    private static void VerifyScopedTokenPrivilegeRestoreWindows()
    {
        const string privilegeName = "SeChangeNotifyPrivilege";
        Assert.True(ProvisioningNative.LookupPrivilegeValue(null, privilegeName, out var luid));

        // TOKEN_DUPLICATE (0x0002) | TOKEN_QUERY (0x0008) = 0x000A.
        Assert.True(ProvisioningNative.OpenProcessToken(ProvisioningNative.GetCurrentProcess(), 0x000A, out var currentToken));
        using (currentToken)
        {
            // SecurityAnonymous/Impersonation (2), TokenPrimary (1), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY (0x0028).
            Assert.True(DuplicateTokenExForTest(currentToken, 0x0028, IntPtr.Zero, 2, 1, out var duplicate));
            using (duplicate)
            {
                // Explicitly disable SeChangeNotifyPrivilege on the isolated duplicate token first.
                var disable = new ProvisioningNative.TokenPrivilege { Count = 1, Luid = luid, Attributes = 0 };
                Assert.True(ProvisioningNative.AdjustTokenPrivileges(duplicate, false, ref disable, 0, IntPtr.Zero, IntPtr.Zero));
                Assert.Equal(0u, ReadPrivilegeAttributes(duplicate, luid) & 0x2u);

                var observedInside = 0u;
                var result = ProvisioningPrivileges.EnableAndRestoreOnToken(
                    duplicate,
                    [privilegeName],
                    () =>
                    {
                        observedInside = ReadPrivilegeAttributes(duplicate, luid);
                        return 42;
                    });

                Assert.Equal(42, result);
                Assert.Equal(0x2u, observedInside & 0x2u);
                Assert.Equal(0u, ReadPrivilegeAttributes(duplicate, luid) & 0x2u);

                // Even if the operation throws, prior disabled state must be restored in finally.
                _ = Assert.Throws<InvalidOperationException>(() =>
                    ProvisioningPrivileges.EnableAndRestoreOnToken<int>(
                        duplicate,
                        [privilegeName],
                        () =>
                        {
                            Assert.Equal(0x2u, ReadPrivilegeAttributes(duplicate, luid) & 0x2u);
                            throw new InvalidOperationException("simulated-launch-failure");
                        }));
                Assert.Equal(0u, ReadPrivilegeAttributes(duplicate, luid) & 0x2u);
            }
        }
    }

    [Fact]
    public void RealHostProgramFilesAndProgramDataAncestors_PassSafeAncestorVerification()
    {
        if (!OperatingSystem.IsWindows())
            return;

        VerifyRealHostAncestorsWindows();
    }

    [SupportedOSPlatform("windows")]
    private static void VerifyRealHostAncestorsWindows()
    {
        var programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        var programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        Assert.False(string.IsNullOrWhiteSpace(programFiles));
        Assert.False(string.IsNullOrWhiteSpace(programData));

        WindowsInstallationStorage.RequireSafeAncestors(programFiles);
        WindowsInstallationStorage.RequireSafeAncestors(programData);
    }

    [Fact]
    public void CallbackAceOnOsAncestor_AllowsReadExecuteAndRejectsUntrustedWrite()
    {
        if (!OperatingSystem.IsWindows())
            return;

        VerifyCallbackAceOnAncestorWindows();
    }

    [SupportedOSPlatform("windows")]
    private static void VerifyCallbackAceOnAncestorWindows()
    {
        var readExecDescriptor = BuildDescriptorWithCallbackAce(
            ownerSid: "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",
            trusteeSid: "S-1-15-2-1",
            accessMask: 0x001200A9,
            aceFlags: AceFlags.ContainerInherit | AceFlags.ObjectInherit);

        Assert.Contains(readExecDescriptor.DiscretionaryAcl!.Cast<GenericAce>(), static a => a is QualifiedAce { IsCallback: true });
        WindowsInstallationStorage.ValidateSafeAncestorDescriptor(readExecDescriptor);

        // InheritOnly write ACE on OS root (e.g. CREATOR OWNER InheritOnly on C:\Program Files) does not grant write to the ancestor itself.
        var inheritOnlyDescriptor = BuildDescriptorWithCallbackAce(
            ownerSid: "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",
            trusteeSid: "S-1-3-0",
            accessMask: 0x10000000,
            aceFlags: AceFlags.InheritOnly | AceFlags.ContainerInherit | AceFlags.ObjectInherit);
        WindowsInstallationStorage.ValidateSafeAncestorDescriptor(inheritOnlyDescriptor);

        // Non-InheritOnly untrusted write/delete/change-DACL/owner callback ACE must still be strictly rejected!
        foreach (var dangerousMask in new[] { 0x40000000, 0x10000000, 0x00010000, 0x00000040, 0x00040000, 0x00080000 })
        {
            var writableDescriptor = BuildDescriptorWithCallbackAce(
                ownerSid: "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",
                trusteeSid: "S-1-15-2-1",
                accessMask: dangerousMask,
                aceFlags: AceFlags.ContainerInherit | AceFlags.ObjectInherit);
            Assert.Equal(
                "INSTALL_ANCESTOR_UNTRUSTED",
                Assert.Throws<UnattendedInstallationException>(() =>
                    WindowsInstallationStorage.ValidateSafeAncestorDescriptor(writableDescriptor)).Code);
        }
    }

    [Fact]
    public void PresenceEvaluation_TreatsCleanRolledBackJournalAsAbsentAndFailsClosedOtherwise()
    {
        var tempRoot = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "jts-presence-test-" + Guid.NewGuid().ToString("N"))).FullName;
        try
        {
            // Fresh empty data root -> Absent
            Assert.Equal(
                CompanionInstallationPresence.Absent,
                WindowsInstallationPresence.EvaluateDataRoot(authorityExists: false, orphanCompanionService: false, tempRoot));

            var installDir = Directory.CreateDirectory(Path.Combine(tempRoot, ".install")).FullName;
            var journalPath = Path.Combine(installDir, "transaction.json");
            var enrollmentId = Guid.NewGuid();
            var authority = new LocalAccountIdentity(LocalAccountIdentity.AccountName(enrollmentId, "authority"), "S-1-5-21-1-2-3-1100", enrollmentId, "authority");
            var worker = new LocalAccountIdentity(LocalAccountIdentity.AccountName(enrollmentId, "worker"), "S-1-5-21-1-2-3-1101", enrollmentId, "worker");

            // 1. Legacy RolledBack journal without FailureCode property (exact format on pre-fix hosts) -> Absent!
            var legacyRolledBack = new InstallSnapshot(
                SchemaVersion: 1,
                EnrollmentId: enrollmentId,
                RelayOrigin: "https://192.168.8.198:49872/",
                ReleaseId: "2.5.0-dev",
                ReleaseHash: new string('a', 64),
                Phase: InstallPhase.RolledBack,
                Authority: authority,
                Worker: worker,
                LanDirect: new LanDirectInstallationOptions(true, "0.0.0.0", 49872, false, []));
            var legacyJson = JsonSerializer.Serialize(legacyRolledBack);
            Assert.DoesNotContain("FailureCode", legacyJson, StringComparison.Ordinal);
            File.WriteAllText(journalPath, legacyJson);

            Assert.Equal(
                CompanionInstallationPresence.Absent,
                WindowsInstallationPresence.EvaluateDataRoot(authorityExists: false, orphanCompanionService: false, tempRoot));

            // 2. RolledBack journal with safe FailureCode -> Absent!
            var codedRolledBack = legacyRolledBack with { FailureCode = "PROVISION_PROFILE_LOAD_FAILED" };
            File.WriteAllText(journalPath, JsonSerializer.Serialize(codedRolledBack));
            Assert.Equal(
                CompanionInstallationPresence.Absent,
                WindowsInstallationPresence.EvaluateDataRoot(authorityExists: false, orphanCompanionService: false, tempRoot));

            // 3. Orphan service or authority service with RolledBack journal -> NeedsReview!
            Assert.Equal(
                CompanionInstallationPresence.NeedsReview,
                WindowsInstallationPresence.EvaluateDataRoot(authorityExists: false, orphanCompanionService: true, tempRoot));
            Assert.Equal(
                CompanionInstallationPresence.NeedsReview,
                WindowsInstallationPresence.EvaluateDataRoot(authorityExists: true, orphanCompanionService: false, tempRoot));

            // 4. Interrupted .pending file alongside RolledBack journal -> NeedsReview!
            File.WriteAllText(journalPath + ".pending", "{}");
            Assert.Equal(
                CompanionInstallationPresence.NeedsReview,
                WindowsInstallationPresence.EvaluateDataRoot(authorityExists: false, orphanCompanionService: false, tempRoot));
            File.Delete(journalPath + ".pending");

            // 5. Live authority directory alongside RolledBack journal -> NeedsReview!
            var liveDir = Directory.CreateDirectory(Path.Combine(tempRoot, "authority")).FullName;
            Assert.Equal(
                CompanionInstallationPresence.NeedsReview,
                WindowsInstallationPresence.EvaluateDataRoot(authorityExists: false, orphanCompanionService: false, tempRoot));
            Directory.Delete(liveDir);

            // 6. Non-RolledBack phases must remain NeedsReview!
            foreach (var nonRetryable in new[]
            {
                legacyRolledBack with { Phase = InstallPhase.Prepared, Authority = null, Worker = null },
                legacyRolledBack with { Phase = InstallPhase.InitializingState },
                legacyRolledBack with { Phase = InstallPhase.RollbackStarted, FailureCode = "PROVISION_PROFILE_LOAD_FAILED" },
                legacyRolledBack with { Phase = InstallPhase.RepairRequired, FailureCode = "INSTALL_ROLLBACK_UNCONFIRMED" },
                legacyRolledBack with { Phase = InstallPhase.Activating, DeviceId = new string('d', 64) },
                legacyRolledBack with { Phase = InstallPhase.Active, DeviceId = new string('d', 64) },
            })
            {
                File.WriteAllText(journalPath, JsonSerializer.Serialize(nonRetryable));
                Assert.Equal(
                    CompanionInstallationPresence.NeedsReview,
                    WindowsInstallationPresence.EvaluateDataRoot(authorityExists: false, orphanCompanionService: false, tempRoot));
            }

            // 7. Corrupt JSON -> NeedsReview!
            File.WriteAllText(journalPath, "{corrupt-json");
            Assert.Equal(
                CompanionInstallationPresence.NeedsReview,
                WindowsInstallationPresence.EvaluateDataRoot(authorityExists: false, orphanCompanionService: false, tempRoot));
        }
        finally
        {
            Directory.Delete(tempRoot, recursive: true);
        }
    }

    [Fact]
    public async Task ArchiveRolledBackJournal_AtomicallyPreservesHistoryAndRefusesNonRolledBackState()
    {
        if (!OperatingSystem.IsWindows())
            return;

        await VerifyArchiveRolledBackJournalWindowsAsync();
    }

    [SupportedOSPlatform("windows")]
    private static async Task VerifyArchiveRolledBackJournalWindowsAsync()
    {
        var tempRoot = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "jts-archive-journal-" + Guid.NewGuid().ToString("N"))).FullName;
        try
        {
            var journalPath = Path.Combine(tempRoot, "transaction.json");
            var fixedNow = new DateTimeOffset(2026, 12, 26, 13, 30, 0, TimeSpan.Zero);

            // Absent journal -> no-op null return
            Assert.Null(WindowsInstallationStorage.ArchiveRolledBackJournalIfPresent(journalPath, fixedNow));

            // 1. Run a failing pre-activation install that rolls back cleanly and records FailureCode.
            var firstId = Guid.NewGuid();
            var firstInitial = new InstallSnapshot(
                1,
                firstId,
                "https://192.168.8.198:49872/",
                "2.5.0-test",
                new string('a', 64),
                InstallPhase.Prepared,
                LanDirect: new LanDirectInstallationOptions(true, "0.0.0.0", 49872, false, []));
            var firstJournal = new InstallJournal(journalPath, firstInitial);
            var failingActions = new RecordingActions(firstId) { FailStep = "initialize", FailCode = "PROVISION_PROFILE_LOAD_FAILED" };
            var rollbackEx = await Assert.ThrowsAsync<UnattendedInstallationException>(() =>
                new FirstInstallation(firstJournal, failingActions).RunAsync(CancellationToken.None));
            Assert.Equal("INSTALL_FAILED_ROLLED_BACK", rollbackEx.Code);
            Assert.Equal("PROVISION_PROFILE_LOAD_FAILED", rollbackEx.DiagnosticCode);

            var rolledBackSnapshot = InstallJournal.Read(journalPath);
            Assert.Equal(InstallPhase.RolledBack, rolledBackSnapshot.Phase);
            Assert.Equal("PROVISION_PROFILE_LOAD_FAILED", rolledBackSnapshot.FailureCode);

            // 2. ArchiveRolledBackJournalIfPresent moves transaction.json to rolledback-<id>-<ticks>.json and unblocks next install!
            var archivedPath = WindowsInstallationStorage.ArchiveRolledBackJournalIfPresent(journalPath, fixedNow);
            Assert.NotNull(archivedPath);
            Assert.False(File.Exists(journalPath));
            Assert.Equal(
                Path.Combine(tempRoot, $"rolledback-{firstId:D}-{fixedNow.UtcTicks}.json"),
                archivedPath);
            Assert.Equal(rolledBackSnapshot, InstallJournal.Read(archivedPath!));

            // 3. Second install attempt immediately creates a new transaction.json and succeeds to Active!
            var secondId = Guid.NewGuid();
            var secondInitial = firstInitial with { EnrollmentId = secondId };
            var secondJournal = new InstallJournal(journalPath, secondInitial);
            var activeResult = await new FirstInstallation(secondJournal, new RecordingActions(secondId)).RunAsync(CancellationToken.None);
            Assert.Equal(InstallPhase.Active, activeResult.Phase);
            Assert.Null(activeResult.FailureCode);
            Assert.Equal(rolledBackSnapshot, InstallJournal.Read(archivedPath!));

            // 4. Non-RolledBack journal (Active / RepairRequired / corrupt / .pending) must NEVER be archived or overwritten!
            var originalActiveBytes = File.ReadAllBytes(journalPath);
            Assert.Equal(
                "INSTALL_EXISTING_STATE_REQUIRES_LOCAL_REVIEW",
                Assert.Throws<UnattendedInstallationException>(() =>
                    WindowsInstallationStorage.ArchiveRolledBackJournalIfPresent(journalPath, fixedNow.AddMinutes(1))).Code);
            Assert.Equal(originalActiveBytes, File.ReadAllBytes(journalPath));

            var repairPath = Path.Combine(tempRoot, "repair-transaction.json");
            File.WriteAllText(repairPath, JsonSerializer.Serialize(rolledBackSnapshot with { Phase = InstallPhase.RepairRequired }));
            Assert.Equal(
                "INSTALL_EXISTING_STATE_REQUIRES_LOCAL_REVIEW",
                Assert.Throws<UnattendedInstallationException>(() =>
                    WindowsInstallationStorage.ArchiveRolledBackJournalIfPresent(repairPath, fixedNow.AddMinutes(2))).Code);
            Assert.True(File.Exists(repairPath));
        }
        finally
        {
            Directory.Delete(tempRoot, recursive: true);
        }
    }

    [Fact]
    public async Task FirstInstallation_RecordsSafeFailureCodeAndSanitizesArbitraryExceptions()
    {
        // 1. Safe companion diagnostic code is preserved in journal and exception.
        using (var f = new InstallationFixture { Fail = "initialize", FailureCode = "PROVISION_PROCESS_CREATE_FAILED" })
        {
            var ex = await Assert.ThrowsAsync<UnattendedInstallationException>(() => f.Create().RunAsync(CancellationToken.None));
            Assert.Equal("INSTALL_FAILED_ROLLED_BACK", ex.Code);
            Assert.Equal("PROVISION_PROCESS_CREATE_FAILED", ex.DiagnosticCode);
            var persisted = InstallJournal.Read(f.JournalPath);
            Assert.Equal(InstallPhase.RolledBack, persisted.Phase);
            Assert.Equal("PROVISION_PROCESS_CREATE_FAILED", persisted.FailureCode);
        }

        // 2. Cancellation before activation records INSTALL_CANCELLED.
        using (var f = new InstallationFixture())
        using (var cts = new CancellationTokenSource())
        {
            f.OnCall = step => { if (step == "register") cts.Cancel(); };
            var ex = await Assert.ThrowsAsync<UnattendedInstallationException>(() => f.Create().RunAsync(cts.Token));
            Assert.Equal("INSTALL_FAILED_ROLLED_BACK", ex.Code);
            Assert.Equal("INSTALL_CANCELLED", ex.DiagnosticCode);
            Assert.Equal("INSTALL_CANCELLED", InstallJournal.Read(f.JournalPath).FailureCode);
        }

        // 3. Arbitrary/hostile exception messages containing paths or secrets never enter FailureCode or DiagnosticCode.
        const string hostileSecret = @"C:\Users\admin\jtswin://pair/SECRET_TOKEN_VALUE";
        Assert.Equal("INSTALL_STEP_FAILED", FirstInstallation.ExtractSafeFailureCode(new IOException(hostileSecret)));
        Assert.Equal("INSTALL_STEP_FAILED", FirstInstallation.ExtractSafeFailureCode(new InvalidOperationException("SYSTEM_BCL_EXCEPTION")));
        Assert.Null(new UnattendedInstallationException("INSTALL_FAILED_ROLLED_BACK", hostileSecret).DiagnosticCode);

        // 4. InstallJournal rejects FailureCode on non-failure phases or with unsafe characters.
        using (var f = new InstallationFixture())
        {
            var json = JsonNode.Parse(File.ReadAllBytes(f.JournalPath))!;
            json["FailureCode"] = "PROVISION_FAILED";
            File.WriteAllText(f.JournalPath, json.ToJsonString());
            Assert.Throws<UnattendedInstallationException>(() => InstallJournal.Read(f.JournalPath));

            json["Phase"] = (int)InstallPhase.RolledBack;
            json["FailureCode"] = hostileSecret;
            File.WriteAllText(f.JournalPath, json.ToJsonString());
            Assert.Throws<UnattendedInstallationException>(() => InstallJournal.Read(f.JournalPath));
        }
    }

    [Fact]
    public void SetupFailureAndSetupWindow_RenderSafeDiagnosticCodeAndAllowImmediateRetryAfterCleanRollback()
    {
        var rolledBackWithDiag = new UnattendedInstallationException("INSTALL_FAILED_ROLLED_BACK", "PROVISION_PROFILE_LOAD_FAILED");
        var zhFailure = SetupFailure.From(rolledBackWithDiag, SetupLanguage.Chinese);
        var enFailure = SetupFailure.From(rolledBackWithDiag, SetupLanguage.English);
        Assert.False(zhFailure.MayRetry);
        Assert.False(enFailure.MayRetry);
        Assert.Equal("PROVISION_PROFILE_LOAD_FAILED", zhFailure.DiagnosticCode);
        Assert.Contains("（诊断代码：PROVISION_PROFILE_LOAD_FAILED）", zhFailure.Text);
        Assert.Contains("(Diagnostic code: PROVISION_PROFILE_LOAD_FAILED)", enFailure.Text);

        // Without DiagnosticCode, exact base message on explicitly mapped codes is unchanged (no redundant suffix).
        var plainFailure = SetupFailure.From(new IOException("INSTALL_FAILED_ROLLED_BACK"), SetupLanguage.Chinese);
        Assert.Null(plainFailure.DiagnosticCode);
        Assert.DoesNotContain("诊断代码", plainFailure.Text);

        var mappedNoDiagEn = SetupFailure.From(new UnattendedInstallationException("INSTALL_EXISTING_STATE_REQUIRES_LOCAL_REVIEW"), SetupLanguage.English);
        var mappedNoDiagZh = SetupFailure.From(new UnattendedInstallationException("INSTALL_EXISTING_STATE_REQUIRES_LOCAL_REVIEW"), SetupLanguage.Chinese);
        Assert.Null(mappedNoDiagEn.DiagnosticCode);
        Assert.Null(mappedNoDiagZh.DiagnosticCode);
        Assert.DoesNotContain("Diagnostic code:", mappedNoDiagEn.Text);
        Assert.DoesNotContain("诊断代码", mappedNoDiagZh.Text);

        // Pre-journal & in-place upgrade exceptions hitting the fallback arm surface their safe [A-Z0-9_]{1,64} code!
        foreach (var fallbackError in new Exception[]
        {
            new UnattendedInstallationException("INSTALL_ANCESTOR_UNTRUSTED"),
            new UnattendedInstallationException("INSTALL_EXISTING_DIRECTORY_UNTRUSTED"),
            new UnattendedInstallationException("INSTALL_DESKTOP_STOPPED_PRESERVE_STATE"),
            new UnattendedInstallationException("INSTALL_AUTHORITY_START_FAILED_PRESERVE_STATE"),
            new RelayIdentityStoreException("IDENTITY_ACL_REJECTED"),
            new RelayIdentityStoreException("IDENTITY_ACCOUNT_REJECTED"),
        })
        {
            var expectedCode = fallbackError is UnattendedInstallationException u ? u.Code : ((RelayIdentityStoreException)fallbackError).Code;
            var fbEn = SetupFailure.From(fallbackError, SetupLanguage.English);
            var fbZh = SetupFailure.From(fallbackError, SetupLanguage.Chinese);
            Assert.False(fbEn.MayRetry);
            Assert.False(fbZh.MayRetry);
            Assert.Equal(expectedCode, fbEn.DiagnosticCode);
            Assert.Equal(expectedCode, fbZh.DiagnosticCode);
            Assert.Contains($"(Diagnostic code: {expectedCode})", fbEn.Text);
            Assert.Contains($"（诊断代码：{expectedCode}）", fbZh.Text);
        }

        // Unsafe / secret fallback codes on typed exceptions must still be suppressed!
        foreach (var unsafeFallback in new Exception[]
        {
            new UnattendedInstallationException(@"C:\Users\admin\secret"),
            new RelayIdentityStoreException("jtswin://pair/SECRETSEEDTOKEN"),
        })
        {
            Assert.Null(SetupFailure.From(unsafeFallback, SetupLanguage.English).DiagnosticCode);
            Assert.Null(SetupFailure.From(unsafeFallback, SetupLanguage.Chinese).DiagnosticCode);
            Assert.DoesNotContain("secret", SetupFailure.From(unsafeFallback, SetupLanguage.English).Text, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("SECRETSEEDTOKEN", SetupFailure.From(unsafeFallback, SetupLanguage.Chinese).Text, StringComparison.OrdinalIgnoreCase);
        }

        RunOnStaAsync(async () =>
        {
            var t0 = DateTimeOffset.FromUnixTimeSeconds(1_766_750_000);
            var invitationId = Guid.Parse("7c8f4a21-9b3e-4d12-8f10-2a5c7e9b03d1");
            var installAttempts = 0;

            var hooks = new SetupServiceHooks(
                InstallAsync: (origin, _, enrollmentId, _) =>
                {
                    installAttempts++;
                    if (installAttempts == 1)
                        throw new UnattendedInstallationException("INSTALL_FAILED_ROLLED_BACK", "PROVISION_PROFILE_LOAD_FAILED");

                    return Task.FromResult(new InstalledUnattendedSupport(
                        enrollmentId ?? Guid.NewGuid(),
                        SampleCompanionDeviceId,
                        origin,
                        AuthorityExecutablePath: @"C:\Program Files\JTS Terminal\Companion25\test\JTS.WindowsCompanion.AuthorityService.exe"));
                },
                AuthorizeFirewallPort: static (_, _, _, _) => { },
                CreateDirectInvitationAsync: (host, port, allowTls12, _, _) =>
                    Task.FromResult(new DirectInvitationResult(
                        SampleDirectInvitationCode,
                        invitationId,
                        host,
                        port ?? 49872,
                        t0.ToUnixTimeSeconds() + 300,
                        allowTls12)),
                StatusAsync: _ => Task.FromResult(new EnrollmentManagementStatus(
                    "idle",
                    SampleCompanionDeviceId,
                    "https://192.168.8.198:49872/",
                    null,
                    null)),
                DirectStatusAsync: _ => Task.FromResult(new DirectManagementStatus(
                    DirectManagementStatus.Waiting,
                    SampleCompanionDeviceId,
                    Active: true,
                    LanPort: 49872,
                    InvitationId: invitationId,
                    InvitationHost: "192.168.8.198",
                    InvitationPort: 49872,
                    InvitationExpiresAtUnixSeconds: t0.ToUnixTimeSeconds() + 300,
                    AllowWindows10Tls12: false,
                    PendingInvitationId: null,
                    PendingControllerName: null,
                    PendingControllerDeviceId: null,
                    PairedControllerName: null,
                    PairedControllerDeviceId: null)));

            var window = new SetupWindow(
                bundleDirectory: @"C:\JTS\Bundle",
                presence: CompanionInstallationPresence.Absent,
                initialLanguage: SetupLanguage.Chinese,
                lanIpsOverride: ["192.168.8.198"],
                firewallConsentPromptOverride: static (_, _, _) => true,
                utcNowOverride: () => t0,
                serviceHooks: hooks);

            // Attempt 1 rolls back cleanly: shows diagnostic code in footer, keeps presence Absent so user can retry immediately!
            await window.TriggerInstallOrUpgradeLanDirectAsync();
            Assert.Equal(1, installAttempts);
            Assert.Equal(CompanionInstallationPresence.Absent, window.CurrentPresence);
            Assert.True(window.IsInstallLanDirectEnabled);
            Assert.Contains("（诊断代码：PROVISION_PROFILE_LOAD_FAILED）", window.FooterStatusFullText);

            window.SetLanguage(SetupLanguage.English);
            Assert.Contains("(Diagnostic code: PROVISION_PROFILE_LOAD_FAILED)", window.FooterStatusFullText);
            window.SetLanguage(SetupLanguage.Chinese);

            // Attempt 2 succeeds cleanly!
            await window.TriggerInstallOrUpgradeLanDirectAsync();
            Assert.Equal(2, installAttempts);
            Assert.Equal(CompanionInstallationPresence.Installed, window.CurrentPresence);
            Assert.Equal(SampleDirectInvitationCode, window.DirectInvitationCodeText);

            // By contrast, a non-rolled-back RepairRequired error locks the window into NeedsReview!
            var repairWindow = new SetupWindow(
                bundleDirectory: @"C:\JTS\Bundle",
                presence: CompanionInstallationPresence.Absent,
                initialLanguage: SetupLanguage.Chinese,
                lanIpsOverride: ["192.168.8.198"],
                firewallConsentPromptOverride: static (_, _, _) => true,
                utcNowOverride: () => t0,
                serviceHooks: new SetupServiceHooks(
                    InstallAsync: static (_, _, _, _) =>
                        throw new UnattendedInstallationException("INSTALL_ACTIVATION_REQUIRES_LOCAL_REPAIR", "INSTALL_AUTHORITY_START_FAILED_PRESERVE_STATE")));

            await repairWindow.TriggerInstallOrUpgradeLanDirectAsync();
            Assert.Equal(CompanionInstallationPresence.NeedsReview, repairWindow.CurrentPresence);
            Assert.False(repairWindow.IsInstallLanDirectEnabled);
            Assert.Contains("（诊断代码：INSTALL_AUTHORITY_START_FAILED_PRESERVE_STATE）", repairWindow.FooterStatusFullText);
        });
    }

    [Fact]
    public void UpgradeProtectedDataPreflight_AcceptsAuthorityFilesForElevatedAdminWhenCurrentUserDiffers()
    {
        if (!OperatingSystem.IsWindows())
            return;

        VerifyUpgradeProtectedDataPreflightWindows();
    }

    [SupportedOSPlatform("windows")]
    private static void VerifyUpgradeProtectedDataPreflightWindows()
    {
        using var current = WindowsIdentity.GetCurrent(TokenAccessLevels.Query);
        const string distinctAuthoritySid = "S-1-5-21-999999991-888888882-777777773-5150";
        Assert.NotEqual(distinctAuthoritySid, current.User?.Value);

        var tempRoot = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "jts-upgrade-preflight-" + Guid.NewGuid().ToString("N"))).FullName;
        try
        {
            var authorityDir = Directory.CreateDirectory(Path.Combine(tempRoot, "authority")).FullName;
            var configPath = Path.Combine(authorityDir, "authority.json");
            var identityPath = Path.Combine(authorityDir, "identity.sealed");
            File.WriteAllText(configPath, "{}");
            File.WriteAllBytes(identityPath, [1, 2, 3, 4]);

            // Old Require fails because current.User != distinctAuthoritySid.
            Assert.Equal(
                "IDENTITY_ACCOUNT_REJECTED",
                Assert.Throws<RelayIdentityStoreException>(() =>
                    WindowsProtectedDataPath.Require(configPath, distinctAuthoritySid)).Code);

            var programDataAcl = new DirectoryInfo(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData))
                .GetAccessControl(AccessControlSections.Owner | AccessControlSections.Access);
            var osAncestorDescriptor = new RawSecurityDescriptor(programDataAcl.GetSecurityDescriptorBinaryForm(), 0);
            var authorityDirDescriptor = new RawSecurityDescriptor(
                $"O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{distinctAuthoritySid})");
            var authorityFileDescriptor = new RawSecurityDescriptor(
                $"O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;{distinctAuthoritySid})");

            RawSecurityDescriptor ReadUpgradeDescriptor(FileSystemInfo info)
            {
                if (string.Equals(info.FullName, authorityDir, StringComparison.OrdinalIgnoreCase))
                    return authorityDirDescriptor;
                if (info.FullName.StartsWith(authorityDir + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))
                    return authorityFileDescriptor;
                return osAncestorDescriptor;
            }

            Assert.Equal(
                Path.GetFullPath(configPath),
                WindowsProtectedDataPath.RequireForInstaller(configPath, distinctAuthoritySid, static _ => true, ReadUpgradeDescriptor));
            Assert.Equal(
                Path.GetFullPath(identityPath),
                WindowsProtectedDataPath.RequireForInstaller(identityPath, distinctAuthoritySid, static _ => true, ReadUpgradeDescriptor));
        }
        finally
        {
            Directory.Delete(tempRoot, recursive: true);
        }
    }

    [SupportedOSPlatform("windows")]
    private static RawSecurityDescriptor BuildDescriptorWithCallbackAce(
        string ownerSid,
        string trusteeSid,
        int accessMask,
        AceFlags aceFlags)
    {
        var owner = new SecurityIdentifier(ownerSid);
        var group = new SecurityIdentifier("S-1-5-18");
        var system = new SecurityIdentifier("S-1-5-18");
        var admins = new SecurityIdentifier("S-1-5-32-544");
        var trustee = new SecurityIdentifier(trusteeSid);

        var dacl = new RawAcl(GenericAcl.AclRevision, 3);
        dacl.InsertAce(0, new CommonAce(AceFlags.ContainerInherit | AceFlags.ObjectInherit, AceQualifier.AccessAllowed, 0x1F01FF, system, isCallback: false, opaque: null));
        dacl.InsertAce(1, new CommonAce(AceFlags.ContainerInherit | AceFlags.ObjectInherit, AceQualifier.AccessAllowed, 0x1F01FF, admins, isCallback: false, opaque: null));
        dacl.InsertAce(2, new CommonAce(
            aceFlags,
            AceQualifier.AccessAllowed,
            accessMask,
            trustee,
            isCallback: true,
            opaque: [0x61, 0x72, 0x74, 0x78, 0x00, 0x00, 0x00, 0x00]));

        var raw = new RawSecurityDescriptor(ControlFlags.SelfRelative | ControlFlags.DiscretionaryAclPresent, owner, group, systemAcl: null, discretionaryAcl: dacl);
        var binary = new byte[raw.BinaryLength];
        raw.GetBinaryForm(binary, 0);
        return new RawSecurityDescriptor(binary, 0);
    }

    [SupportedOSPlatform("windows")]
    private static uint ReadPrivilegeAttributes(SafeAccessTokenHandle token, ProvisioningNative.Luid target)
    {
        // TokenPrivileges == 3
        using var buffer = ProvisioningToken.Read(token, 3);
        var count = Marshal.ReadInt32(buffer.Pointer);
        var offset = sizeof(uint);
        for (var i = 0; i < count; i++)
        {
            var low = (uint)Marshal.ReadInt32(buffer.Pointer, offset);
            var high = Marshal.ReadInt32(buffer.Pointer, offset + 4);
            var attributes = (uint)Marshal.ReadInt32(buffer.Pointer, offset + 8);
            if (low == target.Low && high == target.High)
                return attributes;
            offset += 12;
        }
        throw new InvalidOperationException("Expected privilege not present on test token.");
    }

    [DllImport("advapi32.dll", EntryPoint = "DuplicateTokenEx", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern bool DuplicateTokenExForTest(
        SafeAccessTokenHandle existingToken,
        uint desiredAccess,
        IntPtr tokenAttributes,
        int impersonationLevel,
        int tokenType,
        out SafeAccessTokenHandle newToken);

    private sealed class RecordingActions(Guid enrollmentId) : IInstallationActions
    {
        internal string? FailStep { get; init; }
        internal string FailCode { get; init; } = "FIXTURE_FAILURE";

        public LocalAccountIdentity CreateAccount(string role)
        {
            MaybeFail(role);
            return new LocalAccountIdentity(
                LocalAccountIdentity.AccountName(enrollmentId, role),
                "S-1-5-21-1-2-3-" + (role == "authority" ? "1100" : "1101"),
                enrollmentId,
                role);
        }

        public void ConfigureAccounts(InstallSnapshot snapshot) => MaybeFail("configure");

        public Task<string> InitializeStateAsync(InstallSnapshot snapshot, CancellationToken stop)
        {
            MaybeFail("initialize");
            return Task.FromResult(new string('b', 64));
        }

        public void RegisterDisabledServices(InstallSnapshot snapshot) => MaybeFail("register");
        public void Publish(InstallSnapshot snapshot) => MaybeFail("publish");
        public Task ActivateAsync(CancellationToken stop) { MaybeFail("activate"); return Task.CompletedTask; }
        public Task<bool> RollbackNeverActivatedAsync(InstallSnapshot snapshot) => Task.FromResult(true);

        private void MaybeFail(string step)
        {
            if (FailStep == step)
                throw new UnattendedInstallationException(FailCode);
        }
    }

    private static void RunOnStaAsync(Func<Task> action)
    {
        Exception? failure = null;
        var thread = new Thread(() =>
        {
            try
            {
                SynchronizationContext.SetSynchronizationContext(
                    new DispatcherSynchronizationContext(Dispatcher.CurrentDispatcher));
                var frame = new DispatcherFrame();
                Exception? asyncFailure = null;
                _ = ExecuteAsync();
                Dispatcher.PushFrame(frame);
                if (asyncFailure is not null)
                    ExceptionDispatchInfo.Capture(asyncFailure).Throw();

                async Task ExecuteAsync()
                {
                    try { await action(); }
                    catch (Exception ex) { asyncFailure = ex; }
                    finally { frame.Continue = false; }
                }
            }
            catch (Exception ex)
            {
                failure = ex;
            }
            finally
            {
                Dispatcher.CurrentDispatcher.InvokeShutdown();
            }
        });
        thread.SetApartmentState(ApartmentState.STA);
        thread.IsBackground = true;
        thread.Start();
        thread.Join();

        if (failure is not null)
            ExceptionDispatchInfo.Capture(failure).Throw();
    }

    [Fact]
    public void ProvisioningServiceTokenPolicy_AcceptsUnprivilegedWindows11ServiceLogonAndRejectsAdminOrFullElevation()
    {
        if (!OperatingSystem.IsWindows())
            return;

        VerifyProvisioningServiceTokenPolicyWindows();
    }

    [SupportedOSPlatform("windows")]
    private static void VerifyProvisioningServiceTokenPolicyWindows()
    {
        const string authoritySid = "S-1-5-21-123456789-987654321-111222333-1100";
        string[] serviceGroups = ["S-1-5-32-545", "S-1-5-6"];
        string[] changeNotifyOnly = ["SeChangeNotifyPrivilege"];

        // Raw LOGON32_LOGON_SERVICE token on Windows 11 starts at System integrity (16384) with TokenIsElevated != 0 and TokenElevationTypeDefault (1).
        Assert.True(ProvisioningToken.IsPermittedServiceToken(
            authoritySid, authoritySid, tokenType: 1, tokenIsElevated: true, tokenElevationType: 1,
            integrityRid: 16384, serviceGroups, privilegeNames: [], normalized: false));

        // Normalized token must be exact Medium (8192) with only SeChangeNotifyPrivilege.
        Assert.True(ProvisioningToken.IsPermittedServiceToken(
            authoritySid, authoritySid, tokenType: 1, tokenIsElevated: true, tokenElevationType: 1,
            integrityRid: 8192, serviceGroups, changeNotifyOnly, normalized: true));
        Assert.False(ProvisioningToken.IsPermittedServiceToken(
            authoritySid, authoritySid, tokenType: 1, tokenIsElevated: true, tokenElevationType: 1,
            integrityRid: 16384, serviceGroups, changeNotifyOnly, normalized: true));

        // TokenElevationTypeFull (2), missing S-1-5-6, or Administrators membership (S-1-5-32-544) must always fail.
        Assert.False(ProvisioningToken.IsPermittedServiceToken(
            authoritySid, authoritySid, tokenType: 1, tokenIsElevated: true, tokenElevationType: 2,
            integrityRid: 8192, serviceGroups, changeNotifyOnly, normalized: true));
        Assert.False(ProvisioningToken.IsPermittedServiceToken(
            authoritySid, authoritySid, tokenType: 1, tokenIsElevated: true, tokenElevationType: 1,
            integrityRid: 8192, ["S-1-5-32-545"], changeNotifyOnly, normalized: true));
        Assert.False(ProvisioningToken.IsPermittedServiceToken(
            authoritySid, authoritySid, tokenType: 1, tokenIsElevated: false, tokenElevationType: 1,
            integrityRid: 8192, ["S-1-5-6", "S-1-5-32-544"], changeNotifyOnly, normalized: true));
    }
}
