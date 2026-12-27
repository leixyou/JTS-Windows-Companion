using System.Net;
using System.Net.NetworkInformation;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using JTS.WindowsCompanion.LanRelay;
using JTS.WindowsCompanion.UnattendedSetup;
using Xunit;

namespace JTS.WindowsCompanion.UnattendedInstallation.Tests;

public sealed class DesktopServiceAndLanDirectSetupTests
{
    private static string CreateTestP256SpkiBase64()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return Convert.ToBase64String(ecdsa.ExportSubjectPublicKeyInfo());
    }

    [Fact]
    public void ServiceDefinitionsIncludeLocalSystemDesktopBrokerWithScopedAuthorityStartRights()
    {
        using var fixture = new InstallationFixture();
        var authority = fixture.Account("authority");
        var worker = fixture.Account("worker");
        const string programDir = @"C:\Program Files\JTS Terminal\Companion25\fixture";

        var (authDef, workerDef, desktopDef) = InstalledServiceDefinition.Create(
            authority,
            worker,
            programDir,
            fixture.Initial.EnrollmentId);

        Assert.Equal("JTSCompanionAuthority25", authDef.Name);
        Assert.False(authDef.IsLocalSystem);
        Assert.Null(authDef.ControllerSid);
        Assert.Equal(0, authDef.ControllerRights);
        Assert.Equal(2u, authDef.ActiveStartType);

        Assert.Equal("JTSCompanionWorker25", workerDef.Name);
        Assert.False(workerDef.IsLocalSystem);
        Assert.Equal(authority.Sid, workerDef.ControllerSid);
        Assert.Equal(0x00020035, workerDef.ControllerRights);
        Assert.Equal(3u, workerDef.ActiveStartType);

        Assert.Equal("JTSCompanionDesktop25", desktopDef.Name);
        Assert.Equal("JTS Companion 2.5 Desktop Broker", desktopDef.DisplayName);
        Assert.Equal(programDir + @"\JTS.WindowsCompanion.DesktopService.exe", desktopDef.Executable);
        Assert.Equal($"\"{programDir}\\JTS.WindowsCompanion.DesktopService.exe\" --service", desktopDef.Command);
        Assert.Equal("LocalSystem", desktopDef.AccountName);
        Assert.Equal("S-1-5-18", desktopDef.AccountSid);
        Assert.True(desktopDef.IsLocalSystem);
        Assert.Equal($"JTS Companion 2.5 installation {fixture.Initial.EnrollmentId:D} desktop", desktopDef.Description);
        Assert.Equal(authority.Sid, desktopDef.ControllerSid);
        // SERVICE_QUERY_STATUS (0x0004) | SERVICE_START (0x0010) = 0x0014; never grants SERVICE_STOP (0x0020) on LocalSystem.
        Assert.Equal(0x00000014, desktopDef.ControllerRights);
        Assert.Equal(0, desktopDef.ControllerRights & 0x00000020);
        Assert.Equal(2u, desktopDef.ActiveStartType);
    }

    [Fact]
    public void SharedDirectorySddlGrantsInteractiveUserModifyAlongsideDedicatedServices()
    {
        const string authoritySid = "S-1-5-21-10-20-30-1100";
        const string workerSid = "S-1-5-21-10-20-30-1101";

        var sddl = InstallationPublishedContract.BuildSharedDirectorySddl(authoritySid, workerSid);
        Assert.Equal(
            $"O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{authoritySid})(A;OICI;FA;;;{workerSid})(A;OICI;0x1301bf;;;IU)",
            sddl);

        if (OperatingSystem.IsWindows())
            VerifySharedSddlOnWindows(sddl);
    }

    [SupportedOSPlatform("windows")]
    private static void VerifySharedSddlOnWindows(string sddl)
    {
        var descriptor = new RawSecurityDescriptor(sddl);
        Assert.NotNull(descriptor.DiscretionaryAcl);
        var interactiveAce = descriptor.DiscretionaryAcl
            .OfType<CommonAce>()
            .Single(ace => ace.SecurityIdentifier.Value == "S-1-5-4");
        Assert.Equal(AceQualifier.AccessAllowed, interactiveAce.AceQualifier);
        Assert.Equal(AceFlags.ContainerInherit | AceFlags.ObjectInherit, interactiveAce.AceFlags);
        Assert.Equal(0x001301bf, interactiveAce.AccessMask);
    }

    [Fact]
    public void PublishedAuthorityJsonSchemaV2MatchesExactNineKeyContractForExternalRelay()
    {
        using var fixture = new InstallationFixture();
        var snapshot = fixture.Initial with
        {
            Phase = InstallPhase.StatePrepared,
            Authority = fixture.Account("authority"),
            Worker = fixture.Account("worker"),
            DeviceId = new string('d', 64),
            LanDirect = null,
        };

        var utf8 = InstallationPublishedContract.SerializeAuthorityConfiguration(
            snapshot,
            @"C:\Program Files\JTS Terminal\Companion25\fixture");

        Assert.False(utf8.AsSpan().StartsWith(new byte[] { 0xEF, 0xBB, 0xBF }));
        _ = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true).GetString(utf8);

        using var doc = JsonDocument.Parse(utf8);
        var root = doc.RootElement;
        var rootKeys = root.EnumerateObject().Select(p => p.Name).ToArray();
        Assert.Equal(
            [
                "schemaVersion",
                "enabled",
                "enrollmentId",
                "deviceId",
                "authoritySid",
                "relayOrigin",
                "worker",
                "desktopBrokerPipe",
                "lanDirect",
            ],
            rootKeys);

        Assert.Equal(2, root.GetProperty("schemaVersion").GetInt32());
        Assert.True(root.GetProperty("enabled").GetBoolean());
        Assert.Equal(snapshot.EnrollmentId.ToString("D"), root.GetProperty("enrollmentId").GetString());
        Assert.Equal(snapshot.DeviceId, root.GetProperty("deviceId").GetString());
        Assert.Equal(snapshot.Authority!.Sid, root.GetProperty("authoritySid").GetString());
        Assert.Equal(snapshot.RelayOrigin, root.GetProperty("relayOrigin").GetString());
        Assert.Equal("JTSCompanionDesktopBroker25", root.GetProperty("desktopBrokerPipe").GetString());
        Assert.Equal(JsonValueKind.Null, root.GetProperty("lanDirect").ValueKind);

        var worker = root.GetProperty("worker");
        Assert.Equal(["accountName", "accountSid", "executablePath"], worker.EnumerateObject().Select(p => p.Name).ToArray());
        Assert.Equal(@".\" + snapshot.Worker!.Name, worker.GetProperty("accountName").GetString());
        Assert.Equal(snapshot.Worker.Sid, worker.GetProperty("accountSid").GetString());
    }

    [Fact]
    public void PublishedAuthorityJsonSchemaV2MatchesExactNineKeyAndFiveLanDirectKeyContract()
    {
        using var fixture = new InstallationFixture();
        var spki = CreateTestP256SpkiBase64();
        var lanOptions = new LanDirectInstallationOptions(
            Enabled: true,
            BindAddress: "0.0.0.0",
            Port: 49872,
            AllowPublicInterfaces: false,
            AdmittedControllerSpkis: [spki]);

        var snapshot = fixture.Initial with
        {
            RelayOrigin = "https://192.168.1.50:49872/",
            Phase = InstallPhase.StatePrepared,
            Authority = fixture.Account("authority"),
            Worker = fixture.Account("worker"),
            DeviceId = new string('e', 64),
            LanDirect = lanOptions,
        };

        var utf8 = InstallationPublishedContract.SerializeAuthorityConfiguration(
            snapshot,
            @"C:\Program Files\JTS Terminal\Companion25\fixture");

        using var doc = JsonDocument.Parse(utf8);
        var root = doc.RootElement;
        Assert.Equal(9, root.EnumerateObject().Count());
        Assert.Equal(2, root.GetProperty("schemaVersion").GetInt32());
        Assert.Equal("JTSCompanionDesktopBroker25", root.GetProperty("desktopBrokerPipe").GetString());

        var lan = root.GetProperty("lanDirect");
        Assert.Equal(
            ["enabled", "bindAddress", "port", "allowPublicInterfaces", "admittedControllerSpkis"],
            lan.EnumerateObject().Select(p => p.Name).ToArray());
        Assert.True(lan.GetProperty("enabled").GetBoolean());
        Assert.Equal("0.0.0.0", lan.GetProperty("bindAddress").GetString());
        Assert.Equal(49872, lan.GetProperty("port").GetInt32());
        Assert.False(lan.GetProperty("allowPublicInterfaces").GetBoolean());
        Assert.Equal(new[] { spki }, lan.GetProperty("admittedControllerSpkis").EnumerateArray().Select(e => e.GetString()!).ToArray());
    }

    [Fact]
    public async Task LanDirectJournalRoundTripsWithValueEqualityAndRejectsBindingMutation()
    {
        var tempRoot = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "jts-lan-journal-" + Guid.NewGuid().ToString("N"))).FullName;
        try
        {
            var spki = CreateTestP256SpkiBase64();
            var lanOptions = new LanDirectInstallationOptions(true, "0.0.0.0", 8443, false, [spki]);
            var initial = new InstallSnapshot(
                1,
                Guid.NewGuid(),
                "https://192.168.1.25:8443/",
                "2.5.0-test",
                new string('a', 64),
                InstallPhase.Prepared,
                LanDirect: lanOptions);

            var journalPath = Path.Combine(tempRoot, "transaction.json");
            var journal = new InstallJournal(journalPath, initial);
            Assert.Equal(initial, InstallJournal.Read(journalPath));

            Assert.Equal(
                "INSTALL_JOURNAL_BINDING_MISMATCH",
                Assert.Throws<UnattendedInstallationException>(() =>
                    journal.Save(initial with
                    {
                        Phase = InstallPhase.CreatingAuthority,
                        LanDirect = lanOptions with { Port = 9443 },
                    })).Code);

            using var fixture = new InstallationFixture(lanOptions, "https://192.168.1.25:8443/");
            var completed = await fixture.Create().RunAsync(CancellationToken.None);
            Assert.Equal(InstallPhase.Active, completed.Phase);
            Assert.Equal(completed, InstallJournal.Read(fixture.JournalPath));
        }
        finally
        {
            Directory.Delete(tempRoot, recursive: true);
        }
    }

    [Fact]
    public void LanDirectCliFailsClosedWithoutAuthorizeFirewallFlag()
    {
        var spki = CreateTestP256SpkiBase64();
        string[][] unauthorizedInvocations =
        [
            ["--lan-direct"],
            ["--lan-direct", "--port", "8443"],
            ["--lan-direct", "--port", "9443", "--admit-controller-spki", spki],
            ["--lan-direct", "--enroll-code"],
            ["--lan-direct", "--delegated-enrollment", @"C:\JTS\req.json", "--sha256", new string('a', 64), "--export", @"C:\JTS\out.json"],
        ];

        foreach (var args in unauthorizedInvocations)
        {
            var ex = Assert.Throws<LanRelayException>(() => SetupEntryArguments.Parse(args));
            Assert.Equal("LAN_FIREWALL_AUTHORIZATION_REQUIRED", ex.Code);
            Assert.Equal("LAN_FIREWALL_AUTHORIZATION_REQUIRED", ex.Message);
        }
    }

    [Fact]
    public void LanDirectCliParsesAuthorizedStandaloneStdinAndDelegatedPlans()
    {
        var spki1 = CreateTestP256SpkiBase64();
        var spki2 = CreateTestP256SpkiBase64();

        var defaultPlan = SetupEntryArguments.ParsePlan(["--lan-direct", "--authorize-firewall"]);
        Assert.Equal(SetupEntryMode.LanDirectInstallation, defaultPlan.Mode);
        Assert.True(defaultPlan.IsLanDirect);
        Assert.True(defaultPlan.FirewallAuthorized);
        Assert.Equal(49872, defaultPlan.LanPort);
        Assert.Empty(defaultPlan.AdmittedControllerSpkis!);

        var customPlan = SetupEntryArguments.ParsePlan([
            "--lan-direct",
            "--lan-port", "9443",
            "--admit-controller-spki", spki1,
            "--admit-controller-spki", spki2,
            "--authorize-firewall",
        ]);
        Assert.Equal(SetupEntryMode.LanDirectInstallation, customPlan.Mode);
        Assert.Equal(9443, customPlan.LanPort);
        Assert.Equal([spki1, spki2], customPlan.AdmittedControllerSpkis);

        var stdinPlan = SetupEntryArguments.ParsePlan(["--enroll-code", "--lan-direct", "--port", "49872", "--authorize-firewall"]);
        Assert.Equal(SetupEntryMode.EnrollStandardInput, stdinPlan.Mode);
        Assert.True(stdinPlan.IsLanDirect);
        Assert.True(stdinPlan.FirewallAuthorized);
        Assert.Equal(49872, stdinPlan.LanPort);

        var delegatedPlan = SetupEntryArguments.ParsePlan([
            "--lan-direct",
            "--authorize-firewall",
            "--port", "49872",
            "--delegated-enrollment", @"C:\JTS\req.json",
            "--sha256", new string('f', 64),
            "--export", @"C:\JTS\out.json",
        ]);
        Assert.Equal(SetupEntryMode.DelegatedInstallation, delegatedPlan.Mode);
        Assert.True(delegatedPlan.IsLanDirect);
        Assert.True(delegatedPlan.FirewallAuthorized);
        Assert.Equal(@"C:\JTS\req.json", delegatedPlan.DelegatedInputPath);
    }

    [Fact]
    public void LanDirectCliRejectsInvalidPortMismatchedOriginAndMalformedSpki()
    {
        Assert.Equal(
            "LAN_FIREWALL_PORT_INVALID",
            Assert.Throws<LanRelayException>(() =>
                SetupEntryArguments.ParsePlan(["--lan-direct", "--authorize-firewall", "--port", "443"])).Code);

        Assert.Equal(
            "LAN_FIREWALL_PORT_MISMATCH",
            Assert.Throws<LanRelayException>(() =>
                SetupEntryArguments.ParsePlan([
                    "--lan-direct",
                    "--authorize-firewall",
                    "--port", "8443",
                    "--relay", "https://192.168.1.10:9443",
                ])).Code);

        Assert.Equal(
            "LAN_CONTROLLER_SPKI_INVALID",
            Assert.Throws<LanRelayException>(() =>
                SetupEntryArguments.ParsePlan([
                    "--lan-direct",
                    "--authorize-firewall",
                    "--admit-controller-spki", "not-a-valid-p256-spki",
                ])).Code);
    }

    [Fact]
    public void LanIpSelectionPrioritizesGatewayBackedPrivateLanAndExcludesPublicOrDownAdapters()
    {
        var candidates = new[]
        {
            new LanInterfaceCandidate(IPAddress.Parse("203.0.113.10"), NetworkInterfaceType.Ethernet, IsUp: true, HasIpv4Gateway: true, "Public WAN"),
            new LanInterfaceCandidate(IPAddress.Parse("169.254.10.20"), NetworkInterfaceType.Ethernet, IsUp: true, HasIpv4Gateway: false, "APIPA"),
            new LanInterfaceCandidate(IPAddress.Parse("172.24.80.1"), NetworkInterfaceType.Ethernet, IsUp: true, HasIpv4Gateway: false, "vEthernet (WSL)"),
            new LanInterfaceCandidate(IPAddress.Parse("192.168.1.88"), NetworkInterfaceType.Wireless80211, IsUp: true, HasIpv4Gateway: true, "Wi-Fi"),
            new LanInterfaceCandidate(IPAddress.Parse("10.0.0.55"), NetworkInterfaceType.Ethernet, IsUp: false, HasIpv4Gateway: true, "Disconnected LAN"),
        };

        var selected = LanDirectInput.SelectPreferredPrivateLanIpv4Addresses(candidates);
        Assert.Equal(["192.168.1.88", "172.24.80.1"], selected);

        Assert.Equal(49872, LanDirectInput.DefaultPort);
        Assert.Equal(8443, LanDirectInput.LegacyPort);
        Assert.True(LanDirectInput.TryFormatLanDisplayUrl("192.168.1.88", "49872", out var displayUrl, out var normalizedOrigin, out var port));
        Assert.Equal("direct://192.168.1.88:49872", displayUrl);
        Assert.Equal("https://192.168.1.88:49872/", normalizedOrigin);
        Assert.Equal(49872, port);

        Assert.Equal(
            "a3f9:c812:4b70 … e91d:04c2",
            LanDirectInput.FormatCompactHexFingerprint("a3f9c8124b70e5d189023456789abcdef0123456789abcdef0123456e91d04c2"));
        Assert.Equal("—", LanDirectInput.FormatCompactHexFingerprint("   "));

        // Public IPv4 must never be accepted as a private LAN Direct URL.
        Assert.False(LanDirectInput.TryFormatLanDisplayUrl("8.8.8.8", "49872", out _, out _, out _));
    }

    [Fact]
    public void FirewallPromptAndAuthorizedPortOpeningEnforceExplicitUserApprovalAndExactRuleSpec()
    {
        var tempRoot = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "jts-fw-test-" + Guid.NewGuid().ToString("N"))).FullName;
        try
        {
            var authorityExe = Path.Combine(tempRoot, "JTS.WindowsCompanion.AuthorityService.exe");
            File.WriteAllBytes(authorityExe, [0x4D, 0x5A]);

            var prompt = LanDirectInput.BuildFirewallAuthorizationPrompt(49872, authorityExe);
            Assert.Contains(WindowsLanFirewallManager.DefaultRuleName, prompt);
            Assert.Contains(WindowsLanFirewallManager.DefaultMdnsRuleName, prompt);
            Assert.Contains("TCP 49872 + mDNS UDP 5353", prompt);
            Assert.Contains("Private only", prompt);
            Assert.Contains("LocalSubnet only", prompt);
            Assert.Contains(authorityExe, prompt);

            var backend = new RecordingFirewallBackend();
            var now = new DateTimeOffset(2026, 10, 15, 12, 0, 0, TimeSpan.Zero);
            var clock = new FixedClock(now);

            var declined = Assert.Throws<LanRelayException>(() =>
                LanDirectInput.AuthorizeAndOpenFirewallPort(
                    authorityExe,
                    49872,
                    now,
                    "Declined test",
                    userExplicitlyApproved: false,
                    backend: backend,
                    isAdministrator: () => true,
                    clock: clock));
            Assert.Equal("LAN_FIREWALL_AUTHORIZATION_REQUIRED", declined.Code);
            Assert.Empty(backend.AppliedRules);

            var applied = LanDirectInput.AuthorizeAndOpenFirewallPort(
                authorityExe,
                49872,
                now,
                "Interactive Windows administrator approved LAN Direct firewall rule in Setup UI",
                userExplicitlyApproved: true,
                backend: backend,
                isAdministrator: () => true,
                clock: clock);

            Assert.Equal(2, backend.AppliedRules.Count);
            Assert.Equal(WindowsLanFirewallManager.DefaultRuleName, applied.RuleName);
            Assert.Equal(49872, applied.Port);
            Assert.Equal("TCP", applied.Protocol);
            Assert.Equal("Private", applied.Profile);
            Assert.Equal("LocalSubnet", applied.RemoteAddresses);
            Assert.Equal(authorityExe, applied.ProgramPath);

            var mdnsRule = Assert.Single(backend.AppliedRules, static r => r.Protocol == "UDP");
            Assert.Equal(WindowsLanFirewallManager.DefaultMdnsRuleName, mdnsRule.RuleName);
            Assert.Equal(5353, mdnsRule.Port);
            Assert.Equal("Private", mdnsRule.Profile);
            Assert.Equal("LocalSubnet", mdnsRule.RemoteAddresses);
            Assert.Equal(authorityExe, mdnsRule.ProgramPath);
        }
        finally
        {
            Directory.Delete(tempRoot, recursive: true);
        }
    }

    private sealed class FixedClock(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }

    private sealed class RecordingFirewallBackend : ILanFirewallBackend
    {
        public List<LanFirewallRuleSpec> AppliedRules { get; } = [];

        public ValueTask ApplyInboundTcpRuleAsync(LanFirewallRuleSpec rule, CancellationToken cancellationToken = default)
        {
            AppliedRules.Add(rule);
            return ValueTask.CompletedTask;
        }

        public ValueTask RemoveRuleAsync(string ruleName, CancellationToken cancellationToken = default)
            => ValueTask.CompletedTask;

        public ValueTask<LanFirewallPortStatus> QueryRuleAsync(
            string ruleName,
            int expectedPort,
            string expectedProgramPath,
            CancellationToken cancellationToken = default)
            => ValueTask.FromResult(new LanFirewallPortStatus(false, false, null, null, null, null, false));
    }
}
