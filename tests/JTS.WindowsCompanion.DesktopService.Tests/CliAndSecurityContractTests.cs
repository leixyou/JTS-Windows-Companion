using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Text;
using JTS.WindowsCompanion.Desktop;
using JTS.WindowsCompanion.Desktop.UserSession;
using Xunit;

namespace JTS.WindowsCompanion.DesktopService.Tests;

public sealed class CliAndSecurityContractTests
{
    [Fact]
    public void Parse_AcceptsExactThreeStrictCliModes()
    {
        var service = DesktopServiceArguments.Parse(["--service"]);
        Assert.Equal(DesktopServiceMode.Service, service.Mode);
        Assert.Null(service.PipeName);
        Assert.Null(service.SessionId);
        Assert.Null(service.SharedRootPath);

        var sessionHost = DesktopServiceArguments.Parse(
        [
            "--session-host",
            "--pipe",
            "JTSDesktopHost-0123456789abcdef0123456789abcdef",
            "--session",
            "1",
        ]);
        Assert.Equal(DesktopServiceMode.SessionHost, sessionHost.Mode);
        Assert.Equal("JTSDesktopHost-0123456789abcdef0123456789abcdef", sessionHost.PipeName);
        Assert.Equal(1, sessionHost.SessionId);
        Assert.Null(sessionHost.SharedRootPath);

        var sharedPath = Path.Combine(Path.GetTempPath(), "jts-shared-test");
        var userAgent = DesktopServiceArguments.Parse(
        [
            "--user-agent",
            "--pipe",
            "JTSDesktopUser-fedcba9876543210fedcba9876543210",
            "--session",
            "2",
            "--shared-root",
            sharedPath,
        ]);
        Assert.Equal(DesktopServiceMode.UserAgent, userAgent.Mode);
        Assert.Equal("JTSDesktopUser-fedcba9876543210fedcba9876543210", userAgent.PipeName);
        Assert.Equal(2, userAgent.SessionId);
        Assert.Equal(Path.GetFullPath(sharedPath), userAgent.SharedRootPath);
    }

    [Theory]
    [InlineData("")]
    [InlineData("--SERVICE")]
    [InlineData("--console")]
    [InlineData("--service|--extra")]
    [InlineData("--session-host|--pipe|JTSDesktopHost-1")]
    [InlineData("--session-host|--session|1|--pipe|JTSDesktopHost-1")]
    [InlineData("--session-host|--pipe|JTSDesktopHost-1|--session|0")]
    [InlineData("--session-host|--pipe|JTSDesktopHost-1|--session|-1")]
    [InlineData("--session-host|--pipe|JTSDesktopHost-1|--session|01")]
    [InlineData("--session-host|--pipe|JTSDesktopHost-1|--session|+1")]
    [InlineData(@"--session-host|--pipe|\\.\pipe\JTSDesktopHost-1|--session|1")]
    [InlineData(@"--session-host|--pipe|\\10.0.0.1\pipe\evil|--session|1")]
    [InlineData("--session-host|--pipe|../evil|--session|1")]
    [InlineData("--session-host|--pipe|..|--session|1")]
    [InlineData(@"--user-agent|--pipe|JTSDesktopUser-1|--session|1|--shared-root|relative\path")]
    [InlineData(@"--user-agent|--pipe|JTSDesktopUser-1|--session|1|--shared-root|\\server\share\root")]
    [InlineData(@"--user-agent|--pipe|JTSDesktopUser-1|--session|0|--shared-root|C:\ProgramData\JTS")]
    public void Parse_RejectsInvalidOrAmbiguousCliInvocationsFailClosed(string pipeSeparatedArgs)
    {
        var argv = string.IsNullOrEmpty(pipeSeparatedArgs)
            ? Array.Empty<string>()
            : pipeSeparatedArgs.Split('|');
        Assert.Throws<ArgumentException>(() => DesktopServiceArguments.Parse(argv));
    }

    [Theory]
    [InlineData("S-1-5-18", 1, 1)]
    [InlineData("S-1-5-19", 1, 1)]
    [InlineData("S-1-5-20", 1, 1)]
    [InlineData("S-1-5-21-111111-222222-333333-1001", 0, 0)]
    [InlineData("S-1-5-21-111111-222222-333333-1001", 1, 2)]
    public void UserAgentRunner_VerifyProcessIdentityOrThrow_FailsClosedOnSystemOrSessionMismatch(
        string actualSid,
        int actualSessionId,
        int expectedSessionId)
    {
        var fakeProvider = new FixedIdentityProvider(actualSid, actualSessionId);
        Assert.Throws<UnauthorizedAccessException>(() =>
            UserAgentRunner.VerifyProcessIdentityOrThrow(expectedSessionId, fakeProvider));
    }

    [Fact]
    public void CrossSessionLaunchPrivileges_IncludeTcbAssignPrimaryTokenAndIncreaseQuota()
    {
        Assert.Equal(
            ["SeTcbPrivilege", "SeAssignPrimaryTokenPrivilege", "SeIncreaseQuotaPrivilege"],
            Win32TokenHelpers.CrossSessionLaunchPrivileges);

        // Enabling present privileges on current process token must never throw even under non-elevated test users.
        Win32TokenHelpers.EnableCurrentProcessPrivilegesIfPresent("SeChangeNotifyPrivilege");
        Win32TokenHelpers.EnableCurrentProcessPrivilegesIfPresent(Win32TokenHelpers.CrossSessionLaunchPrivileges);
    }

    [Fact]
    public void BrokerPipeDacl_GrantsAccessOnlyToLocalSystemAndConfiguredAuthoritySid()
    {
        const string AuthoritySid = "S-1-5-21-111111111-222222222-333333333-1005";
        var sddl = DesktopNamedPipeSecurity.BuildBrokerPipeSddl(AuthoritySid);
        Assert.Equal($"D:P(A;;GA;;;S-1-5-18)(A;;0x0012019B;;;{AuthoritySid})", sddl);

        Assert.True(DesktopNamedPipeSecurity.ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl,
            1u,
            out var sdPtr,
            out var sdSize));
        try
        {
            var rawBytes = new byte[sdSize];
            Marshal.Copy(sdPtr, rawBytes, 0, (int)sdSize);
            var parsed = new RawSecurityDescriptor(rawBytes, 0);

            // Must be protected from DACL inheritance and contain ONLY S-1-5-18 + AuthoritySid.
            Assert.NotEqual(ControlFlags.None, parsed.ControlFlags & ControlFlags.DiscretionaryAclProtected);
            Assert.NotNull(parsed.DiscretionaryAcl);
            Assert.Equal(2, parsed.DiscretionaryAcl!.Count);

            var aces = parsed.DiscretionaryAcl.Cast<CommonAce>().ToArray();
            var systemAce = Assert.Single(aces, a => a.SecurityIdentifier.Value == "S-1-5-18");
            var authorityAce = Assert.Single(aces, a => a.SecurityIdentifier.Value == AuthoritySid);

            Assert.Equal(AceQualifier.AccessAllowed, systemAce.AceQualifier);
            Assert.Equal(AceQualifier.AccessAllowed, authorityAce.AceQualifier);

            // AuthoritySid MUST NOT have FILE_CREATE_PIPE_INSTANCE (0x4), WRITE_DAC (0x40000), or WRITE_OWNER (0x80000).
            Assert.Equal((int)DesktopNamedPipeSecurity.PipeClientAccessMask, authorityAce.AccessMask);
            Assert.Equal(0, authorityAce.AccessMask & 0x00000004);
            Assert.Equal(0, authorityAce.AccessMask & 0x00040000);
            Assert.Equal(0, authorityAce.AccessMask & 0x00080000);
        }
        finally
        {
            _ = DesktopNamedPipeSecurity.LocalFree(sdPtr);
        }

        // Broad or LocalSystem SIDs are rejected as AuthoritySid.
        Assert.Throws<ArgumentException>(() => DesktopNamedPipeSecurity.BuildBrokerPipeSddl("S-1-5-18"));
        Assert.Throws<ArgumentException>(() => DesktopNamedPipeSecurity.BuildBrokerPipeSddl("S-1-1-0"));
        Assert.Throws<ArgumentException>(() => DesktopNamedPipeSecurity.BuildBrokerPipeSddl("S-1-5-11"));
        Assert.Throws<ArgumentException>(() => DesktopNamedPipeSecurity.BuildBrokerPipeSddl("S-1-5-32-545"));
    }

    [Fact]
    public void DesktopAuthorityConfig_SupportsSchemaV1AndV2AndRejectsMalformedOrDuplicateKeys()
    {
        const string ValidSid = "S-1-5-21-100000001-200000002-300000003-1002";
        const string WorkerSid = "S-1-5-21-100000001-200000002-300000003-1003";
        const string EnrollmentId = "11111111-2222-3333-4444-555555555555";
        var deviceId = new string('a', 64);

        using var controllerKey = System.Security.Cryptography.ECDsa.Create(System.Security.Cryptography.ECCurve.NamedCurves.nistP256);
        var controllerSpki = Convert.ToBase64String(controllerKey.ExportSubjectPublicKeyInfo());

        var v1Json = $$"""
            {
              "schemaVersion": 1,
              "enabled": true,
              "enrollmentId": "{{EnrollmentId}}",
              "deviceId": "{{deviceId}}",
              "authoritySid": "{{ValidSid}}",
              "relayOrigin": "https://relay.example:8443/",
              "worker": {
                "accountName": ".\\JTSWorker25",
                "accountSid": "{{WorkerSid}}",
                "executablePath": "C:\\Program Files\\JTS Terminal\\JTS.WindowsCompanion.WorkerRunner.exe"
              }
            }
            """;
        var v1 = Encoding.UTF8.GetBytes(v1Json);
        var parsedV1 = DesktopAuthorityConfig.Parse(v1);
        Assert.Equal(1, parsedV1.SchemaVersion);
        Assert.Equal(ValidSid, parsedV1.AuthoritySid);
        Assert.Equal("JTSCompanionDesktopBroker25", parsedV1.DesktopServicePipeName);
        Assert.Equal("JTSCompanionDesktopBroker25", parsedV1.DesktopBrokerPipe);
        Assert.Null(parsedV1.LanDirect);

        var v2NullLanJson = $$"""
            {
              "schemaVersion": 2,
              "enabled": true,
              "enrollmentId": "{{EnrollmentId}}",
              "deviceId": "{{deviceId}}",
              "authoritySid": "{{ValidSid}}",
              "relayOrigin": "https://relay.example:8443/",
              "worker": {
                "accountName": ".\\JTSWorker25",
                "accountSid": "{{WorkerSid}}",
                "executablePath": "C:\\Program Files\\JTS Terminal\\JTS.WindowsCompanion.WorkerRunner.exe"
              },
              "desktopBrokerPipe": "JTSCompanionDesktopBroker25Custom",
              "lanDirect": null
            }
            """;
        var parsedV2Null = DesktopAuthorityConfig.Parse(Encoding.UTF8.GetBytes(v2NullLanJson));
        Assert.Equal(2, parsedV2Null.SchemaVersion);
        Assert.Equal(ValidSid, parsedV2Null.AuthoritySid);
        Assert.Equal("JTSCompanionDesktopBroker25Custom", parsedV2Null.DesktopServicePipeName);
        Assert.Null(parsedV2Null.LanDirect);

        var v2LanJson = $$$"""
            {
              "schemaVersion": 2,
              "enabled": true,
              "enrollmentId": "{{{EnrollmentId}}}",
              "deviceId": "{{{deviceId}}}",
              "authoritySid": "{{{ValidSid}}}",
              "relayOrigin": "https://192.168.1.50:8443/",
              "worker": {
                "accountName": ".\\JTSWorker25",
                "accountSid": "{{{WorkerSid}}}",
                "executablePath": "C:\\Program Files\\JTS Terminal\\JTS.WindowsCompanion.WorkerRunner.exe"
              },
              "desktopBrokerPipe": "JTSCompanionDesktopBroker25Custom",
              "lanDirect": {
                "enabled": true,
                "bindAddress": "0.0.0.0",
                "port": 8443,
                "allowPublicInterfaces": false,
                "admittedControllerSpkis": ["{{{controllerSpki}}}"]
              }
            }
            """;
        var parsedV2 = DesktopAuthorityConfig.Parse(Encoding.UTF8.GetBytes(v2LanJson));
        Assert.Equal(2, parsedV2.SchemaVersion);
        Assert.Equal(ValidSid, parsedV2.AuthoritySid);
        Assert.Equal("JTSCompanionDesktopBroker25Custom", parsedV2.DesktopServicePipeName);
        Assert.NotNull(parsedV2.LanDirect);
        Assert.True(parsedV2.LanDirect!.Enabled);
        Assert.Equal("0.0.0.0", parsedV2.LanDirect.BindAddress.ToString());
        Assert.Equal(8443, parsedV2.LanDirect.Port);
        Assert.False(parsedV2.LanDirect.AllowPublicInterfaces);
        Assert.Equal(controllerSpki, Assert.Single(parsedV2.LanDirect.AdmittedControllerSpkis));

        // Reject disabled route, built-in administrator RID 500, LocalSystem, duplicate keys, BOM, missing v2 fields, and unsafe pipe/LAN options.
        Assert.Throws<IOException>(() => DesktopAuthorityConfig.Parse(
            Encoding.UTF8.GetBytes(v1Json.Replace("\"enabled\": true", "\"enabled\": false", StringComparison.Ordinal))));
        Assert.Throws<IOException>(() => DesktopAuthorityConfig.Parse(
            Encoding.UTF8.GetBytes(v1Json.Replace(ValidSid, "S-1-5-21-1-2-3-500", StringComparison.Ordinal))));
        Assert.Throws<IOException>(() => DesktopAuthorityConfig.Parse(
            Encoding.UTF8.GetBytes(v1Json.Replace(ValidSid, "S-1-5-18", StringComparison.Ordinal))));
        Assert.Throws<IOException>(() => DesktopAuthorityConfig.Parse(
            Encoding.UTF8.GetBytes(v1Json.Replace(ValidSid, WorkerSid, StringComparison.Ordinal))));
        Assert.Throws<IOException>(() => DesktopAuthorityConfig.Parse(
            Encoding.UTF8.GetBytes(v1Json.Replace("\"schemaVersion\": 1", "\"schemaVersion\": 1, \"schemaVersion\": 1", StringComparison.Ordinal))));
        Assert.Throws<IOException>(() => DesktopAuthorityConfig.Parse(
            [0xEF, 0xBB, 0xBF, .. v1]));
        Assert.Throws<IOException>(() => DesktopAuthorityConfig.Parse(
            Encoding.UTF8.GetBytes(v2NullLanJson.Replace("JTSCompanionDesktopBroker25Custom", @"\\remote\pipe\bad", StringComparison.Ordinal))));
        Assert.Throws<IOException>(() => DesktopAuthorityConfig.Parse(
            Encoding.UTF8.GetBytes(v2LanJson.Replace("\"port\": 8443", "\"port\": 0", StringComparison.Ordinal))));
        Assert.Throws<IOException>(() => DesktopAuthorityConfig.Parse(
            Encoding.UTF8.GetBytes(v2LanJson.Replace("\"0.0.0.0\"", "\"12345\"", StringComparison.Ordinal))));
        Assert.Throws<IOException>(() => DesktopAuthorityConfig.Parse(
            Encoding.UTF8.GetBytes(v2LanJson.Replace($"[\"{controllerSpki}\"]", $"[\"{controllerSpki}\", \"{controllerSpki}\"]", StringComparison.Ordinal))));
    }

    [Fact]
    public void DesktopBrokerWire_RoundTripsExactHandshakeJsonAndRejectsInvalidPayloads()
    {
        var owner = new string('a', 64);
        var target = new string('b', 64);
        var pairingId = Guid.Parse("11111111-2222-3333-4444-555555555555");
        var controlGrantId = Guid.Parse("22222222-3333-4444-5555-666666666666");
        var desktopGrantId = Guid.Parse("33333333-4444-5555-6666-777777777777");

        var openBytes = DesktopBrokerWire.EncodeOpenSessionRequest(new DesktopBrokerOpenSessionRequest(
            owner,
            pairingId,
            controlGrantId,
            desktopGrantId,
            target));
        var parsedOpen = DesktopBrokerWire.ParseRequest(openBytes);
        Assert.Equal("openSession", parsedOpen.Command);
        Assert.NotNull(parsedOpen.OpenSession);
        Assert.Equal(owner, parsedOpen.OpenSession!.OwnerDeviceId);
        Assert.Equal(pairingId, parsedOpen.OpenSession.PairingId);
        Assert.Equal(controlGrantId, parsedOpen.OpenSession.ControlGrantId);
        Assert.Equal(desktopGrantId, parsedOpen.OpenSession.DesktopGrantId);
        Assert.Equal(target, parsedOpen.OpenSession.TargetBinding);

        var revokeNullBytes = DesktopBrokerWire.EncodeRevokeAndDrainRequest(
            new DesktopBrokerRevokeAndDrainRequest(owner, PairingId: null));
        Assert.Equal(
            $$"""{"version":1,"command":"revokeAndDrain","ownerDeviceId":"{{owner}}","pairingId":null}""",
            Encoding.UTF8.GetString(revokeNullBytes));
        var parsedRevokeNull = DesktopBrokerWire.ParseRequest(revokeNullBytes);
        Assert.Equal("revokeAndDrain", parsedRevokeNull.Command);
        Assert.Null(parsedRevokeNull.RevokeAndDrain!.PairingId);

        var okBytes = DesktopBrokerWire.EncodeResponse(DesktopBrokerHandshakeResponse.Success());
        Assert.Equal("""{"version":1,"ok":true,"errorCode":null}""", Encoding.UTF8.GetString(okBytes));
        var parsedOk = DesktopBrokerWire.ParseResponse(okBytes);
        Assert.True(parsedOk.Ok);
        Assert.Null(parsedOk.ErrorCode);

        // Reject uppercase UUID, unknown key, duplicate key, and BOM.
        Assert.Throws<DesktopProtocolException>(() => DesktopBrokerWire.ParseRequest(
            Encoding.UTF8.GetBytes($$"""{"version":1,"command":"revokeAndDrain","ownerDeviceId":"{{owner}}","pairingId":"11111111-2222-3333-4444-55555555555A"}""")));
        Assert.Throws<DesktopProtocolException>(() => DesktopBrokerWire.ParseRequest(
            Encoding.UTF8.GetBytes($$"""{"version":1,"command":"revokeAndDrain","ownerDeviceId":"{{owner}}","pairingId":null,"extra":1}""")));
        Assert.Throws<DesktopProtocolException>(() => DesktopBrokerWire.ParseRequest(
            [0xEF, 0xBB, 0xBF, .. revokeNullBytes]));
    }

    [Fact]
    public async Task RealCompiledExecutable_FailsClosedOnInvalidCliAndMismatchedUserAgentSessionId()
    {
        var exePath = Path.Combine(AppContext.BaseDirectory, "JTS.WindowsCompanion.DesktopService.exe");
        Assert.True(File.Exists(exePath), $"Expected compiled executable at {exePath}");

        using (var badCli = Process.Start(new ProcessStartInfo(exePath, "--unknown-switch")
        {
            CreateNoWindow = true,
            UseShellExecute = false,
            RedirectStandardError = true,
        })!)
        {
            await badCli.WaitForExitAsync();
            Assert.Equal(11, badCli.ExitCode);
        }

        var mismatchedSession = Process.GetCurrentProcess().SessionId + 99;
        var tempShared = Path.Combine(Path.GetTempPath(), $"jts-cli-test-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempShared);
        try
        {
            using var badSession = Process.Start(new ProcessStartInfo(exePath)
            {
                ArgumentList =
                {
                    "--user-agent",
                    "--pipe",
                    $"JTSDesktopUser-{Guid.NewGuid():N}",
                    "--session",
                    mismatchedSession.ToString(System.Globalization.CultureInfo.InvariantCulture),
                    "--shared-root",
                    tempShared,
                },
                CreateNoWindow = true,
                UseShellExecute = false,
                RedirectStandardError = true,
            })!;

            await badSession.WaitForExitAsync();
            Assert.Equal(72, badSession.ExitCode);
        }
        finally
        {
            if (Directory.Exists(tempShared))
            {
                Directory.Delete(tempShared, recursive: true);
            }
        }
    }

    private sealed class FixedIdentityProvider(string sid, int sessionId) : IUserIdentityProvider
    {
        public InteractiveUserIdentity GetCurrentIdentity() => new(sid, sessionId);
    }
}
