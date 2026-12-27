using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Xunit;

namespace JTS.WindowsCompanion.UnattendedInstallation.Tests;

public sealed class UpgradeConfigurationTests
{
    [Fact]
    public void DefaultLanDirectPortIs49872AndLegacyPortIs8443()
    {
        Assert.Equal(49872, LanDirectInstallationOptions.DefaultPort);
        Assert.Equal(8443, LanDirectInstallationOptions.LegacyPort);
    }

    [Fact]
    public void WorkerProfileDirectorySddl_GrantsFullControlOnlyToSystemAdminsAndWorkerSid()
    {
        const string authoritySid = "S-1-5-21-123456789-234567890-345678901-1005";
        const string workerSid = "S-1-5-21-123456789-234567890-345678901-1006";
        var sddl = InstallationPublishedContract.BuildWorkerProfileDirectorySddl(workerSid);
        Assert.Equal($"O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{workerSid})", sddl);
        Assert.DoesNotContain(authoritySid, sddl, StringComparison.Ordinal);
        Assert.DoesNotContain(";;;IU", sddl, StringComparison.Ordinal);
    }

    [Fact]
    public void UpgradesLegacy8443V2AndV1ConfigurationsToPort49872PreservingIdentityAndAccounts()
    {
        var enrollmentId = Guid.Parse("a1b2c3d4-e5f6-4789-abcd-0123456789ab");
        var workerName = LocalAccountIdentity.AccountName(enrollmentId, "worker");
        var deviceId = new string('a', 64);
        var authoritySid = "S-1-5-21-123456789-234567890-345678901-1005";
        var workerSid = "S-1-5-21-123456789-234567890-345678901-1006";
        var programDir = Path.Combine(@"C:\Program Files\JTS Terminal\Companion25", enrollmentId.ToString("D"));

        // Case A: Legacy :8443 schemaVersion 2 -> :49872 schemaVersion 2
        var legacy8443Json = $$"""
            {
              "schemaVersion": 2,
              "enabled": true,
              "enrollmentId": "{{enrollmentId:D}}",
              "deviceId": "{{deviceId}}",
              "authoritySid": "{{authoritySid}}",
              "relayOrigin": "https://192.168.1.50:8443/",
              "worker": {
                "accountName": ".\\{{workerName}}",
                "accountSid": "{{workerSid}}",
                "executablePath": "C:\\Program Files\\JTS Terminal\\Companion25\\{{enrollmentId:D}}\\JTS.WindowsCompanion.WorkerRunner.exe"
              },
              "desktopBrokerPipe": "JTSCompanionDesktopBroker25",
              "lanDirect": {
                "enabled": true,
                "bindAddress": "0.0.0.0",
                "port": 8443,
                "allowPublicInterfaces": false,
                "admittedControllerSpkis": []
              }
            }
            """;

        var parsed8443 = ExistingAuthorityConfiguration.Parse(Encoding.UTF8.GetBytes(legacy8443Json));
        Assert.Equal(2, parsed8443.SchemaVersion);
        Assert.NotNull(parsed8443.LanDirect);
        Assert.Equal(8443, parsed8443.LanDirect!.Port);

        var target49872 = new LanDirectInstallationOptions(
            Enabled: true,
            BindAddress: "0.0.0.0",
            Port: LanDirectInstallationOptions.DefaultPort,
            AllowPublicInterfaces: false,
            AdmittedControllerSpkis: []);
        var upgradedBytes = parsed8443.SerializeUpgradedV2(new Uri("https://192.168.1.50:49872/"), target49872, programDir);
        var reparsed = ExistingAuthorityConfiguration.Parse(upgradedBytes);

        Assert.Equal(2, reparsed.SchemaVersion);
        Assert.Equal(enrollmentId, reparsed.EnrollmentId);
        Assert.Equal(deviceId, reparsed.DeviceId);
        Assert.Equal(authoritySid, reparsed.AuthoritySid);
        Assert.Equal(workerSid, reparsed.WorkerAccountSid);
        Assert.Equal("https://192.168.1.50:49872/", reparsed.RelayOrigin);
        Assert.NotNull(reparsed.LanDirect);
        Assert.True(reparsed.LanDirect!.Enabled);
        Assert.Equal(49872, reparsed.LanDirect.Port);
        Assert.Equal("0.0.0.0", reparsed.LanDirect.BindAddress);

        // Case B: Legacy schemaVersion 1 -> schemaVersion 2 with default DesktopBrokerPipe & port 49872
        var v1Json = $$"""
            {
              "schemaVersion": 1,
              "enabled": true,
              "enrollmentId": "{{enrollmentId:D}}",
              "deviceId": "{{deviceId}}",
              "authoritySid": "{{authoritySid}}",
              "relayOrigin": "https://relay.jts.example.com/",
              "worker": {
                "accountName": ".\\{{workerName}}",
                "accountSid": "{{workerSid}}",
                "executablePath": "C:\\Program Files\\JTS Terminal\\Companion25\\{{enrollmentId:D}}\\JTS.WindowsCompanion.WorkerRunner.exe"
              }
            }
            """;
        var parsedV1 = ExistingAuthorityConfiguration.Parse(Encoding.UTF8.GetBytes(v1Json));
        Assert.Equal(1, parsedV1.SchemaVersion);
        Assert.Null(parsedV1.LanDirect);

        var upgradedFromV1 = ExistingAuthorityConfiguration.Parse(
            parsedV1.SerializeUpgradedV2(new Uri("https://192.168.1.50:49872/"), target49872, programDir));
        Assert.Equal(2, upgradedFromV1.SchemaVersion);
        Assert.Equal(InstallationPublishedContract.DefaultDesktopBrokerPipe, upgradedFromV1.DesktopBrokerPipe);
        Assert.NotNull(upgradedFromV1.LanDirect);
        Assert.Equal(49872, upgradedFromV1.LanDirect!.Port);

        // Case C: Reconfigure from LAN Direct back to External Relay (lanDirect: null)
        var reconfiguredRelay = ExistingAuthorityConfiguration.Parse(
            upgradedFromV1.SerializeUpgradedV2(new Uri("https://relay.jts.example.com:8443/"), lanDirect: null, programDir));
        Assert.Equal("https://relay.jts.example.com:8443/", reconfiguredRelay.RelayOrigin);
        Assert.Null(reconfiguredRelay.LanDirect);
    }

    [Fact]
    public void ExistingAuthorityConfigurationRejectsBomDuplicatesSelfSpkiAndMismatchedWorkerAccount()
    {
        var enrollmentId = Guid.Parse("a1b2c3d4-e5f6-4789-abcd-0123456789ab");
        var workerName = LocalAccountIdentity.AccountName(enrollmentId, "worker");
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var spki = Convert.ToBase64String(key.ExportSubjectPublicKeyInfo());
        var selfDeviceId = Convert.ToHexStringLower(SHA256.HashData(Convert.FromBase64String(spki)));

        var valid = $$"""
            {
              "schemaVersion": 1,
              "enabled": true,
              "enrollmentId": "{{enrollmentId:D}}",
              "deviceId": "{{selfDeviceId}}",
              "authoritySid": "S-1-5-21-123456789-234567890-345678901-1005",
              "relayOrigin": "https://relay.jts.example.com/",
              "worker": {
                "accountName": ".\\{{workerName}}",
                "accountSid": "S-1-5-21-123456789-234567890-345678901-1006",
                "executablePath": "C:\\WorkerRunner.exe"
              }
            }
            """;

        // UTF-8 BOM rejected
        byte[] withBom = [0xEF, 0xBB, 0xBF, .. Encoding.UTF8.GetBytes(valid)];
        Assert.Throws<UnattendedInstallationException>(() => ExistingAuthorityConfiguration.Parse(withBom));

        // Self-SPKI rejected during upgrade serialization
        var parsed = ExistingAuthorityConfiguration.Parse(Encoding.UTF8.GetBytes(valid));
        var selfSpkiLan = new LanDirectInstallationOptions(true, "0.0.0.0", 49872, false, [spki]);
        Assert.Throws<UnattendedInstallationException>(() =>
            parsed.SerializeUpgradedV2(new Uri("https://192.168.1.50:49872/"), selfSpkiLan, @"C:\Program Files\JTS"));

        // Mismatched worker account name rejected
        var wrongWorker = valid.Replace(workerName, "JTS25W_000000000000", StringComparison.Ordinal);
        var parsedWrongWorker = ExistingAuthorityConfiguration.Parse(Encoding.UTF8.GetBytes(wrongWorker));
        Assert.Throws<UnattendedInstallationException>(() =>
            parsedWrongWorker.SerializeUpgradedV2(new Uri("https://192.168.1.50:49872/"), lanDirect: null, @"C:\Program Files\JTS"));
    }
}
