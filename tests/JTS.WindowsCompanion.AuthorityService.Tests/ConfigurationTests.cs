using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Xunit;

namespace JTS.WindowsCompanion.AuthorityService.Tests;

public sealed class ConfigurationTests
{
    internal const string Json = """
        {"schemaVersion":1,"enabled":true,"enrollmentId":"11111111-2222-3333-4444-555555555555",
         "deviceId":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
         "authoritySid":"S-1-5-21-111-222-333-1001","relayOrigin":"https://relay.example:8443/",
         "worker":{"accountName":".\\JTSWorker25","accountSid":"S-1-5-21-111-222-333-1002",
                   "executablePath":"C:\\Program Files\\JTS Terminal\\JTS.WindowsCompanion.WorkerRunner.exe"}}
        """;

    internal const string JsonV2 = """
        {"schemaVersion":2,"enabled":true,"enrollmentId":"11111111-2222-3333-4444-555555555555",
         "deviceId":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
         "authoritySid":"S-1-5-21-111-222-333-1001","relayOrigin":"https://192.168.1.25:8443/",
         "worker":{"accountName":".\\JTSWorker25","accountSid":"S-1-5-21-111-222-333-1002",
                   "executablePath":"C:\\Program Files\\JTS Terminal\\JTS.WindowsCompanion.WorkerRunner.exe"},
         "desktopBrokerPipe":"JTSCompanionDesktopBroker25",
         "lanDirect":{"enabled":true,"bindAddress":"0.0.0.0","port":8443,"allowPublicInterfaces":false,"admittedControllerSpkis":[]}}
        """;

    [Fact]
    public void ExplicitCompleteConfigurationParsesWithoutCreatingAnything()
    {
        var config = Parse(Json);
        Assert.Equal(1, config.SchemaVersion);
        Assert.Equal("relay.example", config.RelayOrigin.Host);
        Assert.Equal(8443, config.RelayOrigin.Port);
        Assert.NotEqual(config.AuthoritySid, config.Worker.AccountSid);
        Assert.Equal("JTSCompanionDesktopBroker25", config.DesktopBrokerPipe);
        Assert.Null(config.LanDirect);
        Assert.Equal("JTSCompanionAuthority25", AuthorityConfiguration.ServiceName);
    }

    [Fact]
    public void SchemaV2SupportsNullOrFullLanDirectObjectAndCanonicalSpkis()
    {
        var spki1 = CreateSpki(out _);
        var spki2 = CreateSpki(out _);

        var node = JsonNode.Parse(JsonV2)!;
        node["desktopBrokerPipe"] = "JTSCompanionDesktopBroker25Custom";
        node["lanDirect"]!["admittedControllerSpkis"] = new JsonArray(spki1, spki2);

        var config = Parse(node.ToJsonString());
        Assert.Equal(2, config.SchemaVersion);
        Assert.Equal("JTSCompanionDesktopBroker25Custom", config.DesktopBrokerPipe);
        Assert.NotNull(config.LanDirect);
        Assert.True(config.LanDirect!.Enabled);
        Assert.Equal(IPAddress.Any, config.LanDirect.BindAddress);
        Assert.Equal(8443, config.LanDirect.Port);
        Assert.False(config.LanDirect.AllowPublicInterfaces);
        Assert.Equal([spki1, spki2], config.LanDirect.AdmittedControllerSpkis);

        // Null lanDirect is also valid in schemaVersion 2
        node["lanDirect"] = null;
        var nullLanConfig = Parse(node.ToJsonString());
        Assert.Equal(2, nullLanConfig.SchemaVersion);
        Assert.Equal("JTSCompanionDesktopBroker25Custom", nullLanConfig.DesktopBrokerPipe);
        Assert.Null(nullLanConfig.LanDirect);

        // IPv6 bind literals ("::" and "::1") parse cleanly
        var ipv6Node = JsonNode.Parse(JsonV2)!;
        ipv6Node["lanDirect"]!["bindAddress"] = "::";
        Assert.Equal(IPAddress.IPv6Any, Parse(ipv6Node.ToJsonString()).LanDirect!.BindAddress);
    }

    [Fact]
    public void AuthorityJsonExampleMatchesSchemaVersion2Shape()
    {
        var examplePath = FindExampleFilePath();
        var node = JsonNode.Parse(File.ReadAllBytes(examplePath))!.AsObject();
        Assert.Equal(2, node["schemaVersion"]!.GetValue<int>());
        Assert.False(node["enabled"]!.GetValue<bool>());
        Assert.False(node["lanDirect"]!["enabled"]!.GetValue<bool>());

        // Populating runtime installation fields makes the example parse cleanly
        node["enabled"] = true;
        node["enrollmentId"] = "11111111-2222-3333-4444-555555555555";
        node["deviceId"] = new string('b', 64);
        node["authoritySid"] = "S-1-5-21-111-222-333-1001";
        node["worker"]!["accountSid"] = "S-1-5-21-111-222-333-1002";

        var parsed = Parse(node.ToJsonString());
        Assert.Equal(2, parsed.SchemaVersion);
        Assert.Equal("JTSCompanionDesktopBroker25", parsed.DesktopBrokerPipe);
        Assert.NotNull(parsed.LanDirect);
        Assert.False(parsed.LanDirect!.Enabled);
        Assert.Equal(49872, parsed.LanDirect.Port);
    }

    [Theory]
    [InlineData("http://relay.example/")]
    [InlineData("http://127.0.0.1/")]
    [InlineData("https://user:password@relay.example/")]
    [InlineData("https://relay.example/path")]
    [InlineData("https://relay.example/?token=secret")]
    [InlineData("https://relay.example/#part")]
    [InlineData("file:///tmp/relay")]
    [InlineData("/relative")]
    public void UnsafeOrNonOriginRelayLocationsAreRejected(string origin)
    {
        var json = JsonNode.Parse(Json)!; json["relayOrigin"] = origin;
        Assert.Throws<AuthorityException>(() => Parse(json.ToJsonString()));
    }

    [Theory]
    [InlineData("version-0")]
    [InlineData("version-3")]
    [InlineData("v2-missing-new-fields")]
    [InlineData("v1-with-v2-fields")]
    [InlineData("disabled")]
    [InlineData("empty-id")]
    [InlineData("bad-id")]
    [InlineData("device")]
    [InlineData("authority-builtin")]
    [InlineData("same-account")]
    [InlineData("unknown")]
    [InlineData("worker-unknown")]
    [InlineData("missing")]
    [InlineData("worker-unc")]
    [InlineData("worker-builtin")]
    [InlineData("worker-other-exe")]
    public void IncompleteDisabledOrExpandedPolicyIsRejected(string kind)
    {
        var json = JsonNode.Parse(Json)!;
        switch (kind)
        {
            case "version-0": json["schemaVersion"] = 0; break;
            case "version-3": json["schemaVersion"] = 3; break;
            case "v2-missing-new-fields": json["schemaVersion"] = 2; break;
            case "v1-with-v2-fields": json["desktopBrokerPipe"] = "JTSCompanionDesktopBroker25"; break;
            case "disabled": json["enabled"] = false; break;
            case "empty-id": json["enrollmentId"] = Guid.Empty.ToString("D"); break;
            case "bad-id": json["enrollmentId"] = "abc"; break;
            case "device": json["deviceId"] = new string('A', 64); break;
            case "authority-builtin": json["authoritySid"] = "S-1-5-18"; break;
            case "same-account": json["worker"]!["accountSid"] = json["authoritySid"]!.GetValue<string>(); break;
            case "unknown": json["ignoreTlsErrors"] = true; break;
            case "worker-unknown": json["worker"]!["password"] = "not-accepted"; break;
            case "missing": json.AsObject().Remove("deviceId"); break;
            case "worker-unc": json["worker"]!["executablePath"] = @"\\server\share\JTS.WindowsCompanion.WorkerRunner.exe"; break;
            case "worker-builtin": json["worker"]!["accountSid"] = "S-1-5-20"; break;
            case "worker-other-exe": json["worker"]!["executablePath"] = @"C:\Windows\System32\cmd.exe"; break;
        }
        Assert.Throws<AuthorityException>(() => Parse(json.ToJsonString()));
    }

    [Theory]
    [InlineData("pipe-empty")]
    [InlineData("pipe-backslash")]
    [InlineData("pipe-slash")]
    [InlineData("pipe-dotdot")]
    [InlineData("pipe-too-long")]
    [InlineData("lan-missing-field")]
    [InlineData("lan-extra-field")]
    [InlineData("lan-port-zero")]
    [InlineData("lan-port-65536")]
    [InlineData("lan-bind-integer")]
    [InlineData("lan-bind-shorthand")]
    [InlineData("lan-bind-broadcast")]
    [InlineData("lan-bind-multicast")]
    [InlineData("lan-bind-scoped-v6")]
    [InlineData("lan-spki-duplicate")]
    [InlineData("lan-spki-self")]
    [InlineData("lan-spki-p384")]
    [InlineData("lan-spki-noncanonical-b64")]
    [InlineData("lan-spki-too-many")]
    public void InvalidSchemaV2PipeOrLanDirectFieldsFailClosed(string kind)
    {
        var json = JsonNode.Parse(JsonV2)!;
        var lan = json["lanDirect"]!.AsObject();
        switch (kind)
        {
            case "pipe-empty": json["desktopBrokerPipe"] = ""; break;
            case "pipe-backslash": json["desktopBrokerPipe"] = @"\\.\pipe\bad"; break;
            case "pipe-slash": json["desktopBrokerPipe"] = "bad/pipe"; break;
            case "pipe-dotdot": json["desktopBrokerPipe"] = ".."; break;
            case "pipe-too-long": json["desktopBrokerPipe"] = new string('p', 129); break;
            case "lan-missing-field": lan.Remove("allowPublicInterfaces"); break;
            case "lan-extra-field": lan["unexpected"] = true; break;
            case "lan-port-zero": lan["port"] = 0; break;
            case "lan-port-65536": lan["port"] = 65536; break;
            case "lan-bind-integer": lan["bindAddress"] = "2130706433"; break;
            case "lan-bind-shorthand": lan["bindAddress"] = "127.1"; break;
            case "lan-bind-broadcast": lan["bindAddress"] = "255.255.255.255"; break;
            case "lan-bind-multicast": lan["bindAddress"] = "224.0.0.1"; break;
            case "lan-bind-scoped-v6": lan["bindAddress"] = "fe80::1%2"; break;
            case "lan-spki-duplicate":
            {
                var s = CreateSpki(out _);
                lan["admittedControllerSpkis"] = new JsonArray(s, s);
                break;
            }
            case "lan-spki-self":
            {
                var selfSpki = CreateSpki(out var selfId);
                json["deviceId"] = selfId;
                lan["admittedControllerSpkis"] = new JsonArray(selfSpki);
                break;
            }
            case "lan-spki-p384":
            {
                using var p384 = ECDsa.Create(ECCurve.NamedCurves.nistP384);
                lan["admittedControllerSpkis"] = new JsonArray(Convert.ToBase64String(p384.ExportSubjectPublicKeyInfo()));
                break;
            }
            case "lan-spki-noncanonical-b64":
            {
                var s = CreateSpki(out _);
                lan["admittedControllerSpkis"] = new JsonArray(" " + s);
                break;
            }
            case "lan-spki-too-many":
            {
                var arr = new JsonArray();
                for (var i = 0; i < 33; i++) arr.Add(CreateSpki(out _));
                lan["admittedControllerSpkis"] = arr;
                break;
            }
        }
        Assert.Throws<AuthorityException>(() => Parse(json.ToJsonString()));
    }

    [Theory]
    [InlineData("\"schemaVersion\":1", "\"schemaVersion\":1,\"schemaVersion\":1")]
    [InlineData("\"accountName\":", "\"accountSid\":\"S-1-5-18\",\"accountName\":")]
    public void DuplicatePropertiesAreNotLastValueWins(string from, string to)
        => Assert.Throws<AuthorityException>(() => Parse(Json.Replace(from, to, StringComparison.Ordinal)));

    [Fact]
    public void MalformedEncodingTypesBomAndOversizedInputFailClosed()
    {
        var validBytes = Encoding.UTF8.GetBytes(Json);
        byte[] bomPrefixed = [0xEF, 0xBB, 0xBF, .. validBytes];
        foreach (var bytes in new[] { Array.Empty<byte>(), new byte[16385], new byte[] { 0xff, 0xff }, bomPrefixed, Encoding.UTF8.GetBytes("[]"), Encoding.UTF8.GetBytes("{\"schemaVersion\":") })
            Assert.Throws<AuthorityException>(() => AuthorityConfiguration.Parse(bytes));
        Assert.Throws<AuthorityException>(() => Parse(Json.Replace("\"enabled\":true", "\"enabled\":\"true\"", StringComparison.Ordinal)));
    }

    private static string CreateSpki(out string deviceId)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var spki = key.ExportSubjectPublicKeyInfo();
        deviceId = Convert.ToHexStringLower(SHA256.HashData(spki));
        return Convert.ToBase64String(spki);
    }

    private static string FindExampleFilePath()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            var candidate = Path.Combine(dir.FullName, "src", "JTS.WindowsCompanion.AuthorityService", "authority.json.example");
            if (File.Exists(candidate))
                return candidate;
            dir = dir.Parent;
        }
        throw new FileNotFoundException("Unable to locate authority.json.example.");
    }

    private static AuthorityConfiguration Parse(string json) => AuthorityConfiguration.Parse(Encoding.UTF8.GetBytes(json));
}
