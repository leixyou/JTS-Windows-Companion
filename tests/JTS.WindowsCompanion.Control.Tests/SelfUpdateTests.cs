using System.Buffers.Binary;
using System.IO.Compression;
using System.IO.Pipes;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using JTS.WindowsCompanion.Control;
using JTS.WindowsCompanion.Pairing;
using JTS.WindowsCompanion.Relay;
using JTS.WindowsCompanion.Runtime;
using JTS.WindowsCompanion.Security;
using JTS.WindowsCompanion.Updates;
using Xunit;

namespace JTS.WindowsCompanion.Control.Tests;

public sealed class SelfUpdateTests : IDisposable
{
    private readonly string _tempRoot = Path.Combine(Path.GetTempPath(), $"jts-selfupdate-test-{Guid.NewGuid():N}");

    public SelfUpdateTests() => Directory.CreateDirectory(_tempRoot);

    public void Dispose()
    {
        try { if (Directory.Exists(_tempRoot)) Directory.Delete(_tempRoot, recursive: true); } catch { }
    }

    [Fact]
    public void SignedUpdateManifest_VerifiesValidEnvelope_AndRejectsTamperingRepositoryAndRollback()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var wrongKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var pubPem = key.ExportSubjectPublicKeyInfoPem();
        var wrongPubPem = wrongKey.ExportSubjectPublicKeyInfoPem();
        var fakeHash = new string('a', 64);

        var envelope = UpdateManifestTrust.SignPayload(
            key,
            UpdateManifestTrust.OfficialRepository,
            releaseId: "2.5.2",
            version: "2.5.2",
            sequence: 200,
            publishedAt: new DateTimeOffset(2026, 12, 28, 0, 0, 0, TimeSpan.Zero),
            assetName: "JTS-Windows-Companion-2.5.2-update-win-x64.zip",
            assetSha256: fakeHash,
            assetSize: 4096,
            minimumCurrentSequence: 100);

        var verified = UpdateManifestTrust.Verify(envelope, pubPem);
        Assert.Equal("2.5.2", verified.ReleaseId);
        Assert.Equal("2.5.2", verified.Version);
        Assert.Equal(200, verified.Sequence);
        Assert.Equal(UpdateManifestTrust.OfficialRepository, verified.Repository);
        Assert.True(verified.IsNewerThan(150, "2.5.1"));
        Assert.False(verified.IsNewerThan(200, "2.5.1"));
        Assert.False(verified.IsNewerThan(150, "2.5.2"));

        // Valid forward upgrade
        verified.ValidateUpgradeTarget(150, "2.5.1");

        // Anti-rollback & same-version & minimum-version checks
        Assert.Equal(SelfUpdateErrorCodes.AlreadyCurrent, Assert.Throws<SelfUpdateException>(() => verified.ValidateUpgradeTarget(200, "2.5.1")).Code);
        Assert.Equal(SelfUpdateErrorCodes.AlreadyCurrent, Assert.Throws<SelfUpdateException>(() => verified.ValidateUpgradeTarget(150, "2.5.2")).Code);
        Assert.Equal(SelfUpdateErrorCodes.RollbackRejected, Assert.Throws<SelfUpdateException>(() => verified.ValidateUpgradeTarget(201, "2.5.3")).Code);
        Assert.Equal(SelfUpdateErrorCodes.MinimumVersionRequired, Assert.Throws<SelfUpdateException>(() => verified.ValidateUpgradeTarget(99, "2.5.0")).Code);

        // Wrong signing key rejected
        Assert.Equal(SelfUpdateErrorCodes.SignatureInvalid, Assert.Throws<SelfUpdateException>(() => UpdateManifestTrust.Verify(envelope, wrongPubPem)).Code);

        // Tampered envelope rejected
        var tampered = (byte[])envelope.Clone();
        tampered[tampered.Length / 2] ^= 0x01;
        Assert.Throws<SelfUpdateException>(() => UpdateManifestTrust.Verify(tampered, pubPem));

        // Wrong repository rejected even if signed with the right key
        var wrongRepoEnvelope = UpdateManifestTrust.SignPayload(
            key,
            "evil/JTS-Windows-Companion",
            "2.5.2",
            "2.5.2",
            200,
            DateTimeOffset.UtcNow,
            "JTS-Windows-Companion-2.5.2-update-win-x64.zip",
            fakeHash,
            4096);
        Assert.Equal(SelfUpdateErrorCodes.RepositoryMismatch, Assert.Throws<SelfUpdateException>(() => UpdateManifestTrust.Verify(wrongRepoEnvelope, pubPem)).Code);
    }

    [Theory]
    [InlineData("https://api.github.com/repos/leixyou/JTS-Windows-Companion/releases/latest", true)]
    [InlineData("https://github.com/leixyou/JTS-Windows-Companion/releases/download/v2.5.1/a.zip", true)]
    [InlineData("https://objects.githubusercontent.com/github-production-release-asset-2e65be/12345", true)]
    [InlineData("https://release-assets.githubusercontent.com/github-production-release-asset/12345", true)]
    [InlineData("http://github.com/leixyou/JTS-Windows-Companion/releases/download/v2.5.1/a.zip", false)]
    [InlineData("https://github.com/other/JTS-Windows-Companion/releases/download/v2.5.1/a.zip", false)]
    [InlineData("https://api.github.com/repos/other/repo/releases/latest", false)]
    [InlineData("https://evil.example.com/a.zip", false)]
    [InlineData("https://github.com:8443/leixyou/JTS-Windows-Companion/releases/download/v2.5.1/a.zip", false)]
    [InlineData("https://user:pass@github.com/leixyou/JTS-Windows-Companion/releases/download/v2.5.1/a.zip", false)]
    [InlineData("https://127.0.0.1/a.zip", false)]
    public void UpdateManifestTrust_EnforcesStrictHostAndPathAllowlist(string url, bool expectedAllowed)
    {
        var uri = new Uri(url);
        Assert.Equal(expectedAllowed, UpdateManifestTrust.IsAllowedDownloadUri(uri));
    }

    [Fact]
    public void SafeUpdateArchiveExtractor_VerifiesDoubleSignedArchive_AndRejectsTraversalAndUnlistedFiles()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var pubPem = key.ExportSubjectPublicKeyInfoPem();

        var (zipPath, updateManifest, _) = BuildSignedUpdateBundle(key, "2.5.2", "2.5.2", sequence: 200, marker: "v2");
        var staging = Path.Combine(_tempRoot, "staging-ok");
        var inner = SafeUpdateArchiveExtractor.VerifyAndExtract(zipPath, updateManifest, staging, pubPem);
        Assert.Equal("2.5.2", inner.ReleaseId);
        Assert.True(File.Exists(Path.Combine(staging, "JTS.WindowsCompanion.DesktopService.exe")));
        Assert.False(File.Exists(Path.Combine(staging, SafeUpdateArchiveExtractor.ExcludedSetupExecutable)));

        // Path traversal entry inside a signed-hash ZIP must still be rejected
        var evilZipPath = Path.Combine(_tempRoot, "evil-traversal.zip");
        using (var zip = ZipFile.Open(evilZipPath, ZipArchiveMode.Create))
        {
            var entry = zip.CreateEntry("../evil.exe");
            using (var s = entry.Open())
                s.Write(Encoding.UTF8.GetBytes("bad"));
            foreach (var name in SafeUpdateArchiveExtractor.RequiredServiceExecutables.Append(SafeUpdateArchiveExtractor.RequiredNativeLibrary))
            {
                var okEntry = zip.CreateEntry(name);
                using (var os = okEntry.Open())
                    os.Write(Encoding.UTF8.GetBytes("ok"));
            }
        }
        var evilManifest = SignUpdateForFile(key, "2.5.2", "2.5.2", 200, evilZipPath);
        var evilStaging = Path.Combine(_tempRoot, "staging-evil");
        Assert.Equal(SelfUpdateErrorCodes.ArchiveInvalid, Assert.Throws<SelfUpdateException>(
            () => SafeUpdateArchiveExtractor.VerifyAndExtract(evilZipPath, evilManifest, evilStaging, pubPem)).Code);

        // Tampered ZIP bytes rejected before extraction
        var tamperedZip = Path.Combine(_tempRoot, "tampered.zip");
        File.Copy(zipPath, tamperedZip);
        using (var fs = new FileStream(tamperedZip, FileMode.Open, FileAccess.ReadWrite))
        {
            fs.Position = 4;
            var b = fs.ReadByte();
            fs.Position = 4;
            fs.WriteByte((byte)(b ^ 0xFF));
        }
        var tamperedStaging = Path.Combine(_tempRoot, "staging-tampered");
        Assert.Equal(SelfUpdateErrorCodes.AssetHashMismatch, Assert.Throws<SelfUpdateException>(
            () => SafeUpdateArchiveExtractor.VerifyAndExtract(tamperedZip, updateManifest, tamperedStaging, pubPem)).Code);
    }

    [Fact]
    public async Task GitHubReleaseUpdateClient_FollowsAllowedRedirect_AndBlocksEvilRedirect()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var pubPem = key.ExportSubjectPublicKeyInfoPem();
        var (zipPath, _, manifestEnvelope) = BuildSignedUpdateBundle(key, "2.5.3", "2.5.3", sequence: 300, marker: "v3");
        var zipName = Path.GetFileName(zipPath);
        var zipBytes = await File.ReadAllBytesAsync(zipPath);

        var releaseJson = JsonSerializer.SerializeToUtf8Bytes(new
        {
            draft = false,
            prerelease = false,
            assets = new object[]
            {
                new { name = "JTS-Windows-Companion-2.5.3-update.json", browser_download_url = $"https://github.com/{UpdateManifestTrust.OfficialRepository}/releases/download/v2.5.3/JTS-Windows-Companion-2.5.3-update.json" },
                new { name = zipName, browser_download_url = $"https://github.com/{UpdateManifestTrust.OfficialRepository}/releases/download/v2.5.3/{zipName}" },
            },
        });

        // 1. Valid redirect to objects.githubusercontent.com succeeds
        var allowedHandler = new StubHttpHandler(req =>
        {
            var url = req.RequestUri!.AbsoluteUri;
            if (url == UpdateManifestTrust.LatestReleaseApiUri.AbsoluteUri)
                return new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(releaseJson) };
            if (url.EndsWith("-update.json", StringComparison.Ordinal))
                return new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(manifestEnvelope) };
            if (url.Contains("github.com/", StringComparison.Ordinal))
            {
                var redirect = new HttpResponseMessage(HttpStatusCode.Found);
                redirect.Headers.Location = new Uri("https://objects.githubusercontent.com/release-blob/signed-zip");
                return redirect;
            }
            if (url == "https://objects.githubusercontent.com/release-blob/signed-zip")
                return new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(zipBytes) };
            return new HttpResponseMessage(HttpStatusCode.NotFound);
        });

        using var client = new GitHubReleaseUpdateClient(allowedHandler, publicKeyPemOverride: pubPem);
        var candidate = await client.FetchLatestVerifiedReleaseAsync(CancellationToken.None);
        Assert.Equal(300, candidate.Manifest.Sequence);
        var downloadedPath = Path.Combine(_tempRoot, "downloaded.zip");
        var sawHundred = false;
        await client.DownloadArchiveAsync(candidate.AssetDownloadUri, downloadedPath, candidate.Manifest.AssetSize, p => { if (p == 100) sawHundred = true; }, CancellationToken.None);
        Assert.True(sawHundred);
        Assert.Equal(zipBytes, await File.ReadAllBytesAsync(downloadedPath));

        // 2. Evil redirect target outside GitHub CDN must be blocked immediately
        var evilRedirectHandler = new StubHttpHandler(req =>
        {
            var redirect = new HttpResponseMessage(HttpStatusCode.Found);
            redirect.Headers.Location = new Uri("https://evil.example.com/payload.zip");
            return redirect;
        });
        using var evilClient = new GitHubReleaseUpdateClient(evilRedirectHandler, publicKeyPemOverride: pubPem);
        var evilDownload = Path.Combine(_tempRoot, "evil-download.zip");
        var ex = await Assert.ThrowsAsync<SelfUpdateException>(() =>
            evilClient.DownloadArchiveAsync(candidate.AssetDownloadUri, evilDownload, candidate.Manifest.AssetSize, null, CancellationToken.None));
        Assert.Equal(SelfUpdateErrorCodes.UrlRejected, ex.Code);
    }

    [Fact]
    public async Task SelfUpdateTransaction_SwapsAtomicallyAndRemovesStaleFiles_OnHealthyStart()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var pubPem = key.ExportSubjectPublicKeyInfoPem();

        var programDir = CreateInstalledProgramDirectory(key, "2.5.1", marker: "old-v1", includeStaleDll: true);
        var (zipPath, updateManifest, _) = BuildSignedUpdateBundle(key, "2.5.2", "2.5.2", sequence: 200, marker: "new-v2");
        var stagingDir = Path.Combine(_tempRoot, "tx-staging");
        _ = SafeUpdateArchiveExtractor.VerifyAndExtract(zipPath, updateManifest, stagingDir, pubPem);

        var stateStore = new SelfUpdateStateStore(Path.Combine(_tempRoot, "state.json"));
        var services = new FakeServiceController { HealthyResult = true };
        var tx = new SelfUpdateTransaction(services, stateStore, pubPem, TimeSpan.FromMilliseconds(10));

        var outcome = await tx.ApplyAsync(
            stagingDir,
            programDir,
            Path.Combine(_tempRoot, "tx-backup"),
            updateManifest,
            currentSequence: 100,
            currentReleaseId: "2.5.1",
            currentVersion: "2.5.1",
            CancellationToken.None);

        Assert.True(outcome.Succeeded);
        Assert.False(outcome.RolledBack);
        Assert.Equal(SelfUpdateStates.Succeeded, outcome.FinalState);
        Assert.Contains("new-v2", await File.ReadAllTextAsync(Path.Combine(programDir, "JTS.WindowsCompanion.DesktopService.exe")));
        Assert.False(File.Exists(Path.Combine(programDir, "stale-old.dll")));
        Assert.Equal(new[] { "stop:Authority", "stop:Desktop", "stop:Worker", "start:Desktop", "start:Authority" }, services.Events);

        var persisted = stateStore.LoadOrDefault("2.5.2", "2.5.2", embeddedSequence: 0);
        Assert.Equal(200, persisted.CurrentSequence);
        Assert.Equal("2.5.2", persisted.CurrentReleaseId);
        Assert.Equal(SelfUpdateStates.Succeeded, persisted.LastState);
    }

    [Fact]
    public async Task SelfUpdateTransaction_AutomaticallyRollsBackAllBinariesAndRestartsOldServices_OnHealthFailure()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var pubPem = key.ExportSubjectPublicKeyInfoPem();

        var programDir = CreateInstalledProgramDirectory(key, "2.5.1", marker: "old-v1", includeStaleDll: true);
        var originalDesktopBytes = await File.ReadAllBytesAsync(Path.Combine(programDir, "JTS.WindowsCompanion.DesktopService.exe"));
        var originalManifestBytes = await File.ReadAllBytesAsync(Path.Combine(programDir, ReleaseManifestTrust.ManifestFileName));

        var (zipPath, updateManifest, _) = BuildSignedUpdateBundle(key, "2.5.2", "2.5.2", sequence: 200, marker: "broken-v2");
        var stagingDir = Path.Combine(_tempRoot, "rb-staging");
        _ = SafeUpdateArchiveExtractor.VerifyAndExtract(zipPath, updateManifest, stagingDir, pubPem);

        var stateStore = new SelfUpdateStateStore(Path.Combine(_tempRoot, "rb-state.json"));
        var services = new FakeServiceController { HealthyResult = false };
        var tx = new SelfUpdateTransaction(services, stateStore, pubPem, TimeSpan.FromMilliseconds(10));

        var outcome = await tx.ApplyAsync(
            stagingDir,
            programDir,
            Path.Combine(_tempRoot, "rb-backup"),
            updateManifest,
            currentSequence: 100,
            currentReleaseId: "2.5.1",
            currentVersion: "2.5.1",
            CancellationToken.None);

        Assert.False(outcome.Succeeded);
        Assert.True(outcome.RolledBack);
        Assert.Equal(SelfUpdateStates.RolledBack, outcome.FinalState);
        Assert.Equal(SelfUpdateErrorCodes.ApplyFailed, outcome.ErrorCode);

        // Verify ALL original files (including old manifest & old DLL) were restored byte-for-byte!
        Assert.Equal(originalDesktopBytes, await File.ReadAllBytesAsync(Path.Combine(programDir, "JTS.WindowsCompanion.DesktopService.exe")));
        Assert.Equal(originalManifestBytes, await File.ReadAllBytesAsync(Path.Combine(programDir, ReleaseManifestTrust.ManifestFileName)));
        Assert.True(File.Exists(Path.Combine(programDir, "stale-old.dll")));

        // Verify old services were restarted during rollback
        Assert.Equal("start:Authority", services.Events[^1]);
        Assert.Equal("start:Desktop", services.Events[^2]);

        // Sequence must NOT have advanced!
        var persisted = stateStore.LoadOrDefault("2.5.1", "2.5.1", embeddedSequence: 0);
        Assert.Equal(100, persisted.CurrentSequence);
        Assert.Equal(SelfUpdateStates.RolledBack, persisted.LastState);
        Assert.Equal(SelfUpdateErrorCodes.ApplyFailed, persisted.LastErrorCode);
    }

    [Fact]
    public async Task ControlHostAndNamedPipeBroker_DispatchUpdateCheckAndApply_WithGrantEnforcement()
    {
        var pipeName = $"JTSUpdTest-{Guid.NewGuid():N}"[..24];
        var checkSnapshot = new SelfUpdateStatusSnapshot(
            Repository: UpdateManifestTrust.OfficialRepository,
            CurrentVersion: "2.5.1",
            CurrentReleaseId: "2.5.1",
            CurrentSequence: 100,
            UpdateAvailable: true,
            LatestVersion: "2.5.2",
            LatestReleaseId: "2.5.2",
            LatestSequence: 200,
            State: SelfUpdateStates.Idle,
            ProgressPercent: 0,
            LastErrorCode: null,
            LastCheckedAtUtc: "2026-12-28T00:00:00Z",
            LastUpdatedAtUtc: null);
        var applySnapshot = checkSnapshot with { State = SelfUpdateStates.Downloading, ProgressPercent = 5 };

        using var pipeCts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        var serverTask = RunMockUpdateBrokerPipeAsync(pipeName, checkSnapshot, applySnapshot, pipeCts.Token);

        var brokerClient = new NamedPipeDesktopBrokerClient(pipeName);
        var updateHandler = new BrokerSelfUpdateHandler(brokerClient);

        var (compKey, compCert, _, _) = DesktopGrantAuthorizationTests.CreateScalarIdentity(0);
        var (ctrlKey, ctrlCert, _, _) = DesktopGrantAuthorizationTests.CreateScalarIdentity(0);
        using var _ck1 = compKey;
        using var _cc1 = compCert;
        using var _ck2 = ctrlKey;
        using var _cc2 = ctrlCert;
        var companion = new RelayEndpointIdentity(compCert);
        var controller = new RelayEndpointIdentity(ctrlCert);
        var grantId = Guid.NewGuid();
        var readOnlyGrantId = Guid.NewGuid();
        var dbPath = Path.Combine(_tempRoot, "jobs.sqlite");
        using var store = DurableJobStore.CreateNew(dbPath, new InMemoryProtector());
        var grants = new StaticGrantProvider(
            new ControlGrant(controller.DeviceId, grantId, DateTimeOffset.UtcNow.AddHours(1),
                [ControlOperation.Status, ControlOperation.Submit, ControlOperation.Get, ControlOperation.Cancel, ControlOperation.Output],
                ["powershell.v1"]),
            new ControlGrant(controller.DeviceId, readOnlyGrantId, DateTimeOffset.UtcNow.AddHours(1),
                [ControlOperation.Status],
                []));

        await using var host = new CompanionControlHost(store, grants, new PolicyTestExecutor(), selfUpdate: updateHandler);
        var binding = new RelayBinding(Guid.NewGuid(), RelayLane.Control, controller.DeviceId, companion.DeviceId);
        var (a, b) = DuplexMemoryStream.CreatePair();
        using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        var tlsPolicy = OperatingSystem.IsMacOS() ? RelayTlsPolicy.ExplicitWindows10Tls12 : RelayTlsPolicy.Tls13;
        var hostTask = host.ServeAsync(a, companion, new RelayPeerTrust(controller.DeviceId, tlsPolicy, [RelayLane.Control]), binding, stop.Token);

        await using var clientTls = await RelaySecureStream.AuthenticateAsync(
            b, controller, new RelayPeerTrust(companion.DeviceId, tlsPolicy, [RelayLane.Control]), binding, true, stop.Token);

        // 1. device.status advertises update.check and update.apply for full grant, and ONLY update.check for read-only grant
        using (var statusDoc = await CallControlAsync(clientTls, grantId, "device.status", new { }, stop.Token))
        {
            var caps = statusDoc.RootElement.GetProperty("result").GetProperty("capabilities").EnumerateArray().Select(e => e.GetString()).ToArray();
            Assert.Contains("update.check", caps);
            Assert.Contains("update.apply", caps);
        }
        using (var roStatusDoc = await CallControlAsync(clientTls, readOnlyGrantId, "device.status", new { }, stop.Token))
        {
            var caps = roStatusDoc.RootElement.GetProperty("result").GetProperty("capabilities").EnumerateArray().Select(e => e.GetString()).ToArray();
            Assert.Contains("update.check", caps);
            Assert.DoesNotContain("update.apply", caps);
        }

        // 2. Read-only grant is denied update.apply
        using (var denied = await CallControlAsync(clientTls, readOnlyGrantId, "update.apply", new { }, stop.Token))
        {
            Assert.False(denied.RootElement.GetProperty("ok").GetBoolean());
            Assert.Equal("CONTROL_GRANT_REJECTED", denied.RootElement.GetProperty("errorCode").GetString());
        }

        // 3. Full grant succeeds on update.check and update.apply end-to-end through NamedPipeDesktopBrokerClient!
        using (var checkedDoc = await CallControlAsync(clientTls, grantId, "update.check", new { }, stop.Token))
        {
            Assert.True(checkedDoc.RootElement.GetProperty("ok").GetBoolean());
            var result = checkedDoc.RootElement.GetProperty("result");
            Assert.Equal("2.5.1", result.GetProperty("currentVersion").GetString());
            Assert.Equal("2.5.2", result.GetProperty("latestVersion").GetString());
            Assert.True(result.GetProperty("updateAvailable").GetBoolean());
        }
        using (var appliedDoc = await CallControlAsync(clientTls, grantId, "update.apply", new { }, stop.Token))
        {
            Assert.True(appliedDoc.RootElement.GetProperty("ok").GetBoolean());
            var result = appliedDoc.RootElement.GetProperty("result");
            Assert.Equal(SelfUpdateStates.Downloading, result.GetProperty("state").GetString());
            Assert.Equal(5, result.GetProperty("progressPercent").GetInt32());
        }

        stop.Cancel();
        pipeCts.Cancel();
        try { await hostTask; } catch { }
        try { await serverTask; } catch { }
    }

    private string CreateInstalledProgramDirectory(ECDsa key, string releaseId, string marker, bool includeStaleDll)
    {
        var dir = Path.Combine(_tempRoot, $"program-{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        var entries = new List<(string Name, byte[] Bytes)>();
        foreach (var exe in SafeUpdateArchiveExtractor.RequiredServiceExecutables)
            entries.Add((exe, Encoding.UTF8.GetBytes($"{marker}:{exe}")));
        entries.Add((SafeUpdateArchiveExtractor.RequiredNativeLibrary, Encoding.UTF8.GetBytes($"{marker}:sqlite")));
        if (includeStaleDll)
            entries.Add(("stale-old.dll", Encoding.UTF8.GetBytes($"{marker}:stale")));

        foreach (var (name, bytes) in entries)
            File.WriteAllBytes(Path.Combine(dir, name), bytes);

        var innerManifest = SignInnerReleaseManifest(key, releaseId, entries);
        File.WriteAllBytes(Path.Combine(dir, ReleaseManifestTrust.ManifestFileName), innerManifest);
        return dir;
    }

    private (string ZipPath, SignedUpdateManifest Manifest, byte[] RawEnvelope) BuildSignedUpdateBundle(
        ECDsa key, string releaseId, string version, long sequence, string marker)
    {
        var entries = new List<(string Name, byte[] Bytes)>();
        foreach (var exe in SafeUpdateArchiveExtractor.RequiredServiceExecutables)
            entries.Add((exe, Encoding.UTF8.GetBytes($"{marker}:{exe}")));
        entries.Add((SafeUpdateArchiveExtractor.RequiredNativeLibrary, Encoding.UTF8.GetBytes($"{marker}:sqlite")));

        // Include UnattendedSetup.exe in the signed release manifest (matching build_companion_next_setup.py),
        // while excluding it from the update ZIP!
        var manifestEntries = entries.Concat([(SafeUpdateArchiveExtractor.ExcludedSetupExecutable, Encoding.UTF8.GetBytes($"{marker}:setup"))]).ToList();
        var innerManifestBytes = SignInnerReleaseManifest(key, releaseId, manifestEntries);

        var zipPath = Path.Combine(_tempRoot, $"JTS-Windows-Companion-{releaseId}-update-win-x64.zip");
        using (var zip = ZipFile.Open(zipPath, ZipArchiveMode.Create))
        {
            foreach (var (name, bytes) in entries)
            {
                var e = zip.CreateEntry(name);
                using var s = e.Open();
                s.Write(bytes);
            }
            var me = zip.CreateEntry(ReleaseManifestTrust.ManifestFileName);
            using var ms = me.Open();
            ms.Write(innerManifestBytes);
        }

        var rawEnvelope = SignUpdateEnvelopeForFile(key, releaseId, version, sequence, zipPath);
        var verified = UpdateManifestTrust.Verify(rawEnvelope, key.ExportSubjectPublicKeyInfoPem());
        return (zipPath, verified, rawEnvelope);
    }

    private static byte[] SignInnerReleaseManifest(ECDsa key, string releaseId, IReadOnlyList<(string Name, byte[] Bytes)> entries)
    {
        var files = entries.Select(e => new
        {
            fileName = e.Name,
            sha256 = Convert.ToHexString(SHA256.HashData(e.Bytes)).ToLowerInvariant(),
        }).OrderBy(e => e.fileName, StringComparer.Ordinal).ToArray();
        var payload = JsonSerializer.SerializeToUtf8Bytes(new { schemaVersion = 2, releaseId, files });
        var sig = key.SignData(payload, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        return JsonSerializer.SerializeToUtf8Bytes(new
        {
            payload = Convert.ToBase64String(payload),
            signature = Convert.ToBase64String(sig),
        });
    }

    private static SignedUpdateManifest SignUpdateForFile(ECDsa key, string releaseId, string version, long sequence, string zipPath)
        => UpdateManifestTrust.Verify(SignUpdateEnvelopeForFile(key, releaseId, version, sequence, zipPath), key.ExportSubjectPublicKeyInfoPem());

    private static byte[] SignUpdateEnvelopeForFile(ECDsa key, string releaseId, string version, long sequence, string zipPath)
    {
        var bytes = File.ReadAllBytes(zipPath);
        return UpdateManifestTrust.SignPayload(
            key,
            UpdateManifestTrust.OfficialRepository,
            releaseId,
            version,
            sequence,
            DateTimeOffset.UtcNow,
            Path.GetFileName(zipPath),
            Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant(),
            bytes.Length);
    }

    private static async Task RunMockUpdateBrokerPipeAsync(
        string pipeName,
        SelfUpdateStatusSnapshot checkSnapshot,
        SelfUpdateStatusSnapshot applySnapshot,
        CancellationToken token)
    {
        for (var i = 0; i < 2 && !token.IsCancellationRequested; i++)
        {
            await using var server = new NamedPipeServerStream(pipeName, PipeDirection.InOut, 4, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
            await server.WaitForConnectionAsync(token);
            var reqBytes = await ReadFrameAsync(server, token);
            using var reqDoc = JsonDocument.Parse(reqBytes);
            var command = reqDoc.RootElement.GetProperty("command").GetString();
            var okReply = JsonSerializer.SerializeToUtf8Bytes(new { version = 1, ok = true, errorCode = (string?)null });
            await WriteFrameAsync(server, okReply, token);
            var snap = command == "updateApply" ? applySnapshot : checkSnapshot;
            var snapBytes = JsonSerializer.SerializeToUtf8Bytes(new
            {
                version = 1,
                repository = snap.Repository,
                currentVersion = snap.CurrentVersion,
                currentReleaseId = snap.CurrentReleaseId,
                currentSequence = snap.CurrentSequence,
                updateAvailable = snap.UpdateAvailable,
                latestVersion = snap.LatestVersion,
                latestReleaseId = snap.LatestReleaseId,
                latestSequence = snap.LatestSequence,
                state = snap.State,
                progressPercent = snap.ProgressPercent,
                lastErrorCode = snap.LastErrorCode,
                lastCheckedAtUtc = snap.LastCheckedAtUtc,
                lastUpdatedAtUtc = snap.LastUpdatedAtUtc,
            });
            await WriteFrameAsync(server, snapBytes, token);
        }
    }

    private static async Task<JsonDocument> CallControlAsync(Stream tls, Guid grantId, string operation, object parameters, CancellationToken token)
    {
        var req = JsonSerializer.SerializeToUtf8Bytes(new
        {
            version = 1,
            id = Guid.NewGuid().ToString("D"),
            operation,
            grantId = grantId.ToString("D"),
            parameters,
        });
        await WriteFrameAsync(tls, req, token);
        var reply = await ReadFrameAsync(tls, token);
        return JsonDocument.Parse(reply);
    }

    private static async Task WriteFrameAsync(Stream stream, byte[] payload, CancellationToken token)
    {
        var header = new byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(header, (uint)payload.Length);
        await stream.WriteAsync(header, token);
        await stream.WriteAsync(payload, token);
        await stream.FlushAsync(token);
    }

    private static async Task<byte[]> ReadFrameAsync(Stream stream, CancellationToken token)
    {
        var header = new byte[4];
        await stream.ReadExactlyAsync(header, token);
        var len = BinaryPrimitives.ReadUInt32BigEndian(header);
        var body = new byte[len];
        await stream.ReadExactlyAsync(body, token);
        return body;
    }

    private sealed class StubHttpHandler(Func<HttpRequestMessage, HttpResponseMessage> responder) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            => Task.FromResult(responder(request));
    }

    private sealed class FakeServiceController : ISelfUpdateServiceController
    {
        public List<string> Events { get; } = [];
        public bool HealthyResult { get; set; } = true;

        public Task StopServiceAsync(CompanionManagedService service, CancellationToken cancellationToken)
        {
            Events.Add($"stop:{service}");
            return Task.CompletedTask;
        }

        public Task StartServiceAsync(CompanionManagedService service, CancellationToken cancellationToken)
        {
            Events.Add($"start:{service}");
            return Task.CompletedTask;
        }

        public Task<bool> VerifyHealthyAsync(TimeSpan stabilityWindow, CancellationToken cancellationToken)
            => Task.FromResult(HealthyResult);

        public void ApplyProgramFileAcl(string filePath) { }
    }

    private sealed class StaticGrantProvider(params ControlGrant[] grants) : IControlGrantProvider
    {
        public ValueTask<ControlGrant?> FindAsync(string authenticatedOwner, Guid grantId, CancellationToken cancellationToken)
            => ValueTask.FromResult(grants.FirstOrDefault(g => g.OwnerDeviceId == authenticatedOwner && g.GrantId == grantId));
    }

    private sealed class InMemoryProtector : ITaskPayloadProtector
    {
        public byte[] Protect(ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> purpose) => plaintext.ToArray();
        public byte[] Unprotect(ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> purpose) => ciphertext.ToArray();
    }

    private sealed class DuplexMemoryStream(System.Threading.Channels.ChannelReader<byte[]> reader, System.Threading.Channels.ChannelWriter<byte[]> writer) : Stream
    {
        private byte[] _buffer = [];
        private int _offset;

        public static (Stream A, Stream B) CreatePair()
        {
            var ab = System.Threading.Channels.Channel.CreateUnbounded<byte[]>();
            var ba = System.Threading.Channels.Channel.CreateUnbounded<byte[]>();
            return (new DuplexMemoryStream(ba.Reader, ab.Writer), new DuplexMemoryStream(ab.Reader, ba.Writer));
        }

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count) => ReadAsync(buffer, offset, count).GetAwaiter().GetResult();
        public override void Write(byte[] buffer, int offset, int count) => WriteAsync(buffer, offset, count).GetAwaiter().GetResult();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (_offset >= _buffer.Length)
            {
                if (!await reader.WaitToReadAsync(cancellationToken).ConfigureAwait(false))
                    return 0;
                if (!reader.TryRead(out _buffer!))
                    return 0;
                _offset = 0;
            }
            var copy = Math.Min(buffer.Length, _buffer.Length - _offset);
            _buffer.AsSpan(_offset, copy).CopyTo(buffer.Span);
            _offset += copy;
            return copy;
        }

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            writer.TryWrite(buffer.ToArray());
            return ValueTask.CompletedTask;
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
                writer.TryComplete();
            base.Dispose(disposing);
        }
    }
}
