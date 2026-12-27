using System.Net;
using System.Text;
using System.Text.Json;
using JTS.WindowsCompanion.Control;
using JTS.WindowsCompanion.Enrollment;
using JTS.WindowsCompanion.LanRelay;
using JTS.WindowsCompanion.Pairing;
using JTS.WindowsCompanion.Relay;
using JTS.WindowsCompanion.Runtime;

namespace JTS.WindowsCompanion.AuthorityService;

internal interface IAuthorityRuntime : IAsyncDisposable
{
    DateTimeOffset IdentityExpiresAt { get; }
    Task RunAsync(CancellationToken token);
}

internal delegate Func<CancellationToken, Task>? AuthorityManagementLoopFactory(
    EnrollmentCoordinator coordinator,
    Action? onStatusQueried,
    Action<string>? onBeforeEnroll,
    Action? onAfterRevoke);

/// <summary>Management loop factory that also receives the LAN Direct (<c>jts-direct-v1</c>) management bridge, when hosted.</summary>
internal delegate Func<CancellationToken, Task>? AuthorityDirectManagementLoopFactory(
    EnrollmentCoordinator coordinator,
    Action? onStatusQueried,
    Action<string>? onBeforeEnroll,
    Action? onAfterRevoke,
    IDirectEnrollmentManagement? direct);

/// <summary>How an enabled <c>lanDirect</c> configuration is served on <c>lanDirect.port</c>.</summary>
internal enum AuthorityLanTransport
{
    /// <summary>Native raw-TCP <c>JTSD</c> / <c>jts-direct-v1</c> server matching JTS Terminal 2 (production default).</summary>
    Direct,
    /// <summary>
    /// Test-only: the legacy embedded HTTPS <c>jts-relay-v1</c> relay emulation. Kept so full-stack tests can exercise the
    /// relay wire protocol (identical to an external JTS Relay) without network infrastructure. Never selected in production.
    /// </summary>
    LegacyRelayEmulation,
}

// Keep protected resources leased until the control host confirms drain. Never release beneath a live executor.
internal sealed class AuthorityRuntime(DateTimeOffset expiry, Func<CancellationToken, Task> run,
    Func<ValueTask> drain, IReadOnlyList<IDisposable> resources) : IAuthorityRuntime
{
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);
    private readonly SemaphoreSlim _disposeGate = new(1, 1);
    private bool _disposed;

    public DateTimeOffset IdentityExpiresAt => expiry;
    internal EmbeddedLanRelayServer? LanRelay { get; init; }
    internal DirectLanServer? DirectLan { get; init; }
    internal DirectMdnsAdvertiser? DirectMdns { get; init; }
    internal AuthorityDirectManagement? DirectManagement { get; init; }
    /// <summary>True when outbound relay polling loops run (an external relay origin is configured).</summary>
    internal bool RelayLoopsEnabled { get; init; } = true;

    public Task RunAsync(CancellationToken token)
    { ObjectDisposedException.ThrowIf(_disposed, this); return run(token); }

    public async ValueTask DisposeAsync()
    {
        await _disposeGate.WaitAsync().ConfigureAwait(false);
        try
        {
            if (_disposed) return;
            await drain().ConfigureAwait(false); // An uncertain drain retains every resource until retry/process exit.
            _disposed = true;
            Exception? failure = null;
            foreach (var resource in resources.Reverse())
                try { resource.Dispose(); } catch (Exception error) { failure ??= error; }
            if (failure is not null) throw new AuthorityException("AUTHORITY_RESOURCE_RELEASE_FAILED");
        }
        finally { _disposeGate.Release(); }
    }

    internal static AuthorityRuntime Own(CompanionRelayControlService service, DateTimeOffset expiry, IReadOnlyList<IDisposable> resources,
        params Func<CancellationToken, Task>[] additional)
        => Own(service, lanRelay: null, expiry, resources, additional);

    internal static AuthorityRuntime Own(CompanionRelayControlService service, EmbeddedLanRelayServer? lanRelay,
        DateTimeOffset expiry, IReadOnlyList<IDisposable> resources, params Func<CancellationToken, Task>[] additional)
        => new(
            expiry,
            token => RunTogetherAsync([service.RunAsync, .. additional], token),
            async () =>
            {
                await service.DisposeAsync().ConfigureAwait(false);
                if (lanRelay is not null)
                    await lanRelay.DisposeAsync().ConfigureAwait(false);
            },
            resources)
        {
            LanRelay = lanRelay,
        };

    /// <summary>
    /// Direct-only runtime: no outbound relay HTTPS/WebSocket polling. The control host (durable job recovery, revocation
    /// cascade, <see cref="CompanionControlHost.ServeDirectAsync"/>) stays alive through <paramref name="service"/>, and its
    /// scheduler completion is supervised instead of <see cref="CompanionRelayControlService.RunAsync"/>.
    /// </summary>
    internal static AuthorityRuntime OwnDirect(CompanionRelayControlService service, DirectLanServer directLan,
        DirectMdnsAdvertiser? directMdns, AuthorityDirectManagement directManagement, bool relayLoops,
        DateTimeOffset expiry, IReadOnlyList<IDisposable> resources,
        params Func<CancellationToken, Task>[] additional)
        => new(
            expiry,
            token => RunTogetherAsync(relayLoops
                ? [service.RunAsync, .. additional]
                : [token2 => SuperviseHostAsync(service.Host, token2), .. additional], token),
            async () =>
            {
                if (directMdns is not null)
                    await directMdns.StopAsync().ConfigureAwait(false);
                // Stop accepting and cut direct sockets before the shared control host drains.
                await directLan.StopAsync().ConfigureAwait(false);
                await service.DisposeAsync().ConfigureAwait(false);
            },
            resources)
        {
            DirectLan = directLan,
            DirectMdns = directMdns,
            DirectManagement = directManagement,
            RelayLoopsEnabled = relayLoops,
        };

    private static async Task SuperviseHostAsync(CompanionControlHost host, CancellationToken token)
    {
        var completion = host.Completion;
        await Task.WhenAny(completion, Task.Delay(Timeout.Infinite, token)).ConfigureAwait(false);
        token.ThrowIfCancellationRequested();
        await completion.ConfigureAwait(false);
        throw new AuthorityException("AUTHORITY_COMPONENT_STOPPED");
    }

    internal static AuthorityRuntime OpenHosted(
        string root,
        string sharedRoot,
        AuthorityConfiguration config,
        RelayEndpointIdentity endpointIdentity,
        RelayIdentityDescription identityDescription,
        ITaskPayloadProtector protector,
        Action<string> checkPath,
        Func<IJobExecutor> createExecutor,
        List<IDisposable>? ownedResources = null,
        IDesktopBrokerClient? desktopBrokerOverride = null,
        AuthorityManagementLoopFactory? createManagementLoop = null,
        TimeProvider? clock = null,
        CancellationToken stop = default,
        AuthorityDirectManagementLoopFactory? createDirectManagementLoop = null,
        AuthorityLanTransport lanTransport = AuthorityLanTransport.Direct)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(root);
        ArgumentException.ThrowIfNullOrWhiteSpace(sharedRoot);
        ArgumentNullException.ThrowIfNull(config);
        ArgumentNullException.ThrowIfNull(endpointIdentity);
        ArgumentNullException.ThrowIfNull(identityDescription);
        ArgumentNullException.ThrowIfNull(protector);
        ArgumentNullException.ThrowIfNull(checkPath);
        ArgumentNullException.ThrowIfNull(createExecutor);

        if (!string.Equals(endpointIdentity.DeviceId, config.DeviceId, StringComparison.Ordinal)
            || !string.Equals(identityDescription.DeviceId, config.DeviceId, StringComparison.Ordinal))
        {
            throw new AuthorityException("AUTHORITY_IDENTITY_MISMATCH");
        }

        var effectiveClock = clock ?? TimeProvider.System;
        var resources = ownedResources ?? [];
        try
        {
            string State(string name)
            {
                var path = Path.Combine(root, name);
                checkPath(path);
                return path;
            }

            var pairingPath = State("pairings.sqlite");
            var grantsPath = State("control-grants.sqlite");
            var desktopGrantsPath = State("desktop-grants.sqlite");
            var jobsPath = State("jobs.sqlite");

            var pairings = new DurableRelayPairingStore(pairingPath, config.DeviceId, protector, clock: effectiveClock);
            resources.Add(pairings);

            var grants = new DurableControlGrantStore(grantsPath, protector, clock: effectiveClock);
            resources.Add(grants);

            DurableDesktopGrantStore desktopGrants;
            if (!File.Exists(desktopGrantsPath))
            {
                if (File.Exists(desktopGrantsPath + "-wal") || File.Exists(desktopGrantsPath + "-shm"))
                    throw new ControlPolicyException("DESKTOP_POLICY_NOT_INITIALIZED");
                checkPath(desktopGrantsPath);
                desktopGrants = DurableDesktopGrantStore.CreateNew(desktopGrantsPath, protector, clock: effectiveClock);
            }
            else
            {
                desktopGrants = new DurableDesktopGrantStore(desktopGrantsPath, protector, clock: effectiveClock);
            }
            resources.Add(desktopGrants);
            State("desktop-grants.sqlite");

            var jobs = new DurableJobStore(jobsPath, protector);
            resources.Add(jobs);

            // Replay deny intents before a scheduler can resume queued detached work. Legacy code journals are not v2 consent.
            EnrollmentCoordinator.PrepareStartup(
                State("enrollment-attempts.sealed"),
                config.RelayOrigin.AbsoluteUri,
                config.DeviceId,
                protector,
                checkPath,
                pairings,
                grants,
                desktopGrants);

            // Recheck newly created SQLite auxiliary files, then validate Worker image before creating an executing host.
            State("pairings.sqlite");
            State("control-grants.sqlite");
            State("desktop-grants.sqlite");
            State("jobs.sqlite");

            var executor = createExecutor();

            EmbeddedLanRelayServer? lanRelay = null;
            Action? onStatusQueried = null;
            Action<string>? onBeforeEnroll = null;
            Action? onAfterRevoke = null;

            var directLanConfig = config.LanDirect is { Enabled: true } enabledLan && lanTransport == AuthorityLanTransport.Direct
                ? enabledLan : null;
            // A relay origin that merely names this PC's own LAN host/port is a placeholder, not a distinct relay:
            // never poll DirectLanServer's raw JTSD port with outbound HTTPS/WebSocket relay clients.
            var relayLoops = directLanConfig is null || ResolveConfiguredLanPublicHost(config.RelayOrigin, directLanConfig) is null;

            if (config.LanDirect is { Enabled: true } lan && lanTransport == AuthorityLanTransport.LegacyRelayEmulation)
            {
                stop.ThrowIfCancellationRequested();

                var tlsStore = new LanTlsCertificateStore(
                    State(LanTlsCertificateStore.DefaultFileName),
                    protector,
                    effectiveClock,
                    checkPath);
                resources.Add(tlsStore);
                State(LanTlsCertificateStore.DefaultFileName);

                var admissionStore = new LanControllerAdmissionStore(
                    State(LanControllerAdmissionStore.DefaultFileName),
                    protector,
                    effectiveClock,
                    checkPath);
                resources.Add(admissionStore);
                State(LanControllerAdmissionStore.DefaultFileName);

                var registeredCompanionId = admissionStore.RegisterLocalCompanion(identityDescription.PublicKeySpkiBase64);
                if (!string.Equals(registeredCompanionId, config.DeviceId, StringComparison.Ordinal))
                    throw new AuthorityException("AUTHORITY_IDENTITY_MISMATCH");

                var seedSpkis = new List<string>(lan.AdmittedControllerSpkis);
                var delegatedSpki = TryReadDelegatedControllerSpki(root, config.DeviceId, checkPath);
                if (delegatedSpki is not null)
                    seedSpkis.Add(delegatedSpki);

                var now = effectiveClock.GetUtcNow();
                var seededIds = new HashSet<string>(StringComparer.Ordinal);
                foreach (var spki in seedSpkis)
                {
                    var controllerId = AuthorityConfiguration.ValidateCanonicalControllerSpki(spki, config.DeviceId);
                    if (!seededIds.Add(controllerId))
                        continue;

                    if (HasRevokedWithoutActivePairing(pairings, controllerId, now))
                        _ = admissionStore.AdmitController(spki);
                    else
                        _ = admissionStore.AdmitController(spki, config.DeviceId);
                }

                if (!HasAnyActivePairing(pairings, now))
                {
                    _ = admissionStore.EnablePairingWindow(LanControllerAdmissionStore.MaximumPairingWindowDuration);
                }

                var subnetOptions = new LanSubnetPolicyOptions
                {
                    AllowPublicInterfaces = lan.AllowPublicInterfaces,
                };
                var subnetPolicy = new LanSubnetPolicy(subnetOptions, effectiveClock);

                lanRelay = new EmbeddedLanRelayServer(
                    new EmbeddedLanRelayOptions
                    {
                        BindAddress = lan.BindAddress,
                        Port = lan.Port,
                        PublicHost = ResolveConfiguredLanPublicHost(config.RelayOrigin, lan),
                        StateDirectory = root,
                        Protector = protector,
                        LocalCompanionSpkiBase64 = identityDescription.PublicKeySpkiBase64,
                        SubnetPolicyOptions = subnetOptions,
                        VerifyPathAccess = checkPath,
                        Clock = effectiveClock,
                    },
                    certificateStore: tlsStore,
                    admissionStore: admissionStore,
                    subnetPolicy: subnetPolicy);
                resources.Add(lanRelay);

                // Listen before starting outbound control / enrollment loops so local loopback/LAN self-relay probes succeed immediately.
                lanRelay.Start();
                State(LanTlsCertificateStore.DefaultFileName);
                State(LanControllerAdmissionStore.DefaultFileName);
                State("lan-mailbox.sealed");

                var activeLanRelay = lanRelay;
                void RefreshPairingWindowIfUnpaired()
                {
                    if (!HasAnyActivePairing(pairings, effectiveClock.GetUtcNow()))
                    {
                        _ = activeLanRelay.AdmissionStore.EnablePairingWindow(LanControllerAdmissionStore.MaximumPairingWindowDuration);
                    }
                }

                onStatusQueried = RefreshPairingWindowIfUnpaired;
                onAfterRevoke = RefreshPairingWindowIfUnpaired;
                onBeforeEnroll = code =>
                {
                    var codeOriginUri = EnrollmentCodeInspector.GetRelayOrigin(code);
                    var codeCanonicalOrigin = codeOriginUri.GetLeftPart(UriPartial.Authority).ToLowerInvariant();
                    if (string.Equals(codeCanonicalOrigin, activeLanRelay.CanonicalOrigin, StringComparison.Ordinal)
                        && TryExtractEnrollmentInvitationId(code, out var invitationId)
                        && activeLanRelay.AdmissionStore.IsQuarantinedInvitation(invitationId))
                    {
                        try
                        {
                            var promotedControllerId = activeLanRelay.PromoteQuarantinedWithEnrollmentCode(code);
                            activeLanRelay.AdmissionStore.AddPeerEdge(promotedControllerId, config.DeviceId);
                        }
                        catch (LanRelayException ex)
                        {
                            throw new EnrollmentException(ex.Code);
                        }
                    }
                };
            }

            var relay = new RelayControlClient(config.RelayOrigin, endpointIdentity);
            resources.Add(relay);

            var spool = State("transfers");
            Directory.CreateDirectory(spool);
            State("transfers");

            var files = new RelayFileLane(pairings, sharedRoot, spool);
            resources.Add(new AsyncResource(files));

            var desktopBroker = desktopBrokerOverride ?? new NamedPipeDesktopBrokerClient(config.DesktopBrokerPipe);
            // LAN Direct controllers sign desktop.authorize (jts-desktop-grant-v1) for the "direct://local" origin.
            var desktopAuthorization = new DesktopAuthorizationHandler(
                config.RelayOrigin.AbsoluteUri,
                endpointIdentity,
                pairings,
                grants,
                desktopGrants,
                effectiveClock,
                allowDirectLocalOrigin: config.LanDirect is { Enabled: true });
            var desktopLane = new RelayDesktopLane(pairings, grants, desktopGrants, desktopBroker, effectiveClock);

            stop.ThrowIfCancellationRequested();

            var service = new CompanionRelayControlService(
                relay,
                jobs,
                grants,
                new DurableControlRelayPairings(pairings),
                executor,
                clock: effectiveClock,
                lanes: new Dictionary<RelayLane, ICompanionRelayLaneHandler>
                {
                    [RelayLane.File] = files,
                    [RelayLane.Rdp] = new RelayRdpLane(pairings),
                    [RelayLane.Desktop] = desktopLane,
                },
                waitForRelayAdmission: true,
                desktopGrants: desktopGrants,
                desktopAuthorization: desktopAuthorization,
                desktopBroker: desktopBroker,
                selfUpdate: new BrokerSelfUpdateHandler(desktopBroker));

            DirectLanServer? directLan = null;
            DirectMdnsAdvertiser? directMdns = null;
            DirectEnrollmentCoordinator? directEnrollment = null;
            Func<string, Guid, CancellationToken, ValueTask> revokePairing = service.RevokePairingAsync;
            Func<string, Guid, CancellationToken, ValueTask> revokeGrant = service.RevokeGrantDurablyAsync;
            if (directLanConfig is not null)
            {
                stop.ThrowIfCancellationRequested();
                DirectLanServer? activeDirect = null;
                directEnrollment = new DirectEnrollmentCoordinator(
                    endpointIdentity,
                    pairings,
                    grants,
                    desktopGrants,
                    activatePairing: async (owner, pairingId, token) =>
                    {
                        if (relayLoops)
                        {
                            try { await service.ActivatePairingAsync(owner, pairingId, token).ConfigureAwait(false); }
                            catch (ControlProtocolException) { /* Relay epoch bookkeeping only; the direct activation below is authoritative. */ }
                        }
                        await (activeDirect ?? throw new AuthorityException("AUTHORITY_DIRECT_NOT_STARTED"))
                            .ActivatePairingAsync(owner, pairingId, token).ConfigureAwait(false);
                    },
                    companionSpkiBase64: identityDescription.PublicKeySpkiBase64,
                    clock: effectiveClock);
                resources.Add(directEnrollment);

                var subnetOptions = new LanSubnetPolicyOptions { AllowPublicInterfaces = directLanConfig.AllowPublicInterfaces };
                directLan = new DirectLanServer(
                    new DirectLanServerOptions
                    {
                        BindAddress = directLanConfig.BindAddress,
                        Port = directLanConfig.Port,
                        SubnetPolicyOptions = subnetOptions,
                        Clock = effectiveClock,
                    },
                    endpointIdentity,
                    pairings,
                    service.Host,
                    directEnrollment,
                    new Dictionary<RelayLane, ICompanionRelayLaneHandler>
                    {
                        [RelayLane.File] = files,
                        [RelayLane.Rdp] = new RelayRdpLane(pairings),
                        [RelayLane.Desktop] = desktopLane,
                    },
                    desktopGrants,
                    desktopBroker,
                    new LanSubnetPolicy(subnetOptions, effectiveClock));
                resources.Add(directLan);
                activeDirect = directLan;

                // Relay-signed revocations (external relay mode) must also cut live direct sockets of the same peer.
                var direct = directLan;
                revokePairing = async (owner, pairingId, token) =>
                {
                    await service.RevokePairingAsync(owner, pairingId, token).ConfigureAwait(false);
                    var stopped = direct.StopPeer(owner, pairingId);
                    try { await Task.WhenAll(stopped).WaitAsync(TimeSpan.FromSeconds(5), CancellationToken.None).ConfigureAwait(false); }
                    catch { /* Sessions were cancelled; the reconcile loop re-checks the revoked epoch. */ }
                };
                revokeGrant = direct.RevokeGrantDurablyAsync;

                // Listen before the management pipe can mint invitations naming this port.
                directLan.Start();

                directMdns = new DirectMdnsAdvertiser(new DirectMdnsAdvertiserOptions
                {
                    CompanionDeviceId = config.DeviceId,
                    CompanionSpkiBase64 = identityDescription.PublicKeySpkiBase64,
                    LanPort = directLan.BoundPort,
                    AllowWindows10Tls12 = directEnrollment.AllowDiscoveryTls12,
                    FilterBindAddress = directLanConfig.BindAddress,
                });
                resources.Add(directMdns);
                directMdns.Start();

                if (!relayLoops)
                {
                    // jts-pair:// relay codes cannot complete without a relay; LAN Direct uses Windows-generated jtswin://pair codes.
                    onBeforeEnroll = _ => throw new EnrollmentException("ENROLLMENT_LAN_DIRECT_REQUIRES_WINDOWS_CODE");
                }
            }

            var directManagement = new AuthorityDirectManagement(
                config.DeviceId,
                directEnrollment,
                directLan,
                pairings,
                grants,
                desktopGrants,
                desktopBroker,
                service.Host,
                relayLoops ? service.RevokePairingAsync : null,
                effectiveClock,
                directMdns);
            resources.Add(directManagement);

            var enrollment = new EnrollmentCoordinator(
                State("enrollment-attempts.sealed"),
                config.RelayOrigin.AbsoluteUri,
                identityDescription.PublicKeySpkiBase64,
                endpointIdentity,
                protector,
                checkPath,
                pairings,
                grants,
                revokePairing,
                revokeGrant,
                service.ActivatePairingAsync,
                relay,
                service.DrainRevokedPeerAsync,
                desktopGrants,
                desktopBroker);
            resources.Add(enrollment);

            var components = new List<Func<CancellationToken, Task>>();
            if (relayLoops)
                components.Add(enrollment.RunAsync);
            var managementLoop = createDirectManagementLoop is not null
                ? createDirectManagementLoop(enrollment, onStatusQueried, onBeforeEnroll, onAfterRevoke, directManagement)
                : createManagementLoop?.Invoke(enrollment, onStatusQueried, onBeforeEnroll, onAfterRevoke);
            if (managementLoop is not null)
                components.Add(managementLoop);

            if (directLan is not null)
                return OwnDirect(service, directLan, directMdns, directManagement, relayLoops, identityDescription.CertificateExpiresAt, resources, [.. components]);
            return new AuthorityRuntime(
                identityDescription.CertificateExpiresAt,
                token => RunTogetherAsync([service.RunAsync, .. components], token),
                async () =>
                {
                    await service.DisposeAsync().ConfigureAwait(false);
                    if (lanRelay is not null)
                        await lanRelay.DisposeAsync().ConfigureAwait(false);
                },
                resources)
            {
                LanRelay = lanRelay,
                DirectManagement = directManagement,
            };
        }
        catch
        {
            if (ownedResources is null)
            {
                foreach (var resource in resources.AsEnumerable().Reverse())
                {
                    try { resource.Dispose(); } catch { }
                }
            }
            throw;
        }
    }

    internal static bool HasAnyActivePairing(DurableRelayPairingStore pairings, DateTimeOffset now)
    {
        for (var offset = 0; offset < 4096; offset += 64)
        {
            var page = pairings.ListLocally(offset, 64);
            if (page.Any(p => p.RevokedAt is null && p.ApprovedAt <= now && p.Policy?.ExpiresAt > now))
                return true;
            if (page.Count < 64)
                break;
        }
        return false;
    }

    private static bool HasRevokedWithoutActivePairing(DurableRelayPairingStore pairings, string controllerDeviceId, DateTimeOffset now)
    {
        var sawRevoked = false;
        for (var offset = 0; offset < 4096; offset += 64)
        {
            var page = pairings.ListLocally(offset, 64);
            foreach (var record in page)
            {
                if (!string.Equals(record.ControllerDeviceId, controllerDeviceId, StringComparison.Ordinal))
                    continue;
                if (record.RevokedAt is null && record.ApprovedAt <= now && record.Policy?.ExpiresAt > now)
                    return false;
                if (record.RevokedAt is not null)
                    sawRevoked = true;
            }
            if (page.Count < 64)
                break;
        }
        return sawRevoked;
    }

    private static string? TryReadDelegatedControllerSpki(string root, string localCompanionDeviceId, Action<string> checkPath)
    {
        var receiptPath = Path.Combine(root, "delegation-receipt.json");
        if (!File.Exists(receiptPath))
            return null;

        checkPath(receiptPath);
        try
        {
            using var stream = new FileStream(receiptPath, FileMode.Open, FileAccess.Read, FileShare.Read);
            if (stream.Length is < 1 or > AuthorityConfiguration.MaximumBytes)
                throw new AuthorityException("AUTHORITY_DELEGATION_RECEIPT_INVALID");

            var bytes = new byte[(int)stream.Length];
            stream.ReadExactly(bytes);
            if (bytes.Length >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF)
                throw new AuthorityException("AUTHORITY_DELEGATION_RECEIPT_INVALID");

            _ = StrictUtf8.GetCharCount(bytes);
            using var doc = JsonDocument.Parse(bytes, new JsonDocumentOptions
            {
                AllowTrailingCommas = false,
                CommentHandling = JsonCommentHandling.Disallow,
                MaxDepth = 6,
            });
            var rootElem = doc.RootElement;
            if (rootElem.ValueKind != JsonValueKind.Object
                || !rootElem.TryGetProperty("delegation", out var delegationElem)
                || delegationElem.ValueKind != JsonValueKind.Object)
            {
                throw new AuthorityException("AUTHORITY_DELEGATION_RECEIPT_INVALID");
            }

            if (!delegationElem.TryGetProperty("ControllerSPKIBase64", out var spkiProp)
                && !delegationElem.TryGetProperty("controllerSPKIBase64", out spkiProp))
            {
                throw new AuthorityException("AUTHORITY_DELEGATION_RECEIPT_INVALID");
            }

            if (spkiProp.ValueKind != JsonValueKind.String || spkiProp.GetString() is not { } spki)
                throw new AuthorityException("AUTHORITY_DELEGATION_RECEIPT_INVALID");

            _ = AuthorityConfiguration.ValidateCanonicalControllerSpki(spki, localCompanionDeviceId);
            return spki;
        }
        catch (Exception ex) when (ex is not AuthorityException)
        {
            throw new AuthorityException("AUTHORITY_DELEGATION_RECEIPT_INVALID");
        }
    }

    private static bool TryExtractEnrollmentInvitationId(string code, out Guid invitationId)
    {
        const string prefix = "jts-pair://enroll?";
        if (code.StartsWith(prefix, StringComparison.Ordinal))
        {
            foreach (var part in code[prefix.Length..].Split('&'))
            {
                var kv = part.Split('=');
                if (kv.Length == 2
                    && string.Equals(kv[0], "id", StringComparison.Ordinal)
                    && Guid.TryParseExact(kv[1], "D", out invitationId)
                    && invitationId != Guid.Empty)
                {
                    return true;
                }
            }
        }

        invitationId = Guid.Empty;
        return false;
    }

    private static string? ResolveConfiguredLanPublicHost(Uri relayOrigin, AuthorityLanDirectConfiguration lan)
    {
        if (relayOrigin.Port != lan.Port)
            return null;

        var host = relayOrigin.DnsSafeHost;
        if (IPAddress.TryParse(host, out _))
            return host;

        if (string.Equals(host, "localhost", StringComparison.OrdinalIgnoreCase)
            || string.Equals(host, Environment.MachineName, StringComparison.OrdinalIgnoreCase))
        {
            return host;
        }

        return null;
    }

    internal static async Task RunTogetherAsync(Func<CancellationToken, Task>[] components, CancellationToken token)
    {
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(token);
        var tasks = new List<Task>();
        try
        {
            foreach (var run in components) tasks.Add(run(linked.Token));
            var first = await Task.WhenAny(tasks).ConfigureAwait(false);
            await first.ConfigureAwait(false);
            if (!token.IsCancellationRequested) throw new AuthorityException("AUTHORITY_COMPONENT_STOPPED");
        }
        finally
        {
            linked.Cancel();
            try { await Task.WhenAll(tasks).ConfigureAwait(false); } catch { /* Every component observed; propagate the first failure. */ }
        }
    }

    private sealed class AsyncResource(IAsyncDisposable value) : IDisposable
    { public void Dispose() => value.DisposeAsync().AsTask().GetAwaiter().GetResult(); }
}
