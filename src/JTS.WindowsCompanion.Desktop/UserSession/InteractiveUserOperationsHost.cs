using System.Diagnostics;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.Json;
using JTS.WindowsCompanion.Automation;
using JTS.WindowsCompanion.Desktop.Wire;
using JTS.WindowsCompanion.Files;
using JTS.WindowsCompanion.Protocol;
using JTS.WindowsCompanion.Shell;

namespace JTS.WindowsCompanion.Desktop.UserSession;

public sealed record InteractiveUserIdentity(string UserSid, int SessionId);

public interface IUserIdentityProvider
{
    InteractiveUserIdentity GetCurrentIdentity();
}

public sealed class WindowsCurrentUserIdentityProvider : IUserIdentityProvider
{
    public static readonly WindowsCurrentUserIdentityProvider Instance = new();

    public InteractiveUserIdentity GetCurrentIdentity()
    {
        using var identity = WindowsIdentity.GetCurrent();
        var sid = identity.User?.Value ?? string.Empty;
        var sessionId = Process.GetCurrentProcess().SessionId;
        return new InteractiveUserIdentity(sid, sessionId);
    }
}

public interface IShellCommandExecutor
{
    ValueTask<ShellExecutionResult> ExecuteAsync(ShellExecutionRequest request, CancellationToken cancellationToken);
}

public sealed class PowerShellCommandExecutorAdapter : IShellCommandExecutor
{
    private readonly CurrentUserPowerShellExecutor _executor;

    public PowerShellCommandExecutorAdapter(CurrentUserPowerShellExecutor executor)
    {
        _executor = executor ?? throw new ArgumentNullException(nameof(executor));
    }

    public ValueTask<ShellExecutionResult> ExecuteAsync(ShellExecutionRequest request, CancellationToken cancellationToken) =>
        _executor.ExecuteAsync(request, cancellationToken);
}

public interface IDesktopUserOperationsDispatcher
{
    ValueTask<DesktopEnvelope> DispatchAsync(DesktopEnvelope request, CancellationToken cancellationToken);
}

/// <summary>
/// Interactive logged-in user host handling bindUserSession, user.uia, user.command, and user.files.
/// Hard-rejects LocalSystem (S-1-5-18), LocalService/NetworkService, and Session 0 both at startup
/// and on every dispatched request.
/// </summary>
public sealed class InteractiveUserOperationsHost : IDesktopUserOperationsDispatcher
{
    public const string ExecutionIdentityValue = "interactive-user";
    public const string DefaultSharedRootId = "shared";
    public const int MaximumInlineFileBytes = 512 * 1024;
    public const int MaximumUiaObservations = 128;
    public static readonly TimeSpan UiaObservationTtl = TimeSpan.FromSeconds(60);

    private static readonly int MaximumInlineBase64Chars = ((MaximumInlineFileBytes + 2) / 3) * 4;

    private readonly object _gate = new();
    private readonly IUserIdentityProvider _identityProvider;
    private readonly IUiAutomationService _uiAutomation;
    private readonly IShellCommandExecutor _shellExecutor;
    private readonly FileSandbox _fileSandbox;
    private readonly SandboxedFileService _fileService;
    private readonly Func<Guid, int, bool>? _verifyPrimarySession;
    private readonly Func<DateTimeOffset> _clock;
    private readonly Dictionary<Guid, (Guid Generation, int SessionId, DateTimeOffset IssuedAt)> _uiaObservations = new();

    private Guid? _boundGeneration;
    private int? _boundSessionId;

    public InteractiveUserOperationsHost(
        IUiAutomationService uiAutomation,
        CurrentUserPowerShellExecutor powerShellExecutor,
        FileSandbox fileSandbox,
        SandboxedFileService fileService,
        IUserIdentityProvider? identityProvider = null,
        Func<Guid, int, bool>? verifyPrimarySession = null,
        Func<DateTimeOffset>? clock = null)
        : this(
            uiAutomation,
            new PowerShellCommandExecutorAdapter(powerShellExecutor ?? throw new ArgumentNullException(nameof(powerShellExecutor))),
            fileSandbox,
            fileService,
            identityProvider,
            verifyPrimarySession,
            clock)
    {
    }

    public InteractiveUserOperationsHost(
        IUiAutomationService uiAutomation,
        IShellCommandExecutor shellExecutor,
        FileSandbox fileSandbox,
        SandboxedFileService fileService,
        IUserIdentityProvider? identityProvider = null,
        Func<Guid, int, bool>? verifyPrimarySession = null,
        Func<DateTimeOffset>? clock = null)
    {
        _uiAutomation = uiAutomation ?? throw new ArgumentNullException(nameof(uiAutomation));
        _shellExecutor = shellExecutor ?? throw new ArgumentNullException(nameof(shellExecutor));
        _fileSandbox = fileSandbox ?? throw new ArgumentNullException(nameof(fileSandbox));
        _fileService = fileService ?? throw new ArgumentNullException(nameof(fileService));
        _identityProvider = identityProvider ?? WindowsCurrentUserIdentityProvider.Instance;
        _verifyPrimarySession = verifyPrimarySession;
        _clock = clock ?? (() => DateTimeOffset.UtcNow);

        // Hard startup guard: refuse instantiation under LocalSystem (S-1-5-18) or Session 0.
        _ = RequireVerifiedInteractiveIdentity();
    }

    public static InteractiveUserIdentity ValidateInteractiveIdentity(InteractiveUserIdentity identity)
    {
        ArgumentNullException.ThrowIfNull(identity);
        if (string.IsNullOrWhiteSpace(identity.UserSid)
            || identity.UserSid.Length > 184
            || !identity.UserSid.StartsWith("S-1-", StringComparison.Ordinal)
            || string.Equals(identity.UserSid, "S-1-5-18", StringComparison.OrdinalIgnoreCase)
            || string.Equals(identity.UserSid, "S-1-5-19", StringComparison.OrdinalIgnoreCase)
            || string.Equals(identity.UserSid, "S-1-5-20", StringComparison.OrdinalIgnoreCase)
            || identity.SessionId < 1)
        {
            throw new DesktopOperationException(
                DesktopErrorCodes.UserIdentityNotVerified,
                "Interactive user operations cannot run as LocalSystem/Service or in Session 0.");
        }

        return identity;
    }

    public async ValueTask<DesktopEnvelope> DispatchAsync(DesktopEnvelope request, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (request.Kind != "request" || request.Id is null || string.IsNullOrEmpty(request.Operation))
        {
            throw new DesktopProtocolException(DesktopErrorCodes.FrameInvalid, "InteractiveUserOperationsHost expects kind='request' envelopes.");
        }

        try
        {
            var identity = RequireVerifiedInteractiveIdentity();
            var responseBody = request.Operation switch
            {
                "bindUserSession" => HandleBindUserSession(request, identity),
                "user.uia" => await HandleUiaAsync(request, identity, cancellationToken).ConfigureAwait(false),
                "user.command" => await HandleCommandAsync(request, identity, cancellationToken).ConfigureAwait(false),
                "user.files" => await HandleFilesAsync(request, identity, cancellationToken).ConfigureAwait(false),
                _ => throw new DesktopOperationException(DesktopErrorCodes.OperationUnsupported, $"Unsupported user operation '{request.Operation}'."),
            };

            return DesktopEnvelope.CreateResponse(
                request.Id,
                request.Operation,
                request.Generation,
                identity.SessionId,
                responseBody);
        }
        catch (DesktopOperationException ex)
        {
            return DesktopEnvelope.CreateErrorResponse(
                request.Id,
                request.Operation,
                request.Generation,
                request.SessionId,
                ex.ErrorCode);
        }
    }

    private InteractiveUserIdentity RequireVerifiedInteractiveIdentity() =>
        ValidateInteractiveIdentity(_identityProvider.GetCurrentIdentity());

    private object HandleBindUserSession(DesktopEnvelope request, InteractiveUserIdentity identity)
    {
        var body = request.Body;
        if (body.ValueKind != JsonValueKind.Object)
        {
            throw new DesktopOperationException(DesktopErrorCodes.RequestInvalid, "bindUserSession body must be an object.");
        }

        var generationText = ReadRequiredString(body, "generation", 36);
        if (!DesktopEnvelopeWire.TryParseLowercaseUuid(generationText, out var requestedGeneration)
            || requestedGeneration == Guid.Empty
            || requestedGeneration != request.Generation)
        {
            throw new DesktopOperationException(DesktopErrorCodes.SessionChanged, "bindUserSession generation mismatch.");
        }

        var requestedSessionId = ReadRequiredInt32(body, "sessionId");
        if (requestedSessionId != identity.SessionId || request.SessionId != identity.SessionId)
        {
            throw new DesktopOperationException(
                DesktopErrorCodes.SessionChanged,
                "bindUserSession sessionId does not match the interactive user's Windows session.");
        }

        if (_verifyPrimarySession is not null && !_verifyPrimarySession(requestedGeneration, requestedSessionId))
        {
            throw new DesktopOperationException(
                DesktopErrorCodes.SessionChanged,
                "bindUserSession generation is not active on the primary desktop session.");
        }

        lock (_gate)
        {
            _boundGeneration = requestedGeneration;
            _boundSessionId = requestedSessionId;
            _uiaObservations.Clear();
        }

        return new Dictionary<string, object?>(StringComparer.Ordinal)
        {
            ["bound"] = true,
            ["executionIdentity"] = ExecutionIdentityValue,
            ["userSID"] = identity.UserSid,
        };
    }

    private void RequireBoundSession(DesktopEnvelope request, InteractiveUserIdentity identity)
    {
        lock (_gate)
        {
            if (_boundGeneration is null || _boundSessionId is null)
            {
                throw new DesktopOperationException(DesktopErrorCodes.UserNotBound, "Call bindUserSession before invoking user.* operations.");
            }

            if (_boundGeneration.Value != request.Generation
                || _boundSessionId.Value != request.SessionId
                || _boundSessionId.Value != identity.SessionId)
            {
                throw new DesktopOperationException(DesktopErrorCodes.SessionChanged, "User operation generation or session changed.");
            }
        }

        if (_verifyPrimarySession is not null && !_verifyPrimarySession(request.Generation, identity.SessionId))
        {
            throw new DesktopOperationException(DesktopErrorCodes.SessionChanged, "Primary desktop generation rotated.");
        }
    }

    private async ValueTask<object> HandleUiaAsync(
        DesktopEnvelope request,
        InteractiveUserIdentity identity,
        CancellationToken cancellationToken)
    {
        RequireBoundSession(request, identity);
        var body = request.Body;
        var method = ReadRequiredString(body, "method", 32);

        try
        {
            switch (method)
            {
                case "snapshot":
                {
                    var maxDepth = ReadOptionalInt32(body, "maximumDepth") ?? 8;
                    var maxNodes = ReadOptionalInt32(body, "maximumNodes") ?? 2_000;
                    var snapshot = await _uiAutomation.SnapshotAsync(maxDepth, maxNodes, cancellationToken).ConfigureAwait(false);
                    var sanitizedSnapshot = snapshot with { Root = SanitizeUiaElement(snapshot.Root) };
                    var observationId = IssueUiaObservation(request.Generation, identity.SessionId);
                    return BuildUserResponse(identity, sanitizedSnapshot, observationId);
                }

                case "find":
                {
                    var hasIncomingObservation = TryReadOptionalUuid(body, "observationID", out var incomingObservationId);
                    if (hasIncomingObservation)
                    {
                        ConsumeUiaObservation(incomingObservationId, request.Generation, identity.SessionId);
                    }

                    var selector = ReadSelector(body);
                    var maxResults = ReadOptionalInt32(body, "maximumResults") ?? 100;
                    var elements = await _uiAutomation.FindAsync(selector, maxResults, cancellationToken).ConfigureAwait(false);
                    if (hasIncomingObservation && elements.Count == 0)
                    {
                        throw new DesktopOperationException(DesktopErrorCodes.UiaElementNotFound, "UI Automation element was not found.");
                    }

                    var sanitizedElements = elements.Select(SanitizeUiaElement).ToArray();
                    var observationId = IssueUiaObservation(request.Generation, identity.SessionId);
                    return BuildUserResponse(identity, sanitizedElements, observationId);
                }

                case "wait":
                {
                    if (TryReadOptionalUuid(body, "observationID", out var incomingObservationId))
                    {
                        ConsumeUiaObservation(incomingObservationId, request.Generation, identity.SessionId);
                    }

                    var selector = ReadSelector(body);
                    var timeoutMs = ReadOptionalInt32(body, "timeoutMilliseconds") ?? 30_000;
                    var element = await _uiAutomation.WaitAsync(selector, TimeSpan.FromMilliseconds(timeoutMs), cancellationToken).ConfigureAwait(false);
                    var sanitizedElement = SanitizeUiaElement(element);
                    var observationId = IssueUiaObservation(request.Generation, identity.SessionId);
                    return BuildUserResponse(identity, sanitizedElement, observationId);
                }

                case "invoke":
                {
                    var incomingObs = ReadRequiredUuid(body, "observationID", DesktopErrorCodes.UiaObservationUnavailable);
                    ConsumeUiaObservation(incomingObs, request.Generation, identity.SessionId);
                    var selector = ReadSelector(body);
                    await _uiAutomation.InvokeAsync(selector, cancellationToken).ConfigureAwait(false);
                    return BuildUserResponse(identity, new { completed = true });
                }

                case "setValue":
                {
                    var incomingObs = ReadRequiredUuid(body, "observationID", DesktopErrorCodes.UiaObservationUnavailable);
                    ConsumeUiaObservation(incomingObs, request.Generation, identity.SessionId);
                    var selector = ReadSelector(body);
                    if (!body.TryGetProperty("value", out var valProp) || valProp.ValueKind != JsonValueKind.String || valProp.GetString() is not { } value)
                    {
                        throw new DesktopOperationException(DesktopErrorCodes.RequestInvalid, "UIA setValue requires a string 'value'.");
                    }

                    await _uiAutomation.SetValueAsync(selector, value, cancellationToken).ConfigureAwait(false);
                    return BuildUserResponse(identity, new { completed = true });
                }

                case "select":
                {
                    var incomingObs = ReadRequiredUuid(body, "observationID", DesktopErrorCodes.UiaObservationUnavailable);
                    ConsumeUiaObservation(incomingObs, request.Generation, identity.SessionId);
                    var selector = ReadSelector(body);
                    await _uiAutomation.SelectAsync(selector, cancellationToken).ConfigureAwait(false);
                    return BuildUserResponse(identity, new { completed = true });
                }

                default:
                    throw new DesktopOperationException(DesktopErrorCodes.OperationUnsupported, $"Unsupported user.uia method '{method}'.");
            }
        }
        catch (DesktopOperationException)
        {
            throw;
        }
        catch (CompanionProtocolException ex)
        {
            throw new DesktopOperationException(DesktopErrorCodes.EnsureValid(ex.Code, DesktopErrorCodes.RequestInvalid), ex.Message, ex);
        }
        catch (KeyNotFoundException ex)
        {
            throw new DesktopOperationException(DesktopErrorCodes.UiaElementNotFound, ex.Message, ex);
        }
        catch (TimeoutException ex)
        {
            throw new DesktopOperationException("UIA_TIMEOUT", ex.Message, ex);
        }
        catch (ArgumentException ex)
        {
            throw new DesktopOperationException(DesktopErrorCodes.RequestInvalid, ex.Message, ex);
        }
        catch (InvalidOperationException ex)
        {
            throw new DesktopOperationException("UIA_PATTERN_UNSUPPORTED", ex.Message, ex);
        }
        catch (Exception ex) when (ex is not OperationCanceledException and (System.Runtime.InteropServices.COMException or SystemException))
        {
            throw new DesktopOperationException(DesktopErrorCodes.UiaElementNotFound, ex.Message, ex);
        }
    }

    private async ValueTask<object> HandleCommandAsync(
        DesktopEnvelope request,
        InteractiveUserIdentity identity,
        CancellationToken cancellationToken)
    {
        RequireBoundSession(request, identity);
        var body = request.Body;

        var requiresElevation = ReadOptionalBoolean(body, "requiresElevation") ?? false;
        var hasLeaseFields = (body.TryGetProperty("elevationLeaseId", out var leaseProp) && leaseProp.ValueKind != JsonValueKind.Null)
            || (body.TryGetProperty("elevationActionId", out var actionProp) && actionProp.ValueKind != JsonValueKind.Null);

        if (requiresElevation || hasLeaseFields)
        {
            throw new DesktopOperationException(
                DesktopErrorCodes.ElevationLeaseUnavailable,
                "Elevated commands are not available on the current-user desktop lane.");
        }

        var script = ReadRequiredString(body, "script", 64 * 1024);
        var rootId = ReadOptionalString(body, "rootId", 128) ?? DefaultSharedRootId;
        var workingDirectory = ReadOptionalString(body, "workingDirectory", 32_768) ?? ".";
        var timeoutMs = ReadOptionalInt32(body, "timeoutMilliseconds") ?? 60_000;
        var maxOutputBytes = ReadOptionalInt32(body, "maximumOutputBytes") ?? (128 * 1024);
        var env = ReadOptionalEnvironment(body);

        var shellRequest = new ShellExecutionRequest(
            Script: script,
            RootId: rootId,
            WorkingDirectory: workingDirectory,
            TimeoutMilliseconds: timeoutMs,
            MaximumOutputBytes: maxOutputBytes,
            Environment: env,
            RequiresElevation: false);

        ShellExecutionResult result;
        try
        {
            result = await _shellExecutor.ExecuteAsync(shellRequest, cancellationToken).ConfigureAwait(false);
        }
        catch (FileSandboxException ex)
        {
            throw new DesktopOperationException(DesktopErrorCodes.EnsureValid(ex.Code, DesktopErrorCodes.RequestInvalid), ex.Message, ex);
        }
        catch (UnauthorizedAccessException ex)
        {
            throw new DesktopOperationException(DesktopErrorCodes.ElevationLeaseUnavailable, ex.Message, ex);
        }
        catch (ArgumentException ex)
        {
            throw new DesktopOperationException(DesktopErrorCodes.RequestInvalid, ex.Message, ex);
        }

        return BuildUserResponse(identity, new
        {
            exitCode = result.ExitCode,
            standardOutput = result.StandardOutput,
            standardError = result.StandardError,
            timedOut = result.TimedOut,
            outputTruncated = result.OutputTruncated,
            durationMilliseconds = result.DurationMilliseconds,
        });
    }

    private async ValueTask<object> HandleFilesAsync(
        DesktopEnvelope request,
        InteractiveUserIdentity identity,
        CancellationToken cancellationToken)
    {
        RequireBoundSession(request, identity);
        var body = request.Body;

        var method = ReadRequiredString(body, "method", 32);
        var rootId = ReadOptionalString(body, "rootId", 128) ?? DefaultSharedRootId;
        var relativePath = ReadRequiredString(body, "relativePath", 32_768);

        try
        {
            switch (method)
            {
                case "list":
                {
                    var entries = relativePath == "."
                        ? ListRootDirectory(rootId, cancellationToken)
                        : await _fileService.ListAsync(rootId, relativePath, cancellationToken).ConfigureAwait(false);
                    return BuildUserResponse(identity, new { entries });
                }

                case "stat":
                {
                    var includeSha256 = ReadOptionalBoolean(body, "includeSha256") ?? true;
                    RemoteFileInfo info;
                    if (relativePath == ".")
                    {
                        var rootPath = _fileSandbox.ResolveDirectory(rootId, ".");
                        var dir = new DirectoryInfo(rootPath.FullPath);
                        info = new RemoteFileInfo(dir.Name, ".", IsDirectory: true, Length: 0, dir.LastWriteTimeUtc);
                    }
                    else
                    {
                        info = await _fileService.StatAsync(rootId, relativePath, includeSha256, cancellationToken).ConfigureAwait(false);
                    }

                    return BuildUserResponse(identity, info);
                }

                case "read":
                {
                    FileReadResult read;
                    try
                    {
                        read = await _fileService.ReadAsync(rootId, relativePath, MaximumInlineFileBytes, cancellationToken).ConfigureAwait(false);
                    }
                    catch (FileSandboxException ex) when (ex.Code == "FILE_TOO_LARGE")
                    {
                        throw new DesktopOperationException(
                            DesktopErrorCodes.BinaryTransferRequired,
                            "Files larger than 512 KiB require the dedicated file transfer lane.",
                            ex);
                    }

                    return BuildUserResponse(identity, new
                    {
                        relativePath = read.RelativePath,
                        contentBase64 = Convert.ToBase64String(read.Content.Span),
                        sha256 = read.Sha256,
                        length = read.Content.Length,
                        lastWriteTimeUtc = read.LastWriteTimeUtc,
                    });
                }

                case "write":
                {
                    if (!body.TryGetProperty("contentBase64", out var contentProp) || contentProp.ValueKind != JsonValueKind.String)
                    {
                        throw new DesktopOperationException(DesktopErrorCodes.RequestInvalid, "File write requires contentBase64.");
                    }

                    var encoded = contentProp.GetString() ?? string.Empty;
                    if (encoded.Length > MaximumInlineBase64Chars)
                    {
                        throw new DesktopOperationException(DesktopErrorCodes.BinaryTransferRequired, "Inline writes cannot exceed 512 KiB.");
                    }

                    byte[] bytes;
                    try
                    {
                        bytes = Convert.FromBase64String(encoded);
                    }
                    catch (FormatException ex)
                    {
                        throw new DesktopOperationException("CONTENT_INVALID", "Invalid base64 content.", ex);
                    }

                    if (bytes.Length > MaximumInlineFileBytes)
                    {
                        throw new DesktopOperationException(DesktopErrorCodes.BinaryTransferRequired, "Inline writes cannot exceed 512 KiB.");
                    }

                    var expectedSha256 = ReadOptionalString(body, "expectedSha256", 64)
                        ?? Convert.ToHexString(SHA256.HashData(bytes));
                    var overwrite = ReadOptionalBoolean(body, "overwrite") ?? false;

                    var written = await _fileService.WriteAsync(
                        new FileWriteRequest(rootId, relativePath, bytes, expectedSha256, overwrite),
                        cancellationToken).ConfigureAwait(false);
                    return BuildUserResponse(identity, written);
                }

                default:
                    throw new DesktopOperationException(DesktopErrorCodes.OperationUnsupported, $"Unsupported user.files method '{method}'.");
            }
        }
        catch (DesktopOperationException)
        {
            throw;
        }
        catch (FileSandboxException ex)
        {
            throw new DesktopOperationException(DesktopErrorCodes.EnsureValid(ex.Code, DesktopErrorCodes.RequestInvalid), ex.Message, ex);
        }
    }

    private IReadOnlyList<RemoteFileInfo> ListRootDirectory(string rootId, CancellationToken cancellationToken)
    {
        var rootPath = _fileSandbox.ResolveDirectory(rootId, ".");
        var entries = new List<RemoteFileInfo>();
        foreach (var entry in new DirectoryInfo(rootPath.FullPath).EnumerateFileSystemInfos())
        {
            cancellationToken.ThrowIfCancellationRequested();
            if ((entry.Attributes & FileAttributes.ReparsePoint) != 0)
            {
                continue;
            }

            var isDirectory = (entry.Attributes & FileAttributes.Directory) != 0;
            entries.Add(new RemoteFileInfo(
                entry.Name,
                entry.Name,
                isDirectory,
                isDirectory ? 0 : ((FileInfo)entry).Length,
                entry.LastWriteTimeUtc));
        }

        return entries
            .OrderByDescending(e => e.IsDirectory)
            .ThenBy(e => e.Name, StringComparer.OrdinalIgnoreCase)
            .ToArray();
    }

    private string IssueUiaObservation(Guid generation, int sessionId)
    {
        var now = _clock();
        var id = Guid.NewGuid();

        lock (_gate)
        {
            PruneUiaObservationsLocked(now);
            while (_uiaObservations.Count >= MaximumUiaObservations)
            {
                Guid? oldestKey = null;
                var oldestTime = DateTimeOffset.MaxValue;
                foreach (var kvp in _uiaObservations)
                {
                    if (kvp.Value.IssuedAt < oldestTime)
                    {
                        oldestTime = kvp.Value.IssuedAt;
                        oldestKey = kvp.Key;
                    }
                }

                if (oldestKey is null)
                {
                    break;
                }

                _uiaObservations.Remove(oldestKey.Value);
            }

            _uiaObservations[id] = (generation, sessionId, now);
        }

        return id.ToString("D");
    }

    private void ConsumeUiaObservation(Guid observationId, Guid currentGeneration, int currentSessionId)
    {
        var now = _clock();
        (Guid Generation, int SessionId, DateTimeOffset IssuedAt) entry;

        lock (_gate)
        {
            if (!_uiaObservations.Remove(observationId, out entry))
            {
                PruneUiaObservationsLocked(now);
                throw new DesktopOperationException(
                    DesktopErrorCodes.UiaObservationStale,
                    "UIA observation ID is unknown, expired, or already consumed.");
            }

            PruneUiaObservationsLocked(now);
        }

        if (entry.Generation != currentGeneration || entry.SessionId != currentSessionId)
        {
            throw new DesktopOperationException(DesktopErrorCodes.SessionChanged, "UIA observation belongs to a previous generation.");
        }

        var age = now - entry.IssuedAt;
        if (age > UiaObservationTtl || age < TimeSpan.FromSeconds(-5))
        {
            throw new DesktopOperationException(DesktopErrorCodes.UiaObservationStale, "UIA observation has expired.");
        }
    }

    private void PruneUiaObservationsLocked(DateTimeOffset now)
    {
        List<Guid>? expired = null;
        foreach (var kvp in _uiaObservations)
        {
            if (now - kvp.Value.IssuedAt > UiaObservationTtl)
            {
                expired ??= [];
                expired.Add(kvp.Key);
            }
        }

        if (expired is not null)
        {
            foreach (var key in expired)
            {
                _uiaObservations.Remove(key);
            }
        }
    }

    public const int MaximumUiaTextCodeUnits = 4096;

    internal static UiaElement SanitizeUiaElement(UiaElement element)
    {
        ArgumentNullException.ThrowIfNull(element);

        var runtimeId = SanitizeBoundedUiaText(element.RuntimeId) ?? "0";
        var automationId = SanitizeBoundedUiaText(element.AutomationId);
        var name = SanitizeBoundedUiaText(element.Name);
        var controlType = SanitizeBoundedUiaText(element.ControlType) ?? "Custom";

        IReadOnlyList<UiaElement> sanitizedChildren;
        if (element.Children is null || element.Children.Count == 0)
        {
            sanitizedChildren = [];
        }
        else
        {
            var list = new UiaElement[element.Children.Count];
            for (var i = 0; i < element.Children.Count; i++)
            {
                list[i] = SanitizeUiaElement(element.Children[i]);
            }

            sanitizedChildren = list;
        }

        return new UiaElement(
            RuntimeId: runtimeId,
            AutomationId: automationId,
            Name: name,
            ControlType: controlType,
            ProcessId: element.ProcessId,
            IsEnabled: element.IsEnabled,
            IsOffscreen: element.IsOffscreen,
            Bounds: SanitizeBounds(element.Bounds),
            Children: sanitizedChildren);
    }

    internal static string? SanitizeBoundedUiaText(string? value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return null;
        }

        var needsSanitize = value.Length > MaximumUiaTextCodeUnits;
        if (!needsSanitize)
        {
            for (var i = 0; i < value.Length; i++)
            {
                var ch = value[i];
                if (ch == '\0')
                {
                    needsSanitize = true;
                    break;
                }

                if (char.IsHighSurrogate(ch))
                {
                    if (i + 1 >= value.Length || !char.IsLowSurrogate(value[i + 1]))
                    {
                        needsSanitize = true;
                        break;
                    }

                    i++;
                }
                else if (char.IsLowSurrogate(ch))
                {
                    needsSanitize = true;
                    break;
                }
            }
        }

        if (!needsSanitize)
        {
            return value;
        }

        var builder = new System.Text.StringBuilder(Math.Min(value.Length, MaximumUiaTextCodeUnits));
        for (var i = 0; i < value.Length && builder.Length < MaximumUiaTextCodeUnits; i++)
        {
            var ch = value[i];
            if (ch == '\0')
            {
                continue;
            }

            if (char.IsHighSurrogate(ch))
            {
                if (i + 1 < value.Length && char.IsLowSurrogate(value[i + 1]))
                {
                    // Avoid splitting a UTF-16 surrogate pair across the 4096 code-unit boundary.
                    if (builder.Length + 2 > MaximumUiaTextCodeUnits)
                    {
                        break;
                    }

                    builder.Append(ch);
                    builder.Append(value[i + 1]);
                    i++;
                }
                else
                {
                    builder.Append('\uFFFD');
                }
            }
            else if (char.IsLowSurrogate(ch))
            {
                builder.Append('\uFFFD');
            }
            else
            {
                builder.Append(ch);
            }
        }

        return builder.Length == 0 ? null : builder.ToString();
    }

    private static UiaBounds SanitizeBounds(UiaBounds? bounds)
    {
        if (bounds is null
            || !double.IsFinite(bounds.X)
            || !double.IsFinite(bounds.Y)
            || !double.IsFinite(bounds.Width)
            || !double.IsFinite(bounds.Height)
            || bounds.Width < 0
            || bounds.Height < 0)
        {
            return new UiaBounds(0, 0, 0, 0);
        }

        return bounds;
    }

    private static Dictionary<string, object?> BuildUserResponse(
        InteractiveUserIdentity identity,
        object result,
        string? observationId = null)
    {
        var response = new Dictionary<string, object?>(StringComparer.Ordinal)
        {
            ["executionIdentity"] = ExecutionIdentityValue,
            ["userSID"] = identity.UserSid,
            ["result"] = result,
        };

        if (observationId is not null)
        {
            response["observationID"] = observationId;
        }

        return response;
    }

    private static UiaSelector ReadSelector(JsonElement body)
    {
        if (!body.TryGetProperty("selector", out var selectorElement) || selectorElement.ValueKind != JsonValueKind.Object)
        {
            throw new DesktopOperationException(DesktopErrorCodes.RequestInvalid, "UIA selector object is required.");
        }

        var automationId = ReadOptionalString(selectorElement, "automationId", 512);
        var name = ReadOptionalString(selectorElement, "name", 1024);
        var controlType = ReadOptionalString(selectorElement, "controlType", 64);
        var processId = ReadOptionalInt32(selectorElement, "processId");
        var selector = new UiaSelector(automationId, name, controlType, processId);
        selector.Validate();
        return selector;
    }

    private static IReadOnlyDictionary<string, string>? ReadOptionalEnvironment(JsonElement body)
    {
        if (!body.TryGetProperty("environment", out var envElement) || envElement.ValueKind == JsonValueKind.Null)
        {
            return null;
        }

        if (envElement.ValueKind != JsonValueKind.Object)
        {
            throw new DesktopOperationException(DesktopErrorCodes.RequestInvalid, "Command environment must be an object.");
        }

        var dict = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var prop in envElement.EnumerateObject())
        {
            if (dict.Count >= 64 || prop.Value.ValueKind != JsonValueKind.String || prop.Value.GetString() is not { } val)
            {
                throw new DesktopOperationException(DesktopErrorCodes.RequestInvalid, "Invalid environment entry.");
            }

            dict[prop.Name] = val;
        }

        return dict;
    }

    private static string ReadRequiredString(JsonElement obj, string key, int maxLength)
    {
        if (!obj.TryGetProperty(key, out var prop) || prop.ValueKind != JsonValueKind.String)
        {
            throw new DesktopOperationException(DesktopErrorCodes.RequestInvalid, $"Property '{key}' is required.");
        }

        var value = prop.GetString();
        if (string.IsNullOrEmpty(value) || value.Length > maxLength || value.Contains('\0', StringComparison.Ordinal))
        {
            throw new DesktopOperationException(DesktopErrorCodes.RequestInvalid, $"Property '{key}' is invalid.");
        }

        return value;
    }

    private static string? ReadOptionalString(JsonElement obj, string key, int maxLength)
    {
        if (!obj.TryGetProperty(key, out var prop) || prop.ValueKind == JsonValueKind.Null)
        {
            return null;
        }

        if (prop.ValueKind != JsonValueKind.String)
        {
            throw new DesktopOperationException(DesktopErrorCodes.RequestInvalid, $"Property '{key}' must be a string.");
        }

        var value = prop.GetString();
        if (value is null || value.Length == 0 || value.Length > maxLength || value.Contains('\0', StringComparison.Ordinal))
        {
            throw new DesktopOperationException(DesktopErrorCodes.RequestInvalid, $"Property '{key}' is invalid.");
        }

        return value;
    }

    private static int ReadRequiredInt32(JsonElement obj, string key)
    {
        if (!obj.TryGetProperty(key, out var prop) || prop.ValueKind != JsonValueKind.Number || !prop.TryGetInt32(out var val))
        {
            throw new DesktopOperationException(DesktopErrorCodes.RequestInvalid, $"Property '{key}' must be an integer.");
        }

        return val;
    }

    private static int? ReadOptionalInt32(JsonElement obj, string key)
    {
        if (!obj.TryGetProperty(key, out var prop) || prop.ValueKind == JsonValueKind.Null)
        {
            return null;
        }

        if (prop.ValueKind != JsonValueKind.Number || !prop.TryGetInt32(out var val))
        {
            throw new DesktopOperationException(DesktopErrorCodes.RequestInvalid, $"Property '{key}' must be an integer.");
        }

        return val;
    }

    private static bool? ReadOptionalBoolean(JsonElement obj, string key)
    {
        if (!obj.TryGetProperty(key, out var prop) || prop.ValueKind == JsonValueKind.Null)
        {
            return null;
        }

        if (prop.ValueKind is not (JsonValueKind.True or JsonValueKind.False))
        {
            throw new DesktopOperationException(DesktopErrorCodes.RequestInvalid, $"Property '{key}' must be a boolean.");
        }

        return prop.GetBoolean();
    }

    private static Guid ReadRequiredUuid(JsonElement obj, string key, string errorCode)
    {
        if (!TryReadOptionalUuid(obj, key, out var id))
        {
            throw new DesktopOperationException(errorCode, $"Property '{key}' is required.");
        }

        return id;
    }

    private static bool TryReadOptionalUuid(JsonElement obj, string key, out Guid uuid)
    {
        if (!obj.TryGetProperty(key, out var prop) || prop.ValueKind == JsonValueKind.Null)
        {
            uuid = Guid.Empty;
            return false;
        }

        if (prop.ValueKind != JsonValueKind.String
            || prop.GetString() is not { } text
            || !DesktopEnvelopeWire.TryParseLowercaseUuid(text, out uuid)
            || uuid == Guid.Empty)
        {
            throw new DesktopOperationException(DesktopErrorCodes.UiaObservationUnavailable, $"Property '{key}' must be a lowercase UUID.");
        }

        return true;
    }
}
