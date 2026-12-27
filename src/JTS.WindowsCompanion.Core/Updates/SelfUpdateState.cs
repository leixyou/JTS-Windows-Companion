using System.Globalization;
using System.Text;
using System.Text.Json;
using JTS.WindowsCompanion.Security;

namespace JTS.WindowsCompanion.Updates;

public static class SelfUpdateStates
{
    public const string Idle = "idle";
    public const string Checking = "checking";
    public const string Downloading = "downloading";
    public const string Verifying = "verifying";
    public const string Applying = "applying";
    public const string Succeeded = "succeeded";
    public const string RolledBack = "rolledBack";
    public const string Failed = "failed";

    public static bool IsValid(string? state)
        => state is Idle or Checking or Downloading or Verifying or Applying or Succeeded or RolledBack or Failed;
}

public sealed record SelfUpdateStatusSnapshot(
    string Repository,
    string CurrentVersion,
    string CurrentReleaseId,
    long CurrentSequence,
    bool UpdateAvailable,
    string? LatestVersion,
    string? LatestReleaseId,
    long? LatestSequence,
    string State,
    int ProgressPercent,
    string? LastErrorCode,
    string? LastCheckedAtUtc,
    string? LastUpdatedAtUtc)
{
    public static SelfUpdateStatusSnapshot Normalize(SelfUpdateStatusSnapshot snapshot)
    {
        var state = SelfUpdateStates.IsValid(snapshot.State) ? snapshot.State : SelfUpdateStates.Idle;
        var progress = Math.Clamp(snapshot.ProgressPercent, 0, 100);
        var errorCode = snapshot.LastErrorCode is not null && SelfUpdateErrorCodes.IsValidCode(snapshot.LastErrorCode)
            ? snapshot.LastErrorCode
            : null;
        return snapshot with { State = state, ProgressPercent = progress, LastErrorCode = errorCode };
    }
}

public sealed record PersistedSelfUpdateState(
    int SchemaVersion,
    long CurrentSequence,
    string CurrentReleaseId,
    string CurrentVersion,
    string LastState,
    string? LastErrorCode,
    string? LastUpdatedAtUtc)
{
    public static PersistedSelfUpdateState Empty(string currentReleaseId, string currentVersion, long embeddedSequence)
        => new(1, Math.Max(0, embeddedSequence), currentReleaseId, currentVersion, SelfUpdateStates.Idle, null, null);
}

public sealed class SelfUpdateStateStore
{
    private const int MaximumStateBytes = 16 * 1024;
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    private readonly string _stateFilePath;
    private readonly Action<string>? _applyProtectedFileAcl;

    public SelfUpdateStateStore(string stateFilePath, Action<string>? applyProtectedFileAcl = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(stateFilePath);
        _stateFilePath = Path.GetFullPath(stateFilePath);
        _applyProtectedFileAcl = applyProtectedFileAcl;
    }

    public string StateFilePath => _stateFilePath;

    public PersistedSelfUpdateState LoadOrDefault(string runningReleaseId, string runningVersion, long embeddedSequence)
    {
        if (!File.Exists(_stateFilePath))
            return PersistedSelfUpdateState.Empty(runningReleaseId, runningVersion, embeddedSequence);

        try
        {
            VerifiedReleaseManifest.RejectReparsePoints(_stateFilePath);
            using var stream = new FileStream(_stateFilePath, FileMode.Open, FileAccess.Read, FileShare.Read);
            if (stream.Length is < 1 or > MaximumStateBytes)
                return PersistedSelfUpdateState.Empty(runningReleaseId, runningVersion, embeddedSequence);
            var bytes = new byte[(int)stream.Length];
            stream.ReadExactly(bytes);
            _ = StrictUtf8.GetString(bytes);

            using var doc = JsonDocument.Parse(bytes, new JsonDocumentOptions
            {
                AllowTrailingCommas = false,
                CommentHandling = JsonCommentHandling.Disallow,
                MaxDepth = 4,
            });
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
                return PersistedSelfUpdateState.Empty(runningReleaseId, runningVersion, embeddedSequence);

            var seq = root.TryGetProperty("currentSequence", out var seqProp) && seqProp.TryGetInt64(out var parsedSeq) && parsedSeq >= 0
                ? parsedSeq
                : 0;
            var releaseId = root.TryGetProperty("currentReleaseId", out var relProp) && relProp.ValueKind == JsonValueKind.String
                ? relProp.GetString() ?? runningReleaseId
                : runningReleaseId;
            var version = root.TryGetProperty("currentVersion", out var verProp) && verProp.ValueKind == JsonValueKind.String
                ? verProp.GetString() ?? runningVersion
                : runningVersion;
            var lastState = root.TryGetProperty("lastState", out var stProp) && stProp.ValueKind == JsonValueKind.String && SelfUpdateStates.IsValid(stProp.GetString())
                ? stProp.GetString()!
                : SelfUpdateStates.Idle;
            string? lastError = root.TryGetProperty("lastErrorCode", out var errProp) && errProp.ValueKind == JsonValueKind.String && SelfUpdateErrorCodes.IsValidCode(errProp.GetString())
                ? errProp.GetString()
                : null;
            string? lastUpdated = root.TryGetProperty("lastUpdatedAtUtc", out var updProp) && updProp.ValueKind == JsonValueKind.String
                ? updProp.GetString()
                : null;

            // Monotonic anti-rollback floor: the running signed binary's embedded sequence can never be lowered by state.json.
            var effectiveSeq = Math.Max(embeddedSequence, seq);
            var effectiveReleaseId = string.IsNullOrWhiteSpace(runningReleaseId) ? releaseId : runningReleaseId;
            var effectiveVersion = string.Equals(releaseId, effectiveReleaseId, StringComparison.Ordinal) && !string.IsNullOrWhiteSpace(version)
                ? version
                : runningVersion;

            return new PersistedSelfUpdateState(1, effectiveSeq, effectiveReleaseId, effectiveVersion, lastState, lastError, lastUpdated);
        }
        catch
        {
            return PersistedSelfUpdateState.Empty(runningReleaseId, runningVersion, embeddedSequence);
        }
    }

    public void SaveAtomically(PersistedSelfUpdateState state)
    {
        ArgumentNullException.ThrowIfNull(state);
        var dir = Path.GetDirectoryName(_stateFilePath) ?? throw new IOException("Invalid state path.");
        Directory.CreateDirectory(dir);
        VerifiedReleaseManifest.RejectReparsePoints(dir);

        var bytes = JsonSerializer.SerializeToUtf8Bytes(new
        {
            schemaVersion = 1,
            currentSequence = Math.Max(0, state.CurrentSequence),
            currentReleaseId = state.CurrentReleaseId,
            currentVersion = state.CurrentVersion,
            lastState = SelfUpdateStates.IsValid(state.LastState) ? state.LastState : SelfUpdateStates.Idle,
            lastErrorCode = state.LastErrorCode is not null && SelfUpdateErrorCodes.IsValidCode(state.LastErrorCode) ? state.LastErrorCode : null,
            lastUpdatedAtUtc = state.LastUpdatedAtUtc ?? DateTimeOffset.UtcNow.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture),
        });

        var tempPath = _stateFilePath + "." + Guid.NewGuid().ToString("N") + ".tmp";
        if (File.Exists(tempPath))
            VerifiedReleaseManifest.RejectReparsePoints(tempPath);
        if (File.Exists(_stateFilePath))
            VerifiedReleaseManifest.RejectReparsePoints(_stateFilePath);
        using (var output = new FileStream(tempPath, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
        {
            output.Write(bytes);
            output.Flush(flushToDisk: true);
        }
        _applyProtectedFileAcl?.Invoke(tempPath);
        File.Move(tempPath, _stateFilePath, overwrite: true);
    }
}
