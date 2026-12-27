using System.Globalization;
using System.Runtime.Versioning;
using JTS.WindowsCompanion.Security;
using JTS.WindowsCompanion.Updates;

namespace JTS.WindowsCompanion.DesktopService;

public interface ISelfUpdateBrokerHandler : IDisposable
{
    Task<SelfUpdateStatusSnapshot> CheckAsync(CancellationToken cancellationToken);
    Task<SelfUpdateStatusSnapshot> StartApplyAsync(CancellationToken cancellationToken);
}

/// <summary>
/// Coordinates GitHub Releases checks and background download/verification/detached-apply execution
/// inside the LocalSystem DesktopService process so control RPCs remain fast and non-blocking.
/// </summary>
[SupportedOSPlatform("windows")]
internal sealed class SelfUpdateManager : ISelfUpdateBrokerHandler
{
    private readonly string _programDirectory;
    private readonly string _updateRootDirectory;
    private readonly string _runningReleaseId;
    private readonly string _runningVersion;
    private readonly long _embeddedSequence;
    private readonly SelfUpdateStateStore _stateStore;
    private readonly GitHubReleaseUpdateClient _releaseClient;
    private readonly IDetachedSelfUpdateLauncher _launcher;
    private readonly string? _publicKeyPemOverride;
    private readonly SemaphoreSlim _gate = new(1, 1);

    private VerifiedReleaseCandidate? _cachedCandidate;
    private DateTimeOffset _cachedCandidateAtUtc = DateTimeOffset.MinValue;
    private SelfUpdateStatusSnapshot? _activeSnapshot;
    private Task? _backgroundApplyTask;
    private bool _disposed;

    public SelfUpdateManager(
        string programDirectory,
        string updateRootDirectory,
        string runningReleaseId,
        string runningVersion,
        long embeddedSequence,
        GitHubReleaseUpdateClient? releaseClient = null,
        IDetachedSelfUpdateLauncher? launcher = null,
        string? publicKeyPemOverride = null)
    {
        _programDirectory = Path.GetFullPath(programDirectory);
        _updateRootDirectory = Path.GetFullPath(updateRootDirectory);
        _runningReleaseId = runningReleaseId;
        _runningVersion = runningVersion;
        _embeddedSequence = Math.Max(0, embeddedSequence);
        _stateStore = new SelfUpdateStateStore(
            Path.Combine(_updateRootDirectory, "state.json"),
            Win32SelfUpdateServiceController.ApplyProtectedFileAcl);
        _releaseClient = releaseClient ?? new GitHubReleaseUpdateClient(publicKeyPemOverride: publicKeyPemOverride);
        _launcher = launcher ?? new Win32DetachedSelfUpdateLauncher(_updateRootDirectory);
        _publicKeyPemOverride = publicKeyPemOverride;
    }

    public async Task<SelfUpdateStatusSnapshot> CheckAsync(CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (IsActiveLocked() && _activeSnapshot is not null)
                return SelfUpdateStatusSnapshot.Normalize(_activeSnapshot);
        }
        finally
        {
            _gate.Release();
        }

        var persisted = _stateStore.LoadOrDefault(_runningReleaseId, _runningVersion, _embeddedSequence);
        var nowUtc = DateTimeOffset.UtcNow.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture);

        if (_publicKeyPemOverride is null && !ReleaseManifestTrust.HasEmbeddedPublicKey)
        {
            return SelfUpdateStatusSnapshot.Normalize(new SelfUpdateStatusSnapshot(
                Repository: UpdateManifestTrust.OfficialRepository,
                CurrentVersion: persisted.CurrentVersion,
                CurrentReleaseId: persisted.CurrentReleaseId,
                CurrentSequence: persisted.CurrentSequence,
                UpdateAvailable: false,
                LatestVersion: null,
                LatestReleaseId: null,
                LatestSequence: null,
                State: persisted.LastState,
                ProgressPercent: 0,
                LastErrorCode: SelfUpdateErrorCodes.TrustKeyMissing,
                LastCheckedAtUtc: nowUtc,
                LastUpdatedAtUtc: persisted.LastUpdatedAtUtc));
        }

        try
        {
            var candidate = await _releaseClient.FetchLatestVerifiedReleaseAsync(cancellationToken).ConfigureAwait(false);
            await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                if (IsActiveLocked() && _activeSnapshot is not null)
                    return SelfUpdateStatusSnapshot.Normalize(_activeSnapshot);
                _cachedCandidate = candidate;
                _cachedCandidateAtUtc = DateTimeOffset.UtcNow;
            }
            finally
            {
                _gate.Release();
            }

            var updateAvailable = candidate.Manifest.IsNewerThan(persisted.CurrentSequence, persisted.CurrentReleaseId)
                && persisted.CurrentSequence >= candidate.Manifest.MinimumCurrentSequence;

            return SelfUpdateStatusSnapshot.Normalize(new SelfUpdateStatusSnapshot(
                Repository: candidate.Manifest.Repository,
                CurrentVersion: persisted.CurrentVersion,
                CurrentReleaseId: persisted.CurrentReleaseId,
                CurrentSequence: persisted.CurrentSequence,
                UpdateAvailable: updateAvailable,
                LatestVersion: candidate.Manifest.Version,
                LatestReleaseId: candidate.Manifest.ReleaseId,
                LatestSequence: candidate.Manifest.Sequence,
                State: persisted.LastState,
                ProgressPercent: persisted.LastState == SelfUpdateStates.Succeeded ? 100 : 0,
                LastErrorCode: persisted.LastErrorCode,
                LastCheckedAtUtc: nowUtc,
                LastUpdatedAtUtc: persisted.LastUpdatedAtUtc));
        }
        catch (SelfUpdateException ex)
        {
            return SelfUpdateStatusSnapshot.Normalize(new SelfUpdateStatusSnapshot(
                Repository: UpdateManifestTrust.OfficialRepository,
                CurrentVersion: persisted.CurrentVersion,
                CurrentReleaseId: persisted.CurrentReleaseId,
                CurrentSequence: persisted.CurrentSequence,
                UpdateAvailable: false,
                LatestVersion: null,
                LatestReleaseId: null,
                LatestSequence: null,
                State: persisted.LastState,
                ProgressPercent: 0,
                LastErrorCode: ex.Code,
                LastCheckedAtUtc: nowUtc,
                LastUpdatedAtUtc: persisted.LastUpdatedAtUtc));
        }
    }

    public async Task<SelfUpdateStatusSnapshot> StartApplyAsync(CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        if (_publicKeyPemOverride is null && !ReleaseManifestTrust.HasEmbeddedPublicKey)
            throw new SelfUpdateException(SelfUpdateErrorCodes.TrustKeyMissing, "Embedded release public key is missing.");

        var persisted = _stateStore.LoadOrDefault(_runningReleaseId, _runningVersion, _embeddedSequence);
        VerifiedReleaseCandidate candidate;

        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (IsActiveLocked())
                throw new SelfUpdateException(SelfUpdateErrorCodes.InProgress, "A self-update is already in progress.");

            if (_cachedCandidate is not null && DateTimeOffset.UtcNow - _cachedCandidateAtUtc < TimeSpan.FromMinutes(5))
            {
                candidate = _cachedCandidate;
            }
            else
            {
                candidate = await _releaseClient.FetchLatestVerifiedReleaseAsync(cancellationToken).ConfigureAwait(false);
                _cachedCandidate = candidate;
                _cachedCandidateAtUtc = DateTimeOffset.UtcNow;
            }

            candidate.Manifest.ValidateUpgradeTarget(persisted.CurrentSequence, persisted.CurrentReleaseId);

            var nowUtc = DateTimeOffset.UtcNow.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture);
            var starting = SelfUpdateStatusSnapshot.Normalize(new SelfUpdateStatusSnapshot(
                Repository: candidate.Manifest.Repository,
                CurrentVersion: persisted.CurrentVersion,
                CurrentReleaseId: persisted.CurrentReleaseId,
                CurrentSequence: persisted.CurrentSequence,
                UpdateAvailable: true,
                LatestVersion: candidate.Manifest.Version,
                LatestReleaseId: candidate.Manifest.ReleaseId,
                LatestSequence: candidate.Manifest.Sequence,
                State: SelfUpdateStates.Downloading,
                ProgressPercent: 0,
                LastErrorCode: null,
                LastCheckedAtUtc: nowUtc,
                LastUpdatedAtUtc: persisted.LastUpdatedAtUtc));

            _activeSnapshot = starting;
            _backgroundApplyTask = Task.Run(() => DownloadVerifyAndLaunchAsync(candidate, persisted));
            return starting;
        }
        finally
        {
            _gate.Release();
        }
    }

    private async Task DownloadVerifyAndLaunchAsync(VerifiedReleaseCandidate candidate, PersistedSelfUpdateState persisted)
    {
        var operationId = Guid.NewGuid().ToString("N");
        var downloadZipPath = Path.Combine(_updateRootDirectory, $"download-{operationId}.zip");
        var stagingDir = Path.Combine(_updateRootDirectory, $"staging-{operationId}");
        var manifestPath = Path.Combine(_updateRootDirectory, $"manifest-{operationId}.json");
        var launched = false;

        try
        {
            Win32SelfUpdateServiceController.EnsureProtectedDirectory(_updateRootDirectory);
            await _releaseClient.DownloadArchiveAsync(
                candidate.AssetDownloadUri,
                downloadZipPath,
                candidate.Manifest.AssetSize,
                percent => UpdateActiveProgress(SelfUpdateStates.Downloading, percent),
                CancellationToken.None).ConfigureAwait(false);

            Win32SelfUpdateServiceController.ApplyProtectedFileAcl(downloadZipPath);
            UpdateActiveProgress(SelfUpdateStates.Verifying, 100);

            Win32SelfUpdateServiceController.EnsureProtectedDirectory(stagingDir);
            _ = SafeUpdateArchiveExtractor.VerifyAndExtract(
                downloadZipPath,
                candidate.Manifest,
                stagingDir,
                _publicKeyPemOverride);

            using (var envelopeStream = new FileStream(manifestPath, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
            {
                envelopeStream.Write(candidate.RawManifestEnvelope);
                envelopeStream.Flush(flushToDisk: true);
            }
            Win32SelfUpdateServiceController.ApplyProtectedFileAcl(manifestPath);

            UpdateActiveProgress(SelfUpdateStates.Applying, 100);
            _launcher.LaunchApplyUpdate(stagingDir, manifestPath, _programDirectory);
            launched = true;
        }
        catch (Exception ex)
        {
            var code = ex is SelfUpdateException se ? se.Code : SelfUpdateErrorCodes.ApplyFailed;
            UpdateActiveFailure(code);
            try
            {
                _stateStore.SaveAtomically(persisted with
                {
                    LastState = SelfUpdateStates.Failed,
                    LastErrorCode = code,
                    LastUpdatedAtUtc = DateTimeOffset.UtcNow.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture),
                });
            }
            catch
            {
            }
        }
        finally
        {
            try { if (File.Exists(downloadZipPath)) File.Delete(downloadZipPath); } catch { }
            if (!launched)
            {
                try { if (Directory.Exists(stagingDir)) Directory.Delete(stagingDir, recursive: true); } catch { }
                try { if (File.Exists(manifestPath)) File.Delete(manifestPath); } catch { }
            }
        }
    }

    private void UpdateActiveProgress(string state, int percent)
    {
        _gate.Wait();
        try
        {
            if (_activeSnapshot is not null)
            {
                _activeSnapshot = SelfUpdateStatusSnapshot.Normalize(_activeSnapshot with
                {
                    State = state,
                    ProgressPercent = percent,
                    LastErrorCode = null,
                });
            }
        }
        finally
        {
            _gate.Release();
        }
    }

    private void UpdateActiveFailure(string errorCode)
    {
        _gate.Wait();
        try
        {
            if (_activeSnapshot is not null)
            {
                _activeSnapshot = SelfUpdateStatusSnapshot.Normalize(_activeSnapshot with
                {
                    State = SelfUpdateStates.Failed,
                    LastErrorCode = SelfUpdateErrorCodes.Sanitize(errorCode),
                });
            }
        }
        finally
        {
            _gate.Release();
        }
    }

    private bool IsActiveLocked()
    {
        if (_backgroundApplyTask is null)
            return false;
        if (!_backgroundApplyTask.IsCompleted)
            return true;
        return _activeSnapshot?.State == SelfUpdateStates.Applying;
    }

    public void Dispose()
    {
        if (_disposed)
            return;
        _disposed = true;
        _releaseClient.Dispose();
        _gate.Dispose();
    }
}
