using System.Diagnostics;
using System.Globalization;
using JTS.WindowsCompanion.Security;

namespace JTS.WindowsCompanion.Updates;

public enum CompanionManagedService
{
    Authority,
    Desktop,
    Worker,
}

public interface ISelfUpdateServiceController
{
    Task StopServiceAsync(CompanionManagedService service, CancellationToken cancellationToken);
    Task StartServiceAsync(CompanionManagedService service, CancellationToken cancellationToken);
    Task<bool> VerifyHealthyAsync(TimeSpan stabilityWindow, CancellationToken cancellationToken);
    void ApplyProgramFileAcl(string filePath);
}

public sealed record SelfUpdateApplyOutcome(
    bool Succeeded,
    bool RolledBack,
    string FinalState,
    string? ErrorCode);

/// <summary>
/// Transactional Companion self-updater with TOCTOU re-verification, backup, atomic binary swap,
/// stale-file cleanup, post-start health check, and automatic rollback on any failure.
/// </summary>
public sealed class SelfUpdateTransaction
{
    private readonly ISelfUpdateServiceController _services;
    private readonly SelfUpdateStateStore _stateStore;
    private readonly string? _publicKeyPemOverride;
    private readonly TimeSpan _stabilityWindow;

    public SelfUpdateTransaction(
        ISelfUpdateServiceController services,
        SelfUpdateStateStore stateStore,
        string? publicKeyPemOverride = null,
        TimeSpan? stabilityWindow = null)
    {
        _services = services ?? throw new ArgumentNullException(nameof(services));
        _stateStore = stateStore ?? throw new ArgumentNullException(nameof(stateStore));
        _publicKeyPemOverride = publicKeyPemOverride;
        _stabilityWindow = stabilityWindow ?? TimeSpan.FromSeconds(5);
    }

    public async Task<SelfUpdateApplyOutcome> ApplyAsync(
        string stagingDirectory,
        string programDirectory,
        string backupDirectory,
        SignedUpdateManifest targetManifest,
        long currentSequence,
        string currentReleaseId,
        string currentVersion,
        CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(stagingDirectory);
        ArgumentException.ThrowIfNullOrWhiteSpace(programDirectory);
        ArgumentException.ThrowIfNullOrWhiteSpace(backupDirectory);
        ArgumentNullException.ThrowIfNull(targetManifest);

        var fullStaging = Path.GetFullPath(stagingDirectory);
        var fullProgram = Path.GetFullPath(programDirectory);
        var fullBackup = Path.GetFullPath(backupDirectory);

        // 1. Re-validate upgrade target and re-verify staged files before stopping any service (TOCTOU defense).
        targetManifest.ValidateUpgradeTarget(currentSequence, currentReleaseId);
        var verifiedInner = SafeUpdateArchiveExtractor.VerifyStagedDirectory(fullStaging, targetManifest.ReleaseId, _publicKeyPemOverride);
        var newRuntimeFiles = SafeUpdateArchiveExtractor.SelectRuntimePayloadFiles(verifiedInner);

        VerifiedReleaseManifest.RejectReparsePoints(fullProgram);
        if (!Directory.Exists(fullProgram))
            throw new SelfUpdateException(SelfUpdateErrorCodes.ApplyFailed, "Installed program directory does not exist.");

        Directory.CreateDirectory(fullBackup);
        VerifiedReleaseManifest.RejectReparsePoints(fullBackup);
        if (Directory.EnumerateFileSystemEntries(fullBackup).Any())
            throw new SelfUpdateException(SelfUpdateErrorCodes.ApplyFailed, "Backup directory must be empty.");

        // 2. Back up all current program files before modifying anything.
        var backedUpNames = new List<string>();
        foreach (var existingFile in Directory.EnumerateFiles(fullProgram))
        {
            var fileName = Path.GetFileName(existingFile);
            if (string.IsNullOrEmpty(fileName) || fileName.EndsWith(".upgrade.tmp", StringComparison.OrdinalIgnoreCase))
                continue;
            VerifiedReleaseManifest.RejectReparsePoints(existingFile);
            var backupPath = Path.Combine(fullBackup, fileName);
            CopyFileWriteThrough(existingFile, backupPath);
            backedUpNames.Add(fileName);
        }

        if (backedUpNames.Count == 0)
            throw new SelfUpdateException(SelfUpdateErrorCodes.ApplyFailed, "Program directory contained no files to back up.");

        var servicesStopped = false;
        var binariesModified = false;

        try
        {
            // 3. Stop Authority -> Desktop -> Worker so all binaries release image locks cleanly.
            servicesStopped = true;
            await _services.StopServiceAsync(CompanionManagedService.Authority, cancellationToken).ConfigureAwait(false);
            await _services.StopServiceAsync(CompanionManagedService.Desktop, cancellationToken).ConfigureAwait(false);
            await _services.StopServiceAsync(CompanionManagedService.Worker, cancellationToken).ConfigureAwait(false);

            // 4. Atomically swap all new runtime binaries + DLLs + release manifest with trusted ACLs.
            binariesModified = true;
            var newFileSet = new HashSet<string>(newRuntimeFiles, StringComparer.OrdinalIgnoreCase)
            {
                ReleaseManifestTrust.ManifestFileName,
            };

            foreach (var fileName in newRuntimeFiles)
            {
                var source = Path.Combine(fullStaging, fileName);
                var target = Path.Combine(fullProgram, fileName);
                CopyAndAtomicallyReplace(source, target, _services.ApplyProgramFileAcl);
            }

            CopyAndAtomicallyReplace(
                Path.Combine(fullStaging, ReleaseManifestTrust.ManifestFileName),
                Path.Combine(fullProgram, ReleaseManifestTrust.ManifestFileName),
                _services.ApplyProgramFileAcl);

            // Remove stale files that are no longer part of the new signed manifest.
            foreach (var existingFile in Directory.EnumerateFiles(fullProgram))
            {
                var fileName = Path.GetFileName(existingFile);
                if (string.IsNullOrEmpty(fileName) || newFileSet.Contains(fileName))
                    continue;
                DeleteWithRetry(existingFile);
            }

            // Re-verify all installed files in programDirectory before starting services!
            foreach (var fileName in newRuntimeFiles)
                verifiedInner.VerifyFile(Path.Combine(fullProgram, fileName), fileName);

            // 5. Start DesktopService first (broker pipe ready), then AuthorityService, then verify stability!
            await _services.StartServiceAsync(CompanionManagedService.Desktop, cancellationToken).ConfigureAwait(false);
            await _services.StartServiceAsync(CompanionManagedService.Authority, cancellationToken).ConfigureAwait(false);

            var healthy = await _services.VerifyHealthyAsync(_stabilityWindow, cancellationToken).ConfigureAwait(false);
            if (!healthy)
                throw new SelfUpdateException(SelfUpdateErrorCodes.ApplyFailed, "Updated services failed post-start health check.");

            // 6. Persist updated monotonic state.
            _stateStore.SaveAtomically(new PersistedSelfUpdateState(
                SchemaVersion: 1,
                CurrentSequence: targetManifest.Sequence,
                CurrentReleaseId: targetManifest.ReleaseId,
                CurrentVersion: targetManifest.Version,
                LastState: SelfUpdateStates.Succeeded,
                LastErrorCode: null,
                LastUpdatedAtUtc: DateTimeOffset.UtcNow.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture)));

            return new SelfUpdateApplyOutcome(
                Succeeded: true,
                RolledBack: false,
                FinalState: SelfUpdateStates.Succeeded,
                ErrorCode: null);
        }
        catch (Exception failure)
        {
            var failureCode = failure is SelfUpdateException se
                ? se.Code
                : SelfUpdateErrorCodes.ApplyFailed;

            var rolledBack = false;
            if (servicesStopped || binariesModified)
            {
                rolledBack = await TryRollbackAsync(fullProgram, fullBackup, backedUpNames).ConfigureAwait(false);
            }

            var finalState = rolledBack ? SelfUpdateStates.RolledBack : SelfUpdateStates.Failed;
            try
            {
                _stateStore.SaveAtomically(new PersistedSelfUpdateState(
                    SchemaVersion: 1,
                    CurrentSequence: currentSequence,
                    CurrentReleaseId: currentReleaseId,
                    CurrentVersion: currentVersion,
                    LastState: finalState,
                    LastErrorCode: failureCode,
                    LastUpdatedAtUtc: DateTimeOffset.UtcNow.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture)));
            }
            catch
            {
                // Preserve rollback outcome even if writing state fails.
            }

            return new SelfUpdateApplyOutcome(
                Succeeded: false,
                RolledBack: rolledBack,
                FinalState: finalState,
                ErrorCode: failureCode);
        }
    }

    private async Task<bool> TryRollbackAsync(string fullProgram, string fullBackup, List<string> backedUpNames)
    {
        try
        {
            // Best-effort stop any partially started new services before restoring old binaries.
            try { await _services.StopServiceAsync(CompanionManagedService.Authority, CancellationToken.None).ConfigureAwait(false); } catch { }
            try { await _services.StopServiceAsync(CompanionManagedService.Desktop, CancellationToken.None).ConfigureAwait(false); } catch { }
            try { await _services.StopServiceAsync(CompanionManagedService.Worker, CancellationToken.None).ConfigureAwait(false); } catch { }

            var backupSet = new HashSet<string>(backedUpNames, StringComparer.OrdinalIgnoreCase);
            foreach (var fileName in backedUpNames)
            {
                var backupFile = Path.Combine(fullBackup, fileName);
                var targetFile = Path.Combine(fullProgram, fileName);
                CopyAndAtomicallyReplace(backupFile, targetFile, _services.ApplyProgramFileAcl);
            }

            foreach (var existingFile in Directory.EnumerateFiles(fullProgram))
            {
                var fileName = Path.GetFileName(existingFile);
                if (string.IsNullOrEmpty(fileName) || backupSet.Contains(fileName))
                    continue;
                try { DeleteWithRetry(existingFile); } catch { }
            }

            await _services.StartServiceAsync(CompanionManagedService.Desktop, CancellationToken.None).ConfigureAwait(false);
            await _services.StartServiceAsync(CompanionManagedService.Authority, CancellationToken.None).ConfigureAwait(false);
            return true;
        }
        catch
        {
            return false;
        }
    }

    private static void CopyAndAtomicallyReplace(string sourcePath, string targetPath, Action<string> applyAcl)
    {
        var tempPath = targetPath + ".upgrade.tmp";
        VerifiedReleaseManifest.RejectReparsePoints(sourcePath);
        if (File.Exists(tempPath))
            VerifiedReleaseManifest.RejectReparsePoints(tempPath);
        if (File.Exists(targetPath))
            VerifiedReleaseManifest.RejectReparsePoints(targetPath);

        CopyFileWriteThrough(sourcePath, tempPath);
        applyAcl(tempPath);
        MoveWithRetry(tempPath, targetPath);
    }

    private static void CopyFileWriteThrough(string sourcePath, string destinationPath)
    {
        using var input = new FileStream(sourcePath, FileMode.Open, FileAccess.Read, FileShare.Read);
        using var output = new FileStream(destinationPath, FileMode.Create, FileAccess.Write, FileShare.None, 128 * 1024, FileOptions.WriteThrough);
        input.CopyTo(output);
        output.Flush(flushToDisk: true);
    }

    private static void MoveWithRetry(string sourcePath, string targetPath)
    {
        var sw = Stopwatch.StartNew();
        while (true)
        {
            try
            {
                File.Move(sourcePath, targetPath, overwrite: true);
                return;
            }
            catch (Exception ex) when ((ex is IOException or UnauthorizedAccessException) && sw.Elapsed < TimeSpan.FromSeconds(5))
            {
                Thread.Sleep(100);
            }
        }
    }

    private static void DeleteWithRetry(string path)
    {
        var sw = Stopwatch.StartNew();
        while (true)
        {
            try
            {
                if (File.Exists(path))
                    File.Delete(path);
                return;
            }
            catch (Exception ex) when ((ex is IOException or UnauthorizedAccessException) && sw.Elapsed < TimeSpan.FromSeconds(5))
            {
                Thread.Sleep(100);
            }
        }
    }
}
