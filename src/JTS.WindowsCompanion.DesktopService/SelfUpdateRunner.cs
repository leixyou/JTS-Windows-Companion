using System.Runtime.Versioning;
using JTS.WindowsCompanion.Security;
using JTS.WindowsCompanion.Updates;

namespace JTS.WindowsCompanion.DesktopService;

/// <summary>
/// Detached LocalSystem entry point (`--apply-update`) that acquires the shared setup.lock,
/// independently re-verifies the P-256 signed update manifest &amp; staged files, swaps installed binaries
/// atomically, verifies post-start health of DesktopService &amp; AuthorityService, and rolls back automatically on failure.
/// </summary>
[SupportedOSPlatform("windows")]
internal static class SelfUpdateRunner
{
    internal static async Task<int> RunAsync(DesktopServiceLaunchOptions options, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (options.Mode != DesktopServiceMode.ApplyUpdate
            || string.IsNullOrWhiteSpace(options.UpdateStagingDirectory)
            || string.IsNullOrWhiteSpace(options.UpdateManifestPath)
            || string.IsNullOrWhiteSpace(options.UpdateProgramDirectory))
        {
            return 11;
        }

        // 1. Strictly enforce LocalSystem Session 0 identity.
        Win32TokenHelpers.RequireLocalSystemServiceIdentity(requireSessionZero: true);

        var selfPath = Environment.ProcessPath
            ?? throw new UnauthorizedAccessException("DESKTOP_PROCESS_PATH_MISSING");
        var runningManifest = ReleaseManifestTrust.LoadForExecutable(selfPath);

        var companionRoot = DesktopAuthorityConfig.GetDefaultCompanionRoot();
        var updateRoot = Path.GetFullPath(Path.Combine(companionRoot, ".update"));
        var installLockDir = Path.GetFullPath(Path.Combine(companionRoot, ".install"));
        var expectedProgramRoot = Path.GetFullPath(Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            "JTS Terminal",
            "Companion25"));

        var stagingDir = Path.GetFullPath(options.UpdateStagingDirectory);
        var manifestPath = Path.GetFullPath(options.UpdateManifestPath);
        var programDir = Path.GetFullPath(options.UpdateProgramDirectory);

        RequireStrictChildPath(stagingDir, updateRoot);
        RequireStrictChildPath(manifestPath, updateRoot);
        RequireStrictChildPath(programDir, expectedProgramRoot);
        RejectReparseChain(stagingDir);
        RejectReparseChain(manifestPath);
        RejectReparseChain(programDir);

        // 2. Independently verify the P-256 signed GitHub update manifest envelope from disk.
        byte[] manifestEnvelope;
        using (var manifestStream = new FileStream(manifestPath, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            if (manifestStream.Length is < 1 or > UpdateManifestTrust.MaximumEnvelopeBytes)
                throw new SelfUpdateException(SelfUpdateErrorCodes.ManifestInvalid);
            manifestEnvelope = new byte[(int)manifestStream.Length];
            manifestStream.ReadExactly(manifestEnvelope);
        }

        var signedUpdate = UpdateManifestTrust.VerifyUsingEmbeddedKey(manifestEnvelope);

        // 3. Acquire the same exclusive setup.lock used by WindowsInstalledUpgrade so setup and self-update never race.
        Win32SelfUpdateServiceController.EnsureProtectedDirectory(installLockDir);
        var lockPath = Path.Combine(installLockDir, "setup.lock");
        RejectReparseChain(lockPath);
        using var setupLock = new FileStream(lockPath, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);

        // 4. Short grace period so DesktopService's broker reply ("applying") flushes over TLS to Mac before services stop.
        await Task.Delay(TimeSpan.FromMilliseconds(1500), cancellationToken).ConfigureAwait(false);

        var pipeName = DesktopServiceArguments.DefaultBrokerPipeName;
        try
        {
            var authorityConfig = DesktopAuthorityConfig.LoadFromFile(DesktopAuthorityConfig.GetDefaultAuthorityConfigPath());
            pipeName = authorityConfig.DesktopServicePipeName;
        }
        catch
        {
            // Keep default pipe name if authority.json could not be read.
        }

        var stateStore = new SelfUpdateStateStore(
            Path.Combine(updateRoot, "state.json"),
            Win32SelfUpdateServiceController.ApplyProtectedFileAcl);
        var persisted = stateStore.LoadOrDefault(
            runningManifest.ReleaseId,
            ReleaseManifestTrust.EmbeddedReleaseVersion,
            ReleaseManifestTrust.EmbeddedReleaseSequence);

        var backupDir = Path.Combine(updateRoot, $"backup-{Guid.NewGuid():N}");
        Win32SelfUpdateServiceController.EnsureProtectedDirectory(backupDir);

        try
        {
            var controller = new Win32SelfUpdateServiceController(pipeName);
            var transaction = new SelfUpdateTransaction(controller, stateStore, stabilityWindow: TimeSpan.FromSeconds(5));
            var outcome = await transaction.ApplyAsync(
                stagingDir,
                programDir,
                backupDir,
                signedUpdate,
                persisted.CurrentSequence,
                persisted.CurrentReleaseId,
                persisted.CurrentVersion,
                cancellationToken).ConfigureAwait(false);

            return outcome.Succeeded ? 0 : (outcome.RolledBack ? 74 : 75);
        }
        finally
        {
            TryDeleteDirectory(stagingDir);
            TryDeleteDirectory(backupDir);
            TryDeleteFile(manifestPath);
        }
    }

    internal static void CleanupStaleUpdateArtifacts(string updateRoot)
    {
        try
        {
            var fullRoot = Path.GetFullPath(updateRoot);
            if (!Directory.Exists(fullRoot))
                return;
            if ((File.GetAttributes(fullRoot) & FileAttributes.ReparsePoint) != 0)
                return;

            var cutoff = DateTime.UtcNow.AddMinutes(-2);
            foreach (var dir in Directory.EnumerateDirectories(fullRoot))
            {
                var name = Path.GetFileName(dir);
                if (string.IsNullOrEmpty(name)
                    || (!name.StartsWith("runner-", StringComparison.OrdinalIgnoreCase)
                        && !name.StartsWith("staging-", StringComparison.OrdinalIgnoreCase)
                        && !name.StartsWith("backup-", StringComparison.OrdinalIgnoreCase)))
                {
                    continue;
                }
                if (Directory.GetLastWriteTimeUtc(dir) < cutoff)
                    TryDeleteDirectory(dir);
            }

            foreach (var file in Directory.EnumerateFiles(fullRoot))
            {
                var name = Path.GetFileName(file);
                if (string.IsNullOrEmpty(name)
                    || (!name.StartsWith("download-", StringComparison.OrdinalIgnoreCase)
                        && !name.StartsWith("manifest-", StringComparison.OrdinalIgnoreCase)))
                {
                    continue;
                }
                if (File.GetLastWriteTimeUtc(file) < cutoff)
                    TryDeleteFile(file);
            }
        }
        catch
        {
            // Best-effort startup cleanup only.
        }
    }

    private static void RequireStrictChildPath(string candidateFullPath, string parentFullPath)
    {
        var normalizedParent = parentFullPath.TrimEnd('\\', '/') + Path.DirectorySeparatorChar;
        if (!candidateFullPath.StartsWith(normalizedParent, StringComparison.OrdinalIgnoreCase))
            throw new UnauthorizedAccessException("SELF_UPDATE_PATH_OUTSIDE_TRUSTED_ROOT");
    }

    private static void RejectReparseChain(string path)
    {
        var current = Path.GetFullPath(path);
        while (!string.IsNullOrEmpty(current))
        {
            if (File.Exists(current) || Directory.Exists(current))
            {
                if ((File.GetAttributes(current) & FileAttributes.ReparsePoint) != 0)
                    throw new UnauthorizedAccessException("SELF_UPDATE_REPARSE_REJECTED");
            }
            var parent = Path.GetDirectoryName(current);
            if (string.Equals(parent, current, StringComparison.OrdinalIgnoreCase))
                break;
            current = parent;
        }
    }

    private static void TryDeleteDirectory(string path)
    {
        try
        {
            if (Directory.Exists(path) && (File.GetAttributes(path) & FileAttributes.ReparsePoint) == 0)
                Directory.Delete(path, recursive: true);
        }
        catch
        {
        }
    }

    private static void TryDeleteFile(string path)
    {
        try
        {
            if (File.Exists(path) && (File.GetAttributes(path) & FileAttributes.ReparsePoint) == 0)
                File.Delete(path);
        }
        catch
        {
        }
    }
}
