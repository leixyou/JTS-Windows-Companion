using System.IO.Compression;
using System.Security.Cryptography;
using JTS.WindowsCompanion.Security;

namespace JTS.WindowsCompanion.Updates;

/// <summary>
/// Safely verifies and extracts a signed Companion update ZIP into a clean staging directory.
/// Rejects path traversal, subdirectories, symlinks/reparse points, zip bombs, disallowed extensions,
/// missing required binaries, extra unlisted files, and any hash mismatch.
/// </summary>
public static class SafeUpdateArchiveExtractor
{
    public const string ExcludedSetupExecutable = "JTS.WindowsCompanion.UnattendedSetup.exe";
    public const int MaximumEntryCount = 129; // up to 128 payload files + release.json
    public const long MaximumEntryUncompressedBytes = 512L * 1024 * 1024;
    public const long MaximumTotalUncompressedBytes = 1024L * 1024 * 1024;

    public static readonly string[] RequiredServiceExecutables =
    [
        "JTS.WindowsCompanion.AuthorityService.exe",
        "JTS.WindowsCompanion.DesktopService.exe",
        "JTS.WindowsCompanion.WorkerRunner.exe",
        "JTS.WindowsCompanion.AuthorityProvisioner.exe",
    ];

    public const string RequiredNativeLibrary = "e_sqlite3.dll";

    public static VerifiedReleaseManifest VerifyAndExtract(
        string archivePath,
        SignedUpdateManifest updateManifest,
        string stagingDirectory,
        string? publicKeyPemOverride = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(archivePath);
        ArgumentNullException.ThrowIfNull(updateManifest);
        ArgumentException.ThrowIfNullOrWhiteSpace(stagingDirectory);

        var fullArchivePath = Path.GetFullPath(archivePath);
        var fullStagingDir = Path.GetFullPath(stagingDirectory);

        VerifiedReleaseManifest.RejectReparsePoints(fullArchivePath);
        Directory.CreateDirectory(fullStagingDir);
        VerifiedReleaseManifest.RejectReparsePoints(fullStagingDir);

        if (Directory.EnumerateFileSystemEntries(fullStagingDir).Any())
            throw new SelfUpdateException(SelfUpdateErrorCodes.ArchiveInvalid, "Staging directory must be empty.");

        using var archiveStream = new FileStream(fullArchivePath, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (archiveStream.Length != updateManifest.AssetSize)
            throw new SelfUpdateException(SelfUpdateErrorCodes.AssetHashMismatch, "Downloaded archive size does not match signed manifest.");

        var actualHash = SHA256.HashData(archiveStream);
        var expectedHash = Convert.FromHexString(updateManifest.AssetSha256);
        if (!CryptographicOperations.FixedTimeEquals(actualHash, expectedHash))
            throw new SelfUpdateException(SelfUpdateErrorCodes.AssetHashMismatch, "Downloaded archive SHA-256 does not match signed manifest.");

        archiveStream.Position = 0;
        var extractedFiles = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        long totalExtractedBytes = 0;

        try
        {
            using var zip = new ZipArchive(archiveStream, ZipArchiveMode.Read, leaveOpen: true);
            if (zip.Entries.Count is < 6 or > MaximumEntryCount)
                throw new SelfUpdateException(SelfUpdateErrorCodes.ArchiveInvalid, "Update archive entry count is out of bounds.");

            var buffer = new byte[128 * 1024];
            foreach (var entry in zip.Entries)
            {
                var name = entry.FullName;
                if (string.IsNullOrEmpty(name)
                    || name.Contains('/', StringComparison.Ordinal)
                    || name.Contains('\\', StringComparison.Ordinal)
                    || name.Contains(':', StringComparison.Ordinal)
                    || name.Contains("..", StringComparison.Ordinal)
                    || name.Any(char.IsControl))
                {
                    throw new SelfUpdateException(SelfUpdateErrorCodes.ArchiveInvalid, "Update archive contains unsafe or nested path entry.");
                }

                // Reject Unix symlinks (S_IFLNK = 0120000 => 0xA000) and Windows reparse points (0x0400).
                var unixMode = (entry.ExternalAttributes >> 16) & 0xF000;
                var dosAttributes = entry.ExternalAttributes & 0xFFFF;
                if (unixMode == 0xA000 || (dosAttributes & 0x0400) != 0)
                    throw new SelfUpdateException(SelfUpdateErrorCodes.ArchiveInvalid, "Update archive contains a symlink or reparse entry.");

                if (!IsAllowedArchiveEntryName(name))
                    throw new SelfUpdateException(SelfUpdateErrorCodes.ArchiveInvalid, $"Update archive contains disallowed entry '{name}'.");

                if (!extractedFiles.Add(name))
                    throw new SelfUpdateException(SelfUpdateErrorCodes.ArchiveInvalid, "Update archive contains duplicate entries.");

                var destinationPath = Path.Combine(fullStagingDir, name);
                if (!string.Equals(Path.GetDirectoryName(Path.GetFullPath(destinationPath)), fullStagingDir.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar), StringComparison.OrdinalIgnoreCase))
                    throw new SelfUpdateException(SelfUpdateErrorCodes.ArchiveInvalid, "Resolved archive entry escapes staging directory.");

                long entryBytes = 0;
                using var input = entry.Open();
                using var output = new FileStream(destinationPath, FileMode.CreateNew, FileAccess.Write, FileShare.None, 128 * 1024, FileOptions.WriteThrough);
                while (true)
                {
                    var read = input.Read(buffer, 0, buffer.Length);
                    if (read == 0)
                        break;
                    entryBytes += read;
                    totalExtractedBytes += read;
                    if (entryBytes > MaximumEntryUncompressedBytes || totalExtractedBytes > MaximumTotalUncompressedBytes)
                        throw new SelfUpdateException(SelfUpdateErrorCodes.ArchiveInvalid, "Update archive exceeds uncompressed size limits.");
                    output.Write(buffer, 0, read);
                }

                if (entryBytes == 0)
                    throw new SelfUpdateException(SelfUpdateErrorCodes.ArchiveInvalid, "Update archive contains an empty file.");
                output.Flush(flushToDisk: true);
            }
        }
        catch (SelfUpdateException)
        {
            throw;
        }
        catch (Exception error) when (error is InvalidDataException or IOException or UnauthorizedAccessException or NotSupportedException)
        {
            throw new SelfUpdateException(SelfUpdateErrorCodes.ArchiveInvalid, "Failed to extract update archive.", error);
        }

        return VerifyStagedDirectory(fullStagingDir, updateManifest.ReleaseId, publicKeyPemOverride);
    }

    /// <summary>
    /// Independently re-verifies an extracted staging directory (used both right after extraction
    /// and inside the detached LocalSystem applier as a TOCTOU defense).
    /// </summary>
    public static VerifiedReleaseManifest VerifyStagedDirectory(
        string stagingDirectory,
        string expectedReleaseId,
        string? publicKeyPemOverride = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(stagingDirectory);
        ArgumentException.ThrowIfNullOrWhiteSpace(expectedReleaseId);

        var fullStagingDir = Path.GetFullPath(stagingDirectory);
        VerifiedReleaseManifest.RejectReparsePoints(fullStagingDir);
        if (!Directory.Exists(fullStagingDir))
            throw new SelfUpdateException(SelfUpdateErrorCodes.ArchiveInvalid, "Staging directory does not exist.");

        if (Directory.EnumerateDirectories(fullStagingDir).Any())
            throw new SelfUpdateException(SelfUpdateErrorCodes.ArchiveInvalid, "Staging directory must not contain subdirectories.");

        var manifestPath = Path.Combine(fullStagingDir, ReleaseManifestTrust.ManifestFileName);
        if (!File.Exists(manifestPath))
            throw new SelfUpdateException(SelfUpdateErrorCodes.ArchiveInvalid, "Staged release manifest is missing.");
        VerifiedReleaseManifest.RejectReparsePoints(manifestPath);

        byte[] manifestBytes;
        using (var manifestStream = new FileStream(manifestPath, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            if (manifestStream.Length is < 1 or > UpdateManifestTrust.MaximumEnvelopeBytes)
                throw new SelfUpdateException(SelfUpdateErrorCodes.ManifestInvalid, "Staged release manifest size is invalid.");
            manifestBytes = new byte[(int)manifestStream.Length];
            manifestStream.ReadExactly(manifestBytes);
        }

        VerifiedReleaseManifest innerManifest;
        try
        {
            innerManifest = publicKeyPemOverride is not null
                ? ReleaseManifestTrust.Verify(manifestBytes, publicKeyPemOverride)
                : ReleaseManifestTrust.VerifyUsingEmbeddedKey(manifestBytes);
        }
        catch (UnauthorizedAccessException error)
        {
            throw new SelfUpdateException(SelfUpdateErrorCodes.SignatureInvalid, "Staged inner release manifest verification failed.", error);
        }

        if (innerManifest.SchemaVersion != 2)
            throw new SelfUpdateException(SelfUpdateErrorCodes.ManifestInvalid, "Staged inner release manifest must be schemaVersion 2.");
        if (!string.Equals(innerManifest.ReleaseId, expectedReleaseId, StringComparison.Ordinal))
            throw new SelfUpdateException(SelfUpdateErrorCodes.ManifestInvalid, "Staged releaseId does not match signed update manifest.");

        var expectedRuntimeFiles = SelectRuntimePayloadFiles(innerManifest);
        var actualFiles = Directory.EnumerateFiles(fullStagingDir)
            .Select(Path.GetFileName)
            .Where(static n => n is not null && !string.Equals(n, ReleaseManifestTrust.ManifestFileName, StringComparison.OrdinalIgnoreCase))
            .Select(static n => n!)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        if (actualFiles.Count != expectedRuntimeFiles.Length
            || !expectedRuntimeFiles.All(actualFiles.Contains))
        {
            throw new SelfUpdateException(SelfUpdateErrorCodes.ArchiveInvalid, "Staged file inventory does not match signed release manifest.");
        }

        foreach (var fileName in expectedRuntimeFiles)
        {
            var filePath = Path.Combine(fullStagingDir, fileName);
            try
            {
                innerManifest.VerifyFile(filePath, fileName);
            }
            catch (UnauthorizedAccessException error)
            {
                throw new SelfUpdateException(SelfUpdateErrorCodes.AssetHashMismatch, $"Staged file '{fileName}' failed hash verification.", error);
            }
        }

        return innerManifest;
    }

    public static string[] SelectRuntimePayloadFiles(VerifiedReleaseManifest manifest)
    {
        ArgumentNullException.ThrowIfNull(manifest);
        var inventory = new HashSet<string>(manifest.FileNames, StringComparer.OrdinalIgnoreCase);
        if (manifest.SchemaVersion != 2
            || RequiredServiceExecutables.Any(req => !inventory.Contains(req))
            || !inventory.Contains(RequiredNativeLibrary))
        {
            throw new SelfUpdateException(SelfUpdateErrorCodes.ArchiveInvalid, "Release manifest is missing required Companion binaries or native libraries.");
        }

        var selected = new List<string>(manifest.FileNames.Count);
        foreach (var name in manifest.FileNames)
        {
            if (string.Equals(name, ExcludedSetupExecutable, StringComparison.OrdinalIgnoreCase))
                continue;
            if (!IsAllowedRuntimePayloadName(name))
                throw new SelfUpdateException(SelfUpdateErrorCodes.ArchiveInvalid, $"Release manifest contains disallowed runtime payload '{name}'.");
            selected.Add(name);
        }

        selected.Sort(StringComparer.Ordinal);
        return selected.ToArray();
    }

    private static bool IsAllowedArchiveEntryName(string name)
    {
        if (string.Equals(name, ReleaseManifestTrust.ManifestFileName, StringComparison.Ordinal))
            return true;
        if (string.Equals(name, ExcludedSetupExecutable, StringComparison.OrdinalIgnoreCase))
            return false;
        return IsAllowedRuntimePayloadName(name);
    }

    private static bool IsAllowedRuntimePayloadName(string name)
    {
        if (!UpdateManifestTrust.IsPortableName(name, 128))
            return false;
        var stem = name.Split('.')[0].ToUpperInvariant();
        if (stem is "CON" or "PRN" or "AUX" or "NUL"
            || (stem.Length == 4
                && (stem.StartsWith("COM", StringComparison.Ordinal) || stem.StartsWith("LPT", StringComparison.Ordinal))
                && stem[3] is >= '1' and <= '9'))
        {
            return false;
        }
        if (name.EndsWith(".dll", StringComparison.OrdinalIgnoreCase))
            return true;
        return RequiredServiceExecutables.Contains(name, StringComparer.OrdinalIgnoreCase);
    }
}
