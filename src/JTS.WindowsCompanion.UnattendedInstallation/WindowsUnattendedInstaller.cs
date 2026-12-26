using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Principal;
using System.Security.Cryptography;
using System.Text.Json;
using JTS.WindowsCompanion.Pairing;

namespace JTS.WindowsCompanion.UnattendedInstallation;

public sealed record InstalledUnattendedSupport(
    Guid EnrollmentId,
    string DeviceId,
    string RelayOrigin,
    string? PublicEnrollmentJson = null,
    string? AuthorityExecutablePath = null);

/// <summary>First install only, through a visible elevated Windows setup host. Never called by a relay/MCP request.</summary>
public static partial class WindowsUnattendedInstaller
{
    public static string GetInstalledAuthorityExecutablePath(Guid enrollmentId)
    {
        if (enrollmentId == Guid.Empty)
            throw new ArgumentException("A non-empty enrollment ID is required.", nameof(enrollmentId));

        return Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            "JTS Terminal",
            "Companion25",
            enrollmentId.ToString("D"),
            "JTS.WindowsCompanion.AuthorityService.exe");
    }

    public static bool TryReadInstalledAuthorityExecutablePath(out string executablePath)
    {
        executablePath = string.Empty;
        if (!OperatingSystem.IsWindows())
            return false;

        return TryReadInstalledAuthorityExecutablePathWindows(out executablePath);
    }

    public static Task<InstalledUnattendedSupport> InstallWithConsentAsync(
        string bundleDirectory,
        string relayOrigin,
        CancellationToken stop = default)
        => InstallWithConsentAsync(bundleDirectory, relayOrigin, lanDirect: null, enrollmentId: null, stop);

    public static Task<InstalledUnattendedSupport> InstallWithConsentAsync(
        string bundleDirectory,
        string relayOrigin,
        LanDirectInstallationOptions? lanDirect,
        Guid? enrollmentId = null,
        CancellationToken stop = default)
    {
        if (!OperatingSystem.IsWindowsVersionAtLeast(10) || RuntimeInformation.ProcessArchitecture != Architecture.X64)
            throw new PlatformNotSupportedException("UNATTENDED_INSTALL_WINDOWS_REQUIRED");
        lanDirect?.Validate();
        if (enrollmentId.HasValue && enrollmentId.Value == Guid.Empty)
            throw new UnattendedInstallationException("INSTALL_JOURNAL_INVALID");
        return InstallWindowsAsync(bundleDirectory, InstallSnapshot.Origin(relayOrigin), null, lanDirect, enrollmentId, stop);
    }

    public static Task<InstalledUnattendedSupport> InstallDelegatedAsync(
        string bundleDirectory,
        string relayOrigin,
        byte[] enrollmentRequest,
        string expectedSha256,
        CancellationToken stop = default)
        => InstallDelegatedAsync(bundleDirectory, relayOrigin, enrollmentRequest, expectedSha256, lanDirect: null, enrollmentId: null, stop);

    public static Task<InstalledUnattendedSupport> InstallDelegatedAsync(
        string bundleDirectory,
        string relayOrigin,
        byte[] enrollmentRequest,
        string expectedSha256,
        LanDirectInstallationOptions? lanDirect,
        Guid? enrollmentId = null,
        CancellationToken stop = default)
    {
        if (!OperatingSystem.IsWindowsVersionAtLeast(10) || RuntimeInformation.ProcessArchitecture != Architecture.X64)
            throw new PlatformNotSupportedException("UNATTENDED_INSTALL_WINDOWS_REQUIRED");
        if (!InstallSnapshot.Hash(expectedSha256) || Convert.ToHexStringLower(SHA256.HashData(enrollmentRequest)) != expectedSha256)
            throw new UnattendedInstallationException("INSTALL_DELEGATION_HASH_MISMATCH");
        _ = RelayDelegatedEnrollment.Parse(enrollmentRequest);
        lanDirect?.Validate();
        if (enrollmentId.HasValue && enrollmentId.Value == Guid.Empty)
            throw new UnattendedInstallationException("INSTALL_JOURNAL_INVALID");
        return InstallWindowsAsync(bundleDirectory, InstallSnapshot.Origin(relayOrigin), enrollmentRequest.ToArray(), lanDirect, enrollmentId, stop);
    }

    [SupportedOSPlatform("windows")]
    private static async Task<InstalledUnattendedSupport> InstallWindowsAsync(
        string bundleDirectory,
        Uri relayOrigin,
        byte[]? delegationBytes,
        LanDirectInstallationOptions? lanDirect,
        Guid? requestedEnrollmentId,
        CancellationToken stop)
    {
        stop.ThrowIfCancellationRequested();
        using var token = OpenIdentityForMembershipChecks();
        using var process = Process.GetCurrentProcess();
        if (!Environment.UserInteractive || process.SessionId == 0 || token.IsSystem || token.ImpersonationLevel != TokenImpersonationLevel.None
            || !new WindowsPrincipal(token).IsInRole(WindowsBuiltInRole.Administrator))
            throw new UnattendedInstallationException("INSTALL_INTERACTIVE_ELEVATED_ADMIN_REQUIRED");
        using var payload = new InstallationPayload(bundleDirectory);
        // The local setup action (or its explicit CLI) authorizes installation. Windows elevation is still required.
        // Pairing is delegated by the owner's existing AI-control setting, not another confirmation dialog.
        stop.ThrowIfCancellationRequested();
        var enrollment = requestedEnrollmentId ?? Guid.NewGuid();
        using var storage = new WindowsInstallationStorage(enrollment);
        var snapshot = new InstallSnapshot(1, enrollment, relayOrigin.AbsoluteUri, payload.Manifest.ReleaseId,
            payload.Manifest.PayloadSha256.ToLowerInvariant(), InstallPhase.Prepared, LanDirect: lanDirect);
        var journal = new InstallJournal(storage.JournalPath, snapshot);
        var delegation = delegationBytes is null ? null : RelayDelegatedEnrollment.Parse(delegationBytes);
        using var actions = new WindowsInstallationActions(enrollment, storage, payload, delegationBytes);
        var installed = await new FirstInstallation(journal, actions).RunAsync(stop).ConfigureAwait(false);
        // SCM Running is local startup only; no peer is paired and no public/Windows acceptance is claimed here.
        var exported = delegation is null ? null : RelayEnrollmentExport.Create(Environment.MachineName,
            installed.RelayOrigin, actions.PublicKeySpkiBase64, installed.DeviceId, delegation);
        var authorityExecutable = Path.Combine(storage.ProgramDirectory, "JTS.WindowsCompanion.AuthorityService.exe");
        return new(installed.EnrollmentId, installed.DeviceId!, installed.RelayOrigin, exported, authorityExecutable);
    }

    [SupportedOSPlatform("windows")]
    private static bool TryReadInstalledAuthorityExecutablePathWindows(out string executablePath)
    {
        executablePath = string.Empty;
        using var manager = InstallationScmNative.OpenManager(null, null, 1); // SC_MANAGER_CONNECT
        if (manager.IsInvalid)
            return false;

        using var service = InstallationScmNative.OpenService(manager, InstalledServiceDefinition.AuthorityName, 1); // SERVICE_QUERY_CONFIG
        if (service.IsInvalid)
            return false;

        _ = InstallationScmNative.QueryConfiguration(service, IntPtr.Zero, 0, out var needed);
        if (Marshal.GetLastWin32Error() != 122 || needed is < 4 or > 8192)
            return false;

        using var buffer = new InstallationScmBuffer(needed);
        if (!InstallationScmNative.QueryConfiguration(service, buffer.Pointer, buffer.Length, out _))
            return false;

        var config = buffer.Read<InstallationScmNative.Configuration>();
        var command = buffer.String(config.BinaryPath);
        const string suffix = "\" --service";
        if (!command.StartsWith('"') || !command.EndsWith(suffix, StringComparison.Ordinal))
            return false;

        var candidate = command[1..^suffix.Length];
        if (!Path.IsPathFullyQualified(candidate)
            || !string.Equals(Path.GetFileName(candidate), "JTS.WindowsCompanion.AuthorityService.exe", StringComparison.OrdinalIgnoreCase)
            || !File.Exists(candidate))
        {
            return false;
        }

        executablePath = Path.GetFullPath(candidate);
        return true;
    }
    [SupportedOSPlatform("windows")]
    internal static WindowsIdentity OpenIdentityForMembershipChecks()
        // IsInRole duplicates the current token to query effective membership; Query-only handles fail on Windows.
        => WindowsIdentity.GetCurrent(TokenAccessLevels.Query | TokenAccessLevels.Duplicate);

}
