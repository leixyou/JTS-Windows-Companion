using System.Net;
using System.Security.Cryptography;
using System.Text.Json.Serialization;

namespace JTS.WindowsCompanion.UnattendedInstallation;

internal sealed class UnattendedInstallationException : IOException
{
    internal UnattendedInstallationException(string code, string? diagnosticCode = null)
        : base(code)
    {
        Code = code;
        DiagnosticCode = InstallSnapshot.IsSafeDiagnosticCode(diagnosticCode) ? diagnosticCode : null;
    }

    internal string Code { get; }
    internal string? DiagnosticCode { get; }
}

internal enum InstallPhase
{
    Prepared, CreatingAuthority, AuthorityCreated, CreatingWorker, AccountsCreated,
    ConfiguringAccounts, AccountsConfigured, InitializingState, StatePrepared,
    RegisteringServices, ServicesRegistered, Publishing, Published, Activating, Active,
    RollbackStarted, RolledBack, RepairRequired,
}

public sealed record LanDirectInstallationOptions(
    bool Enabled,
    string BindAddress,
    int Port,
    bool AllowPublicInterfaces,
    IReadOnlyList<string> AdmittedControllerSpkis)
{
    /// <summary>Native LAN Direct (<c>jts-direct-v1</c>) TCP port, matching <c>DirectCompanionLimits.DefaultPort</c>.</summary>
    public const int DefaultPort = 49872;
    /// <summary>Port used by the legacy LAN Direct (HTTPS relay emulation) build.</summary>
    public const int LegacyPort = 8443;
    private const string P256CurveOid = "1.2.840.10045.3.1.7";

    internal void Validate()
    {
        if (string.IsNullOrWhiteSpace(BindAddress)
            || BindAddress.Length > 128
            || BindAddress.Any(char.IsControl)
            || !IPAddress.TryParse(BindAddress, out _)
            || Port is < 1 or > 65535
            || AdmittedControllerSpkis is null
            || AdmittedControllerSpkis.Count > 32)
        {
            throw new UnattendedInstallationException("INSTALL_JOURNAL_INVALID");
        }

        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var spki in AdmittedControllerSpkis)
        {
            if (!IsCanonicalP256SpkiBase64(spki) || !seen.Add(spki))
                throw new UnattendedInstallationException("INSTALL_JOURNAL_INVALID");
        }
    }

    public static bool IsCanonicalP256SpkiBase64(string? spkiBase64)
    {
        if (string.IsNullOrEmpty(spkiBase64) || spkiBase64.Length > 1032 || spkiBase64.Any(char.IsControl))
            return false;

        byte[] bytes;
        try
        {
            bytes = Convert.FromBase64String(spkiBase64);
        }
        catch (FormatException)
        {
            return false;
        }

        if (bytes.Length is < 1 or > 512 || !string.Equals(Convert.ToBase64String(bytes), spkiBase64, StringComparison.Ordinal))
            return false;

        try
        {
            using var key = ECDsa.Create();
            key.ImportSubjectPublicKeyInfo(bytes, out var read);
            if (read != bytes.Length || key.KeySize != 256)
                return false;

            var parameters = key.ExportParameters(includePrivateParameters: false);
            return string.Equals(parameters.Curve.Oid?.Value, P256CurveOid, StringComparison.Ordinal);
        }
        catch (CryptographicException)
        {
            return false;
        }
    }

    public bool Equals(LanDirectInstallationOptions? other)
    {
        if (ReferenceEquals(this, other)) return true;
        if (other is null) return false;
        if (Enabled != other.Enabled
            || !string.Equals(BindAddress, other.BindAddress, StringComparison.Ordinal)
            || Port != other.Port
            || AllowPublicInterfaces != other.AllowPublicInterfaces)
        {
            return false;
        }

        if (ReferenceEquals(AdmittedControllerSpkis, other.AdmittedControllerSpkis)) return true;
        if (AdmittedControllerSpkis is null || other.AdmittedControllerSpkis is null) return false;
        return AdmittedControllerSpkis.SequenceEqual(other.AdmittedControllerSpkis, StringComparer.Ordinal);
    }

    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.Add(Enabled);
        hash.Add(BindAddress, StringComparer.Ordinal);
        hash.Add(Port);
        hash.Add(AllowPublicInterfaces);
        if (AdmittedControllerSpkis is not null)
        {
            foreach (var item in AdmittedControllerSpkis)
                hash.Add(item, StringComparer.Ordinal);
        }
        return hash.ToHashCode();
    }
}

internal sealed record InstallSnapshot(int SchemaVersion, Guid EnrollmentId, string RelayOrigin, string ReleaseId,
    string ReleaseHash, InstallPhase Phase, LocalAccountIdentity? Authority = null, LocalAccountIdentity? Worker = null,
    string? DeviceId = null, LanDirectInstallationOptions? LanDirect = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? FailureCode = null)
{
    internal void Validate()
    {
        if (SchemaVersion != 1 || EnrollmentId == Guid.Empty || !Enum.IsDefined(Phase)
            || ReleaseId is not { Length: > 0 and <= 64 } || !ReleaseId.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '_' or '-')
            || !Hash(ReleaseHash) || (DeviceId is not null && !Hash(DeviceId))) throw Invalid();
        if (FailureCode is not null
            && (!IsSafeDiagnosticCode(FailureCode)
                || Phase is not (InstallPhase.RollbackStarted or InstallPhase.RolledBack or InstallPhase.RepairRequired)))
        {
            throw Invalid();
        }
        _ = Origin(RelayOrigin);
        LanDirect?.Validate();
        if (Authority is not null) { Authority.Validate(); if (Authority.EnrollmentId != EnrollmentId || Authority.Role != "authority") throw Invalid(); }
        if (Worker is not null) { Worker.Validate(); if (Worker.EnrollmentId != EnrollmentId || Worker.Role != "worker" || Authority is null || Authority.Sid == Worker.Sid) throw Invalid(); }
        if (Phase is >= InstallPhase.AuthorityCreated and <= InstallPhase.Active && Authority is null) throw Invalid();
        if (Phase is >= InstallPhase.AccountsCreated and <= InstallPhase.Active && Worker is null) throw Invalid();
        if (Phase is >= InstallPhase.StatePrepared and <= InstallPhase.Active && DeviceId is null) throw Invalid();
    }
    internal static bool IsSafeDiagnosticCode(string? code)
        => code is { Length: >= 1 and <= 64 }
            && code.All(static c => c is (>= 'A' and <= 'Z') or (>= '0' and <= '9') or '_');
    internal static Uri Origin(string text)
    {
        if (text is not { Length: >= 1 and <= 2048 } || text.Any(c => char.IsControl(c) || c == '\\')
            || !Uri.TryCreate(text, UriKind.Absolute, out var origin) || origin.Scheme != "https"
            || origin.UserInfo.Length != 0 || origin.AbsolutePath != "/" || origin.Query.Length != 0 || origin.Fragment.Length != 0)
            throw new UnattendedInstallationException("INSTALL_RELAY_ORIGIN_REJECTED");
        return origin;
    }
    internal static bool Hash(string? text) => text is { Length: 64 } && text.All(c => "0123456789abcdef".Contains(c));
    private static UnattendedInstallationException Invalid() => new("INSTALL_JOURNAL_INVALID");
}

internal interface IInstallationActions
{
    LocalAccountIdentity CreateAccount(string role);
    void ConfigureAccounts(InstallSnapshot snapshot);
    Task<string> InitializeStateAsync(InstallSnapshot snapshot, CancellationToken stop);
    void RegisterDisabledServices(InstallSnapshot snapshot);
    void Publish(InstallSnapshot snapshot);
    Task ActivateAsync(CancellationToken stop);
    // Must refuse when any helper/process or ownership is uncertain. Never invoked after activation intent.
    Task<bool> RollbackNeverActivatedAsync(InstallSnapshot snapshot);
}
