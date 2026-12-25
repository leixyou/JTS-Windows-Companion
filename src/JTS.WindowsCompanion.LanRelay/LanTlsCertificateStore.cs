using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using JTS.WindowsCompanion.Runtime;

namespace JTS.WindowsCompanion.LanRelay;

/// <summary>
/// Manages the ECDSA P-256 outer HTTPS server certificate for the embedded LAN self-relay,
/// sealing the private key via <see cref="ITaskPayloadProtector"/> (<c>lan-outer-tls.sealed</c>).
/// </summary>
public sealed class LanTlsCertificateStore : IDisposable
{
    public const string DefaultFileName = "lan-outer-tls.sealed";
    private const byte FormatVersion = 1;
    private const int MaximumCleartextBytes = 16 * 1024;
    private const int MaximumCiphertextBytes = 32 * 1024;
    private static readonly TimeSpan CertificateLifetime = TimeSpan.FromDays(397);
    private static readonly TimeSpan RenewalLeadTime = TimeSpan.FromDays(30);
    private static readonly byte[] DefaultPurpose = Encoding.UTF8.GetBytes("JTS-LAN-OUTER-TLS-V1");

    private readonly string _path;
    private readonly ITaskPayloadProtector _protector;
    private readonly TimeProvider _clock;
    private readonly Action<string>? _verifyPathAccess;
    private readonly FileStream _lease;
    private readonly object _gate = new();
    private X509Certificate2? _current;
    private bool _disposed;

    public LanTlsCertificateStore(
        string path,
        ITaskPayloadProtector protector,
        TimeProvider? clock = null,
        Action<string>? verifyPathAccess = null)
    {
        ArgumentNullException.ThrowIfNull(protector);
        if (string.IsNullOrWhiteSpace(path) || !Path.IsPathFullyQualified(path))
            throw new ArgumentException("A fully-qualified sealed TLS certificate path is required.", nameof(path));

        _path = Path.GetFullPath(path);
        _protector = protector;
        _clock = clock ?? TimeProvider.System;
        _verifyPathAccess = verifyPathAccess;

        var directory = Path.GetDirectoryName(_path);
        if (!string.IsNullOrEmpty(directory))
            Directory.CreateDirectory(directory);

        _verifyPathAccess?.Invoke(_path);
        _verifyPathAccess?.Invoke(_path + ".lease");
        _verifyPathAccess?.Invoke(_path + ".pending");

        _lease = new FileStream(_path + ".lease", FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
        try
        {
            if (File.Exists(_path + ".pending"))
            {
                using var recovered = LoadFromDisk(_path + ".pending", _clock.GetUtcNow(), validateExpiry: false);
                File.Move(_path + ".pending", _path, overwrite: true);
            }
        }
        catch
        {
            _lease.Dispose();
            throw;
        }
    }

    public string FilePath => _path;

    public X509Certificate2 GetOrCreateServerCertificate(
        IEnumerable<IPAddress>? additionalIpAddresses = null,
        IEnumerable<string>? additionalDnsNames = null)
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            var now = _clock.GetUtcNow();

            if (_current is not null && !NeedsRotation(_current, now))
                return _current;

            if (_current is null && File.Exists(_path))
            {
                var loaded = LoadFromDisk(_path, now, validateExpiry: false);
                if (!NeedsRotation(loaded, now))
                {
                    _current = loaded;
                    return _current;
                }
                loaded.Dispose();
            }

            var fresh = GenerateAndSealLocked(now, additionalIpAddresses, additionalDnsNames);
            _current?.Dispose();
            _current = fresh;
            return _current;
        }
    }

    public X509Certificate2 RotateServerCertificate(
        IEnumerable<IPAddress>? additionalIpAddresses = null,
        IEnumerable<string>? additionalDnsNames = null)
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            var fresh = GenerateAndSealLocked(_clock.GetUtcNow(), additionalIpAddresses, additionalDnsNames);
            _current?.Dispose();
            _current = fresh;
            return _current;
        }
    }

    public static IReadOnlyList<IPAddress> DiscoverLocalLanAddresses()
    {
        var results = new List<IPAddress> { IPAddress.Loopback, IPAddress.IPv6Loopback };
        var seen = new HashSet<IPAddress> { IPAddress.Loopback, IPAddress.IPv6Loopback };

        try
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up
                    || nic.NetworkInterfaceType == NetworkInterfaceType.Tunnel)
                {
                    continue;
                }

                IPInterfaceProperties props;
                try { props = nic.GetIPProperties(); }
                catch { continue; }

                foreach (var unicast in props.UnicastAddresses)
                {
                    var normalized = LanSubnetPolicy.Normalize(unicast.Address);
                    if (LanSubnetPolicy.IsPrivateLanOrLoopback(normalized) && seen.Add(normalized))
                        results.Add(normalized);
                }
            }
        }
        catch (NetworkInformationException)
        {
            // Keep loopback entries when host network enumeration is restricted.
        }

        return results;
    }

    private static bool NeedsRotation(X509Certificate2 certificate, DateTimeOffset now)
    {
        var notBefore = new DateTimeOffset(certificate.NotBefore.ToUniversalTime(), TimeSpan.Zero);
        var notAfter = new DateTimeOffset(certificate.NotAfter.ToUniversalTime(), TimeSpan.Zero);
        return now < notBefore.AddMinutes(-5) || notAfter <= now + RenewalLeadTime;
    }

    private X509Certificate2 GenerateAndSealLocked(
        DateTimeOffset now,
        IEnumerable<IPAddress>? additionalIpAddresses,
        IEnumerable<string>? additionalDnsNames)
    {
        var machineName = SanitizeDnsName(Environment.MachineName);
        var cn = string.IsNullOrEmpty(machineName) ? "jts-companion-lan" : machineName;

        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest($"CN={cn}", key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, critical: true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, critical: true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
            new OidCollection { new("1.3.6.1.5.5.7.3.1") }, critical: true));

        var san = new SubjectAlternativeNameBuilder();
        var addedDns = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var addedIps = new HashSet<IPAddress>();

        void AddDns(string? candidate)
        {
            var clean = SanitizeDnsName(candidate);
            if (!string.IsNullOrEmpty(clean) && addedDns.Add(clean))
                san.AddDnsName(clean);
        }

        void AddIp(IPAddress? candidate)
        {
            if (candidate is null) return;
            var normalized = LanSubnetPolicy.Normalize(candidate);
            if (addedIps.Add(normalized))
                san.AddIpAddress(normalized);
        }

        AddDns("localhost");
        AddDns(machineName);
        if (additionalDnsNames is not null)
        {
            foreach (var dns in additionalDnsNames)
                AddDns(dns);
        }

        foreach (var ip in DiscoverLocalLanAddresses())
            AddIp(ip);

        if (additionalIpAddresses is not null)
        {
            foreach (var ip in additionalIpAddresses)
                AddIp(ip);
        }

        request.CertificateExtensions.Add(san.Build(critical: false));

        using var generated = request.CreateSelfSigned(now.AddMinutes(-5), now.Add(CertificateLifetime));
        var clear = EncodeCertificateAndKey(generated);
        try
        {
            var cipher = _protector.Protect(clear, DefaultPurpose);
            if (cipher is not { Length: > 0 and <= MaximumCiphertextBytes })
                throw new LanRelayException("LAN_TLS_STORE_SEAL_FAILED", 500);

            _verifyPathAccess?.Invoke(_path);
            _verifyPathAccess?.Invoke(_path + ".pending");
            using (var file = new FileStream(_path + ".pending", FileMode.Create, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
            {
                file.Write(cipher);
                file.Flush(flushToDisk: true);
            }
            File.Move(_path + ".pending", _path, overwrite: true);
            return DecodeCertificateAndKey(clear, now, validateExpiry: true);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(clear);
        }
    }

    private X509Certificate2 LoadFromDisk(string filePath, DateTimeOffset now, bool validateExpiry)
    {
        _verifyPathAccess?.Invoke(filePath);
        byte[] cipher;
        using (var file = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            if (file.Length is < 1 or > MaximumCiphertextBytes)
                throw new LanRelayException("LAN_TLS_STORE_CORRUPT", 500);
            cipher = new byte[(int)file.Length];
            file.ReadExactly(cipher);
        }

        byte[]? clear = null;
        try
        {
            clear = _protector.Unprotect(cipher, DefaultPurpose);
            return DecodeCertificateAndKey(clear, now, validateExpiry);
        }
        catch (Exception ex) when (ex is not LanRelayException)
        {
            throw new LanRelayException("LAN_TLS_STORE_CORRUPT", ex, 500);
        }
        finally
        {
            if (clear is not null)
                CryptographicOperations.ZeroMemory(clear);
        }
    }

    private static byte[] EncodeCertificateAndKey(X509Certificate2 certificate)
    {
        using var key = certificate.GetECDsaPrivateKey()
            ?? throw new LanRelayException("LAN_TLS_KEY_MISSING", 500);
        var pkcs8 = key.ExportPkcs8PrivateKey();
        using var ms = new MemoryStream();
        try
        {
            using var writer = new BinaryWriter(ms, Encoding.UTF8, leaveOpen: true);
            writer.Write(FormatVersion);
            var der = certificate.RawData;
            writer.Write(der.Length);
            writer.Write(der);
            writer.Write(pkcs8.Length);
            writer.Write(pkcs8);
            writer.Flush();
            if (ms.Length > MaximumCleartextBytes)
                throw new LanRelayException("LAN_TLS_STORE_OVERSIZED", 500);
            return ms.ToArray();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(pkcs8);
            CryptographicOperations.ZeroMemory(ms.GetBuffer());
        }
    }

    private static X509Certificate2 DecodeCertificateAndKey(byte[] clear, DateTimeOffset now, bool validateExpiry)
    {
        if (clear.Length is < 16 or > MaximumCleartextBytes)
            throw new LanRelayException("LAN_TLS_STORE_CORRUPT", 500);

        byte[]? pkcs8 = null;
        try
        {
            using var ms = new MemoryStream(clear, writable: false);
            using var reader = new BinaryReader(ms, Encoding.UTF8);
            if (reader.ReadByte() != FormatVersion)
                throw new LanRelayException("LAN_TLS_STORE_CORRUPT", 500);

            var derLength = reader.ReadInt32();
            if (derLength is < 1 or > 8192)
                throw new LanRelayException("LAN_TLS_STORE_CORRUPT", 500);
            var der = reader.ReadBytes(derLength);
            if (der.Length != derLength)
                throw new LanRelayException("LAN_TLS_STORE_CORRUPT", 500);

            var keyLength = reader.ReadInt32();
            if (keyLength is < 1 or > 4096)
                throw new LanRelayException("LAN_TLS_STORE_CORRUPT", 500);
            pkcs8 = reader.ReadBytes(keyLength);
            if (pkcs8.Length != keyLength || ms.Position != ms.Length)
                throw new LanRelayException("LAN_TLS_STORE_CORRUPT", 500);

            using var publicCert = X509CertificateLoader.LoadCertificate(der);
            if (validateExpiry)
            {
                if (publicCert.NotBefore.ToUniversalTime() > now.AddMinutes(10).UtcDateTime
                    || publicCert.NotAfter.ToUniversalTime() <= now.UtcDateTime)
                {
                    throw new LanRelayException("LAN_TLS_CERTIFICATE_EXPIRED", 500);
                }
            }

            using var key = ECDsa.Create();
            key.ImportPkcs8PrivateKey(pkcs8, out var read);
            if (read != pkcs8.Length || key.KeySize != 256)
                throw new LanRelayException("LAN_TLS_STORE_CORRUPT", 500);

            var curveOid = key.ExportParameters(includePrivateParameters: false).Curve.Oid?.Value;
            if (!string.Equals(curveOid, LanRelayWire.P256CurveOid, StringComparison.Ordinal))
                throw new LanRelayException("LAN_TLS_STORE_CORRUPT", 500);

            var attached = publicCert.CopyWithPrivateKey(key);
            if (!OperatingSystem.IsWindows())
                return attached;

            // Schannel requires a user-key-store credential handle for SslStream server authentication.
            var pfx = attached.Export(X509ContentType.Pkcs12);
            try
            {
                return X509CertificateLoader.LoadPkcs12(
                    pfx,
                    password: null,
                    X509KeyStorageFlags.UserKeySet,
                    new Pkcs12LoaderLimits { MaxCertificates = 1, MaxKeys = 1 });
            }
            finally
            {
                CryptographicOperations.ZeroMemory(pfx);
                attached.Dispose();
            }
        }
        finally
        {
            if (pkcs8 is not null)
                CryptographicOperations.ZeroMemory(pkcs8);
        }
    }

    private static string SanitizeDnsName(string? candidate)
    {
        if (string.IsNullOrWhiteSpace(candidate))
            return string.Empty;

        var trimmed = candidate.Trim().ToLowerInvariant();
        if (trimmed.Length > 253)
            return string.Empty;

        foreach (var ch in trimmed)
        {
            if (!char.IsAsciiLetterOrDigit(ch) && ch is not ('-' or '.'))
                return string.Empty;
        }

        return trimmed.StartsWith('-') || trimmed.EndsWith('-') || trimmed.StartsWith('.') || trimmed.EndsWith('.')
            ? string.Empty
            : trimmed;
    }

    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed) return;
            _disposed = true;
            _current?.Dispose();
            _current = null;
            _lease.Dispose();
        }
    }
}
