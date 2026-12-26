using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using JTS.WindowsCompanion.Control;
using JTS.WindowsCompanion.LanRelay;
using JTS.WindowsCompanion.Pairing;
using JTS.WindowsCompanion.Relay;
using JTS.WindowsCompanion.Runtime;

// Test-only loopback fixture for DirectTransportTests.testSwiftToDotNetDirectEnrollmentAndControlInterop.
// Never loads production grants, touches firewall rules, or invokes a shell.
internal static class DirectInteropHost
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
    };

    internal static async Task<int> RunAsync(Task<string?>? pendingFirstStdinLine = null)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(45));
        var directory = Directory.CreateTempSubdirectory("jts-direct-interop-");
        var protector = new EphemeralAeadProtector();
        try
        {
            if (!OperatingSystem.IsWindows())
            {
                File.SetUnixFileMode(directory.FullName,
                    UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            }

            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var spkiBase64 = Convert.ToBase64String(key.ExportSubjectPublicKeyInfo());
            var certRequest = new CertificateRequest("CN=JTS ephemeral direct interop test", key, HashAlgorithmName.SHA256);
            certRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
            certRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
            using var certificate = CreateUsableCertificate(certRequest);
            var identity = new RelayEndpointIdentity(certificate);

            using var pairings = DurableRelayPairingStore.CreateNew(
                Path.Combine(directory.FullName, "pairings.sqlite"),
                identity.DeviceId,
                protector);
            using var controlGrants = DurableControlGrantStore.CreateNew(
                Path.Combine(directory.FullName, "control-grants.sqlite"),
                protector);
            using var jobs = DurableJobStore.CreateNew(
                Path.Combine(directory.FullName, "jobs.sqlite"),
                protector);

            var boundGrants = new DurableControlRelayPairings(pairings).BindGrants(controlGrants);
            await using var host = new CompanionControlHost(jobs, boundGrants, new DirectEchoJobExecutor());

            DirectLanServer? server = null;
            using var enrollment = new DirectEnrollmentCoordinator(
                identity,
                pairings,
                controlGrants,
                activatePairing: (owner, pairingId, token) =>
                    server is not null ? server.ActivatePairingAsync(owner, pairingId, token) : ValueTask.CompletedTask,
                companionSpkiBase64: spkiBase64,
                allowedJobKinds: ["powershell.v1", "fixture.echo"]);

            var allowTls12 = OperatingSystem.IsMacOS();
            await using (server = new DirectLanServer(
                new DirectLanServerOptions
                {
                    BindAddress = IPAddress.Loopback,
                    Port = 0,
                    AllowUnknownInvitationTls12 = allowTls12,
                },
                identity,
                pairings,
                host,
                enrollment))
            {
                server.Start();

                var invitation = enrollment.CreateInvitation(
                    name: "InteropWinPC",
                    host: "127.0.0.1",
                    port: server.BoundPort,
                    allowWindows10Tls12: allowTls12);

                Console.WriteLine(JsonSerializer.Serialize(new
                {
                    invitationCode = invitation.EncodeCode(),
                }, JsonOptions));
                await Console.Out.FlushAsync(deadline.Token);

                var nextLineTask = pendingFirstStdinLine;
                while (!deadline.IsCancellationRequested)
                {
                    string? command;
                    if (nextLineTask is not null)
                    {
                        command = await nextLineTask.WaitAsync(deadline.Token);
                        nextLineTask = null;
                    }
                    else
                    {
                        command = await Task.Run(() => Console.In.ReadLine(), deadline.Token).WaitAsync(deadline.Token);
                    }

                    if (command is null)
                        break;

                    var trimmed = command.Trim();
                    if (string.Equals(trimmed, "approve", StringComparison.Ordinal))
                    {
                        _ = await enrollment.ApproveAsync(invitation.InvitationUuid, deadline.Token);
                        Console.WriteLine(JsonSerializer.Serialize(new { state = "bound" }, JsonOptions));
                        await Console.Out.FlushAsync(deadline.Token);
                    }
                    else if (string.Equals(trimmed, "reject", StringComparison.Ordinal))
                    {
                        _ = enrollment.Reject(invitation.InvitationUuid);
                        Console.WriteLine(JsonSerializer.Serialize(new { state = "rejected" }, JsonOptions));
                        await Console.Out.FlushAsync(deadline.Token);
                    }
                    else if (string.Equals(trimmed, "quit", StringComparison.Ordinal))
                    {
                        break;
                    }
                    else if (trimmed.Length > 0)
                    {
                        return 2;
                    }
                }
            }

            return 0;
        }
        catch (Exception error)
        {
            Console.Error.WriteLine("direct_interop_fixture_failed:" + error.GetType().Name);
            return 1;
        }
        finally
        {
            protector.Dispose();
            try { directory.Delete(recursive: true); } catch { }
        }
    }

    private static X509Certificate2 CreateUsableCertificate(CertificateRequest request)
    {
        var raw = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddHours(1));
        if (!OperatingSystem.IsWindows())
            return raw;

        using (raw)
        {
            var pfx = raw.Export(X509ContentType.Pkcs12);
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
            }
        }
    }

    private sealed class DirectEchoJobExecutor : IJobExecutor
    {
        private static readonly byte[] Prefix = Encoding.UTF8.GetBytes("ECHO-WIN-DIRECT:");

        public async ValueTask<JobExecutionResult> ExecuteAsync(
            JobBinding binding,
            ReadOnlyMemory<byte> payload,
            IJobOutputSink output,
            CancellationToken cancellationToken)
        {
            if (binding.Kind is not ("powershell.v1" or "fixture.echo"))
                throw new InvalidOperationException("direct_fixture_kind_invalid");

            var combined = new byte[Prefix.Length + payload.Length];
            Prefix.CopyTo(combined, 0);
            payload.CopyTo(combined.AsMemory(Prefix.Length));
            await output.AppendAsync(combined, cancellationToken);
            return new JobExecutionResult(true, "OK");
        }
    }

    private sealed class EphemeralAeadProtector : ITaskPayloadProtector, IDisposable
    {
        private readonly byte[] _key = RandomNumberGenerator.GetBytes(32);

        public byte[] Protect(ReadOnlySpan<byte> plain, ReadOnlySpan<byte> purpose)
        {
            var result = new byte[28 + plain.Length];
            RandomNumberGenerator.Fill(result.AsSpan(0, 12));
            using var aes = new AesGcm(_key, 16);
            aes.Encrypt(result.AsSpan(0, 12), plain, result.AsSpan(28), result.AsSpan(12, 16), purpose);
            return result;
        }

        public byte[] Unprotect(ReadOnlySpan<byte> value, ReadOnlySpan<byte> purpose)
        {
            var result = new byte[value.Length - 28];
            using var aes = new AesGcm(_key, 16);
            aes.Decrypt(value[..12], value[28..], value.Slice(12, 16), result, purpose);
            return result;
        }

        public void Dispose() => CryptographicOperations.ZeroMemory(_key);
    }
}
