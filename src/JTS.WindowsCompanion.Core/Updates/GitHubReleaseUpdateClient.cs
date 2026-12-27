using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;

namespace JTS.WindowsCompanion.Updates;

public sealed record VerifiedReleaseCandidate(
    SignedUpdateManifest Manifest,
    Uri AssetDownloadUri,
    Uri ManifestDownloadUri,
    byte[] RawManifestEnvelope);

/// <summary>
/// Bounded HTTPS client restricted to the official GitHub repository and allowlisted CDN hosts.
/// Manually validates every HTTP redirect hop before following it.
/// </summary>
public sealed class GitHubReleaseUpdateClient : IDisposable
{
    private const int MaximumRedirects = 5;
    private const int MaximumApiResponseBytes = 512 * 1024;

    private readonly HttpClient _http;
    private readonly bool _ownsHttp;
    private readonly string _expectedRepository;
    private readonly Uri _latestReleaseUri;
    private readonly string? _publicKeyPemOverride;

    public GitHubReleaseUpdateClient(
        HttpMessageHandler? handler = null,
        string expectedRepository = UpdateManifestTrust.OfficialRepository,
        Uri? latestReleaseApiUri = null,
        string? publicKeyPemOverride = null)
    {
        _expectedRepository = expectedRepository;
        _latestReleaseUri = latestReleaseApiUri ?? new Uri($"https://api.github.com/repos/{expectedRepository}/releases/latest");
        _publicKeyPemOverride = publicKeyPemOverride;

        if (handler is null)
        {
            var sockets = new SocketsHttpHandler
            {
                AllowAutoRedirect = false,
                AutomaticDecompression = DecompressionMethods.None,
                ConnectTimeout = TimeSpan.FromSeconds(10),
                PooledConnectionLifetime = TimeSpan.FromMinutes(2),
            };
            _http = new HttpClient(sockets, disposeHandler: true);
            _ownsHttp = true;
        }
        else
        {
            _http = new HttpClient(handler, disposeHandler: false);
            _ownsHttp = true;
        }

        _http.Timeout = TimeSpan.FromMinutes(10);
        _http.DefaultRequestHeaders.UserAgent.Add(new ProductInfoHeaderValue("JTS-Windows-Companion-Updater", "2.5"));
        _http.DefaultRequestHeaders.Accept.Add(new MediaTypeWithQualityHeaderValue("application/vnd.github+json"));
    }

    public async Task<VerifiedReleaseCandidate> FetchLatestVerifiedReleaseAsync(CancellationToken cancellationToken)
    {
        using var apiTimeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        apiTimeout.CancelAfter(TimeSpan.FromSeconds(12));

        var releaseJson = await GetBoundedBytesAsync(_latestReleaseUri, MaximumApiResponseBytes, acceptJson: true, apiTimeout.Token).ConfigureAwait(false);
        var (manifestAssetUri, assetsByName) = ParseGitHubReleaseAssets(releaseJson);

        var manifestBytes = await GetBoundedBytesAsync(manifestAssetUri, UpdateManifestTrust.MaximumEnvelopeBytes, acceptJson: false, apiTimeout.Token).ConfigureAwait(false);
        var manifest = _publicKeyPemOverride is not null
            ? UpdateManifestTrust.Verify(manifestBytes, _publicKeyPemOverride, _expectedRepository)
            : UpdateManifestTrust.VerifyUsingEmbeddedKey(manifestBytes, _expectedRepository);

        if (!assetsByName.TryGetValue(manifest.AssetName, out var assetUri))
            throw new SelfUpdateException(SelfUpdateErrorCodes.AssetNotFound, $"Signed update asset '{manifest.AssetName}' was not found on the GitHub release.");

        if (!UpdateManifestTrust.IsAllowedDownloadUri(assetUri, _expectedRepository))
            throw new SelfUpdateException(SelfUpdateErrorCodes.UrlRejected, "Signed update asset download URL is outside allowlisted GitHub hosts.");

        return new VerifiedReleaseCandidate(manifest, assetUri, manifestAssetUri, manifestBytes);
    }

    public async Task DownloadArchiveAsync(
        Uri downloadUri,
        string destinationFilePath,
        long expectedSize,
        Action<int>? onProgressPercent,
        CancellationToken cancellationToken)
    {
        if (!UpdateManifestTrust.IsAllowedDownloadUri(downloadUri, _expectedRepository))
            throw new SelfUpdateException(SelfUpdateErrorCodes.UrlRejected, "Archive download URI is outside allowlisted GitHub hosts.");
        if (expectedSize is < 1 or > UpdateManifestTrust.MaximumAssetBytes)
            throw new SelfUpdateException(SelfUpdateErrorCodes.ManifestInvalid, "Expected archive size is out of bounds.");

        using var response = await SendWithValidatedRedirectsAsync(downloadUri, acceptJson: false, cancellationToken).ConfigureAwait(false);
        if (response.Content.Headers.ContentLength is { } contentLength && contentLength != expectedSize)
            throw new SelfUpdateException(SelfUpdateErrorCodes.AssetHashMismatch, "Remote Content-Length does not match signed manifest assetSize.");

        await using var remote = await response.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
        await using var local = new FileStream(destinationFilePath, FileMode.CreateNew, FileAccess.Write, FileShare.None, 128 * 1024, FileOptions.Asynchronous | FileOptions.WriteThrough);

        var buffer = new byte[128 * 1024];
        long totalRead = 0;
        var lastReportedPercent = -1;
        while (true)
        {
            var read = await remote.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
            if (read == 0)
                break;

            totalRead += read;
            if (totalRead > expectedSize)
                throw new SelfUpdateException(SelfUpdateErrorCodes.AssetHashMismatch, "Downloaded bytes exceeded signed manifest assetSize.");

            await local.WriteAsync(buffer.AsMemory(0, read), cancellationToken).ConfigureAwait(false);

            if (onProgressPercent is not null)
            {
                var percent = (int)Math.Clamp((totalRead * 100L) / expectedSize, 0, 100);
                if (percent != lastReportedPercent)
                {
                    lastReportedPercent = percent;
                    onProgressPercent(percent);
                }
            }
        }

        if (totalRead != expectedSize)
            throw new SelfUpdateException(SelfUpdateErrorCodes.AssetHashMismatch, "Downloaded bytes were fewer than signed manifest assetSize.");

        await local.FlushAsync(cancellationToken).ConfigureAwait(false);
    }

    private (Uri ManifestUri, Dictionary<string, Uri> AssetsByName) ParseGitHubReleaseAssets(byte[] releaseJson)
    {
        try
        {
            using var doc = JsonDocument.Parse(releaseJson, new JsonDocumentOptions { MaxDepth = 16 });
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
                throw new SelfUpdateException(SelfUpdateErrorCodes.ReleaseNotFound);

            if (root.TryGetProperty("draft", out var draftProp) && draftProp.ValueKind == JsonValueKind.True)
                throw new SelfUpdateException(SelfUpdateErrorCodes.ReleaseNotFound, "Draft releases are ignored.");
            if (root.TryGetProperty("prerelease", out var preProp) && preProp.ValueKind == JsonValueKind.True)
                throw new SelfUpdateException(SelfUpdateErrorCodes.ReleaseNotFound, "Prereleases are ignored by default release channel.");

            if (!root.TryGetProperty("assets", out var assetsProp) || assetsProp.ValueKind != JsonValueKind.Array)
                throw new SelfUpdateException(SelfUpdateErrorCodes.AssetNotFound, "GitHub release contains no assets.");

            var assetsByName = new Dictionary<string, Uri>(StringComparer.OrdinalIgnoreCase);
            Uri? manifestUri = null;
            foreach (var asset in assetsProp.EnumerateArray())
            {
                if (asset.ValueKind != JsonValueKind.Object)
                    continue;
                if (!asset.TryGetProperty("name", out var nameProp) || nameProp.ValueKind != JsonValueKind.String
                    || nameProp.GetString() is not { Length: > 0 } name)
                {
                    continue;
                }
                if (!asset.TryGetProperty("browser_download_url", out var urlProp) || urlProp.ValueKind != JsonValueKind.String
                    || urlProp.GetString() is not { Length: > 0 } urlText
                    || !Uri.TryCreate(urlText, UriKind.Absolute, out var uri))
                {
                    continue;
                }

                assetsByName[name] = uri;
                if (name.EndsWith(UpdateManifestTrust.UpdateManifestSuffix, StringComparison.OrdinalIgnoreCase)
                    && manifestUri is null)
                {
                    manifestUri = uri;
                }
            }

            if (manifestUri is null)
                throw new SelfUpdateException(SelfUpdateErrorCodes.AssetNotFound, "GitHub release does not contain a signed *-update.json manifest.");
            if (!UpdateManifestTrust.IsAllowedDownloadUri(manifestUri, _expectedRepository))
                throw new SelfUpdateException(SelfUpdateErrorCodes.UrlRejected, "Update manifest URL is outside allowlisted GitHub hosts.");

            return (manifestUri, assetsByName);
        }
        catch (SelfUpdateException)
        {
            throw;
        }
        catch (JsonException error)
        {
            throw new SelfUpdateException(SelfUpdateErrorCodes.ReleaseNotFound, "GitHub release response was malformed.", error);
        }
    }

    private async Task<byte[]> GetBoundedBytesAsync(Uri uri, int maxBytes, bool acceptJson, CancellationToken cancellationToken)
    {
        using var response = await SendWithValidatedRedirectsAsync(uri, acceptJson, cancellationToken).ConfigureAwait(false);
        if (response.Content.Headers.ContentLength is { } contentLength && contentLength > maxBytes)
            throw new SelfUpdateException(SelfUpdateErrorCodes.ManifestInvalid, "Remote response exceeds size limit.");

        await using var stream = await response.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
        using var memory = new MemoryStream();
        var buffer = new byte[16 * 1024];
        while (true)
        {
            var read = await stream.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
            if (read == 0)
                break;
            if (memory.Length + read > maxBytes)
                throw new SelfUpdateException(SelfUpdateErrorCodes.ManifestInvalid, "Remote response exceeded bounded size.");
            memory.Write(buffer, 0, read);
        }
        return memory.ToArray();
    }

    private async Task<HttpResponseMessage> SendWithValidatedRedirectsAsync(Uri initialUri, bool acceptJson, CancellationToken cancellationToken)
    {
        var currentUri = initialUri;
        for (var hop = 0; hop <= MaximumRedirects; hop++)
        {
            if (!UpdateManifestTrust.IsAllowedDownloadUri(currentUri, _expectedRepository))
                throw new SelfUpdateException(SelfUpdateErrorCodes.UrlRejected, "Refusing request to non-allowlisted host or path.");

            using var request = new HttpRequestMessage(HttpMethod.Get, currentUri);
            request.Headers.Accept.Clear();
            request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue(acceptJson ? "application/vnd.github+json" : "application/octet-stream"));

            HttpResponseMessage response;
            try
            {
                response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception error) when (error is HttpRequestException or TaskCanceledException or IOException)
            {
                throw new SelfUpdateException(SelfUpdateErrorCodes.NetworkUnavailable, "Unable to reach GitHub Releases.", error);
            }

            if (IsRedirect(response.StatusCode))
            {
                var location = response.Headers.Location;
                response.Dispose();
                if (location is null || hop == MaximumRedirects)
                    throw new SelfUpdateException(SelfUpdateErrorCodes.UrlRejected, "Redirect missing target or exceeded maximum hops.");
                var nextUri = location.IsAbsoluteUri ? location : new Uri(currentUri, location);
                if (!UpdateManifestTrust.IsAllowedDownloadUri(nextUri, _expectedRepository))
                    throw new SelfUpdateException(SelfUpdateErrorCodes.UrlRejected, "Redirect target is outside allowlisted GitHub hosts.");
                currentUri = nextUri;
                continue;
            }

            if (response.StatusCode == HttpStatusCode.NotFound)
            {
                response.Dispose();
                throw new SelfUpdateException(SelfUpdateErrorCodes.ReleaseNotFound, "No published GitHub release was found.");
            }

            if (!response.IsSuccessStatusCode)
            {
                var code = (int)response.StatusCode;
                response.Dispose();
                throw new SelfUpdateException(SelfUpdateErrorCodes.NetworkUnavailable, $"GitHub Releases returned HTTP {code}.");
            }

            return response;
        }

        throw new SelfUpdateException(SelfUpdateErrorCodes.UrlRejected, "Too many redirects.");
    }

    private static bool IsRedirect(HttpStatusCode statusCode)
        => statusCode is HttpStatusCode.MovedPermanently
            or HttpStatusCode.Found
            or HttpStatusCode.SeeOther
            or HttpStatusCode.TemporaryRedirect
            or HttpStatusCode.PermanentRedirect;

    public void Dispose()
    {
        if (_ownsHttp)
            _http.Dispose();
    }
}
