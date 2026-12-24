using System.Buffers.Text;
using System.Net;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

/// <summary>
/// Every request, of the clients under test and of the set-up, goes through one of these handlers. It allows only the
/// run's own hosts over https, or with an emulator only loopback, and counts what is transferred against the cap.
/// </summary>
internal sealed class Net : DelegatingHandler
{
    /// <summary>2 GB per run. OFT_GATE_CAP can lower it, never raise it.</summary>
    public static readonly long Cap = long.TryParse(Environment.GetEnvironmentVariable("OFT_GATE_CAP"), out long lower) && lower is > 0 and < 2_000_000_000
        ? lower
        : 2_000_000_000;

    private static readonly SocketsHttpHandler Sockets = new() { AllowAutoRedirect = false, UseCookies = false };
    private static long _transferred;
    private static long _requests;
    private static volatile bool _capped = true;
    private static string[] _hosts = [];
    private static Func<HttpRequestMessage, bool> _within = _ => false;

    private Net()
        : base(new HttpMessageInvokerHandler(Sockets))
    {
    }

    public static Uri? Emulator { get; private set; }

    public static long Transferred => Interlocked.Read(ref _transferred);

    public static long Requests => Interlocked.Read(ref _requests);

    public static HttpClient Client { get; } = new(new Net());

    public static Net Handler() => new();

    /// <summary>Deleting must never be stopped by the cap; it is still counted.</summary>
    public static void EndCap() => _capped = false;

    /// <summary>The only hosts contacted: the storage host of this run, and the token host where a credential needs one.</summary>
    public static void Allow(params string[] hosts) => _hosts = hosts;

    /// <summary>What a request to the storage service must be about: the run's own bucket or container, and no other.</summary>
    public static void Within(Func<HttpRequestMessage, bool> within) => _within = within;

    public static void Configure(string? emulator, string? certificatePath)
    {
        if (emulator is null)
        {
            return;
        }

        Emulator = new Uri(emulator);
        if (certificatePath is not null)
        {
            // The one certificate the local emulator was given; nothing else is accepted.
            byte[] expected = SHA256.HashData(X509Certificate2.CreateFromPem(File.ReadAllText(certificatePath)).RawData);
            Sockets.SslOptions.RemoteCertificateValidationCallback = (_, certificate, _, errors) =>
                errors == SslPolicyErrors.None
                || (certificate is not null && CryptographicOperations.FixedTimeEquals(SHA256.HashData(certificate.GetRawCertData()), expected));
        }
    }

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        Uri uri = request.RequestUri ?? throw new GateException("A request without an address.");
        bool tokenHost = uri.Host is "login.microsoftonline.com" or "oauth2.googleapis.com";
        if (Emulator is not null)
        {
            if (tokenHost && _hosts.Contains(uri.Host))
            {
                return EmulatorToken();
            }

            if (!uri.IsLoopback)
            {
                throw new GateException($"With an emulator only loopback is contacted, not {uri.Host}.");
            }
        }
        else if (uri.Scheme != Uri.UriSchemeHttps || !_hosts.Contains(uri.Host))
        {
            throw new GateException($"Not an address this run may contact: {uri.Scheme}://{uri.Host}.");
        }

        if (!tokenHost && !_within(request))
        {
            throw new GateException($"Not about this run's bucket or container: {request.Method} {uri.Host}{uri.AbsolutePath}. It was not sent.");
        }

        Interlocked.Increment(ref _requests);
        if (request.Content is { } content)
        {
            if (content.Headers.ContentLength is null)
            {
                await content.LoadIntoBufferAsync(cancellationToken);
            }

            Count(content.Headers.ContentLength ?? 0);
        }

        HttpResponseMessage response = await base.SendAsync(request, cancellationToken);
        if (request.Method != HttpMethod.Head && response.StatusCode is not (HttpStatusCode.NoContent or HttpStatusCode.NotModified))
        {
            try
            {
                if (response.Content.Headers.ContentLength is null)
                {
                    await response.Content.LoadIntoBufferAsync(64 * 1024 * 1024, cancellationToken);
                }

                Count(response.Content.Headers.ContentLength ?? 0);
            }
            catch
            {
                response.Dispose();
                throw;
            }
        }

        return response;
    }

    // The emulators have no token endpoint. Azurite reads a token's claims and does not check its signature; fake-gcs-server
    // reads nothing.
    private static HttpResponseMessage EmulatorToken()
    {
        long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        static string Part(string json) => Base64Url.EncodeToString(Encoding.UTF8.GetBytes(json));
        string token = Part("{\"alg\":\"RS256\",\"typ\":\"JWT\"}") + "."
            + Part($"{{\"aud\":\"https://storage.azure.com\",\"iss\":\"https://sts.windows.net/72f988bf-86f1-41af-91ab-2d7cd011db47/\",\"iat\":{now - 60},\"nbf\":{now - 60},\"exp\":{now + 3600}}}")
            + ".c2lnbmF0dXJl";
        return new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent($"{{\"access_token\":\"{token}\",\"token_type\":\"Bearer\",\"expires_in\":3600}}", Encoding.UTF8, "application/json"),
        };
    }

    // The shared connection pool must outlive any one client that disposes its handler.
    protected override void Dispose(bool disposing) => base.Dispose(false);

    private static void Count(long bytes)
    {
        if (Interlocked.Add(ref _transferred, bytes) > Cap && _capped)
        {
            throw new GateException($"The transfer cap of {Cap:N0} bytes is reached. Nothing more is sent.");
        }
    }

    private sealed class HttpMessageInvokerHandler(HttpMessageHandler inner) : HttpMessageHandler
    {
        private readonly HttpMessageInvoker _invoker = new(inner, disposeHandler: false);

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            _invoker.SendAsync(request, cancellationToken);
    }
}
