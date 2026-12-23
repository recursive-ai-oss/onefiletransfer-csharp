using System.Net;
using System.Net.Http.Headers;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json.Nodes;
using System.Xml.Linq;

/// <summary>
/// Every request, of the clients under test and of the set-up, goes through one of these handlers. It allows only the
/// service's own hosts over https, or with an emulator only loopback, and counts what is transferred against the cap.
/// </summary>
internal sealed class Net : DelegatingHandler
{
    /// <summary>2 GB per run. OFT_GATE_CAP can lower it, never raise it.</summary>
    public static readonly long Cap = long.TryParse(Environment.GetEnvironmentVariable("OFT_GATE_CAP"), out long lower) && lower is > 0 and < 2_000_000_000
        ? lower
        : 2_000_000_000;

    private static readonly string[] ManagementHosts =
    [
        "iam.amazonaws.com", "sts.amazonaws.com", "api.cloudflare.com", "login.microsoftonline.com", "graph.microsoft.com",
        "management.azure.com", "iam.googleapis.com", "oauth2.googleapis.com", "storage.googleapis.com",
    ];

    private static readonly string[] ServiceDomains =
    [
        ".amazonaws.com", ".amazonaws.com.cn", ".r2.cloudflarestorage.com", "api.cloudflare.com", "login.microsoftonline.com",
        "graph.microsoft.com", "management.azure.com", ".blob.core.windows.net", ".googleapis.com",
    ];

    private static readonly SocketsHttpHandler Sockets = new() { AllowAutoRedirect = false, UseCookies = false };
    private static long _transferred;
    private static long _requests;
    private static volatile bool _capped = true;
    private static Uri? _fakeAdmin;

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

    public static void Configure(string? emulator, string? fakeAdmin, string? certificatePath)
    {
        if (emulator is null)
        {
            if (fakeAdmin is not null)
            {
                throw new GateException("OFT_GATE_FAKE_ADMIN is only used with OFT_GATE_EMULATOR.");
            }

            return;
        }

        Emulator = new Uri(emulator);
        _fakeAdmin = new Uri(fakeAdmin ?? throw new GateException("An emulator needs OFT_GATE_FAKE_ADMIN too."));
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
        if (Emulator is not null)
        {
            if (ManagementHosts.Contains(uri.Host))
            {
                uri = new Uri(_fakeAdmin!, uri.PathAndQuery);
                request.RequestUri = uri;
            }

            if (!uri.IsLoopback)
            {
                throw new GateException($"With an emulator only loopback is contacted, not {uri.Host}.");
            }
        }
        else if (uri.Scheme != Uri.UriSchemeHttps
            || !ServiceDomains.Any(domain => uri.Host == domain || (domain.StartsWith('.') && uri.Host.EndsWith(domain, StringComparison.Ordinal))))
        {
            throw new GateException($"Not an address of one of the services: {uri.Scheme}://{uri.Host}.");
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

/// <summary>A management API's answer. The body can hold secrets and is never written out.</summary>
internal sealed class Answer(int status, string body)
{
    public int Status { get; } = status;

    public string Body { get; } = body;

    public string? BucketRegion { get; init; }

    public bool Ok => Status is >= 200 and < 300;

    public bool Missing => Status == 404;

    public JsonNode Json => JsonNode.Parse(Body) ?? throw new GateException("An empty answer.");

    public XElement Xml => XElement.Parse(Body);

    /// <summary>The service's error code and message, which is all of an answer that is reported.</summary>
    public string Error
    {
        get
        {
            try
            {
                if (Body.TrimStart().StartsWith('<'))
                {
                    return string.Join(" ", Xml.DescendantsAndSelf()
                        .Where(e => e.Name.LocalName is "Code" or "Message").Select(e => e.Value.Split('\n')[0]));
                }

                JsonNode json = Json;
                JsonNode? error = json["error"] ?? json["errors"]?.AsArray().FirstOrDefault();
                return error is JsonValue
                    ? $"{error} {json["error_description"]?.ToString().Split('\n')[0]}"
                    : $"{error?["code"]} {error?["status"]} {error?["message"]}";
            }
            catch (Exception exception) when (exception is System.Text.Json.JsonException or System.Xml.XmlException
                or InvalidOperationException or GateException)
            {
                return "";
            }
        }
    }

    public Answer Require(string operation) => Ok ? this : throw new GateException($"{operation}: HTTP {Status} {Error}");

    /// <summary>For deleting: something already gone is as good as deleted.</summary>
    public Answer RequireGone(string operation) => Ok || Missing ? this : Require(operation);
}

internal static class Rest
{
    public static async Task<Answer> SendAsync(
        HttpMethod method, string url, HttpContent? content = null, string? bearer = null, Action<HttpRequestMessage>? prepare = null)
    {
        using var request = new HttpRequestMessage(method, url) { Content = content };
        if (bearer is not null)
        {
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", bearer);
        }

        prepare?.Invoke(request);
        using HttpResponseMessage response = await Net.Client.SendAsync(request);
        return new Answer((int)response.StatusCode, await response.Content.ReadAsStringAsync())
        {
            BucketRegion = response.Headers.TryGetValues("x-amz-bucket-region", out var region) ? region.First() : null,
        };
    }

    public static StringContent JsonBody(JsonNode body) => new(body.ToJsonString(), Encoding.UTF8, "application/json");

    public static FormUrlEncodedContent Form(params (string Name, string Value)[] fields) =>
        new(fields.Select(f => KeyValuePair.Create(f.Name, f.Value)));

    /// <summary>
    /// New keys, identities and grants take a while to work everywhere. Repeats until the action succeeds, for two minutes.
    /// </summary>
    public static async Task<T> EventuallyAsync<T>(Func<Task<T>> action)
    {
        DateTime deadline = DateTime.UtcNow.AddMinutes(2);
        while (true)
        {
            try
            {
                return await action();
            }
            catch (Exception exception) when (DateTime.UtcNow < deadline
                && exception is GateException or RecursiveAI.OneFileTransfer.FileTransferException)
            {
                await Task.Delay(TimeSpan.FromSeconds(Net.Emulator is null ? 4 : 0.2));
            }
        }
    }
}

/// <summary>
/// AWS Signature Version 4 for the set-up's own requests (IAM, STS, and creating and emptying buckets), written apart from
/// the library's signer so that a fault there cannot keep the clean-up from working.
/// </summary>
internal sealed class SigV4(string accessKeyId, string secretAccessKey, string? sessionToken = null)
{
    public Task<Answer> SendAsync(string service, string region, HttpMethod method, Uri uri, byte[]? body = null, string? contentType = null)
    {
        body ??= [];
        DateTime now = DateTime.UtcNow;
        string stamp = now.ToString("yyyyMMdd'T'HHmmss'Z'", System.Globalization.CultureInfo.InvariantCulture);
        string scope = $"{stamp[..8]}/{region}/{service}/aws4_request";
        string payload = Convert.ToHexStringLower(SHA256.HashData(body));

        var headers = new SortedDictionary<string, string>(StringComparer.Ordinal)
        {
            ["host"] = uri.Authority,
            ["x-amz-content-sha256"] = payload,
            ["x-amz-date"] = stamp,
        };
        if (sessionToken is not null)
        {
            headers["x-amz-security-token"] = sessionToken;
        }

        string query = string.Join('&', uri.Query.TrimStart('?').Split('&', StringSplitOptions.RemoveEmptyEntries)
            .Select(p => p.Contains('=') ? p : p + "=").Order(StringComparer.Ordinal));
        string signed = string.Join(';', headers.Keys);
        string canonical = string.Join('\n', method.Method, uri.AbsolutePath, query,
            string.Concat(headers.Select(h => $"{h.Key}:{h.Value}\n")), signed, payload);
        string toSign = string.Join('\n', "AWS4-HMAC-SHA256", stamp, scope, Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(canonical))));
        byte[] key = Encoding.UTF8.GetBytes("AWS4" + secretAccessKey);
        foreach (string part in scope.Split('/'))
        {
            key = HMACSHA256.HashData(key, Encoding.UTF8.GetBytes(part));
        }

        string signature = Convert.ToHexStringLower(HMACSHA256.HashData(key, Encoding.UTF8.GetBytes(toSign)));

        HttpContent? content = body.Length == 0 ? null : new ByteArrayContent(body);
        if (content is not null && contentType is not null)
        {
            content.Headers.TryAddWithoutValidation("Content-Type", contentType);
        }

        return Rest.SendAsync(method, uri.AbsoluteUri, content, prepare: request =>
        {
            foreach ((string name, string value) in headers.Where(h => h.Key != "host"))
            {
                request.Headers.TryAddWithoutValidation(name, value);
            }

            request.Headers.TryAddWithoutValidation(
                "Authorization", $"AWS4-HMAC-SHA256 Credential={accessKeyId}/{scope}, SignedHeaders={signed}, Signature={signature}");
        });
    }
}

/// <summary>The few S3 requests the set-up needs: path-style, at one endpoint.</summary>
internal sealed record S3Admin(SigV4 Signer, Uri Endpoint, string Region)
{
    private Uri Url(string bucket, string? key = null, string query = "") =>
        new(Endpoint, $"/{bucket}" + (key is null ? "" : "/" + string.Join('/', key.Split('/').Select(Uri.EscapeDataString))) + query);

    public Task<Answer> SendAsync(HttpMethod method, string bucket, string? key = null, string query = "", byte[]? body = null) =>
        Signer.SendAsync("s3", Region, method, Url(bucket, key, query), body);

    /// <summary>Aborts unfinished uploads and deletes every object. A bucket that is not there is already empty.</summary>
    public async Task EmptyAsync(string bucket)
    {
        while (true)
        {
            Answer uploads = await SendAsync(HttpMethod.Get, bucket, query: "?uploads");
            if (uploads.Missing)
            {
                return;
            }

            var pending = uploads.Require("ListMultipartUploads").Xml.Elements().Where(e => e.Name.LocalName == "Upload").ToList();
            foreach (XElement upload in pending)
            {
                string id = Value(upload, "UploadId");
                (await SendAsync(HttpMethod.Delete, bucket, Value(upload, "Key"), "?uploadId=" + Uri.EscapeDataString(id)))
                    .RequireGone("AbortMultipartUpload");
            }

            if (pending.Count == 0)
            {
                break;
            }
        }

        while (true)
        {
            var keys = (await SendAsync(HttpMethod.Get, bucket, query: "?list-type=2")).Require("ListObjectsV2").Xml
                .Elements().Where(e => e.Name.LocalName == "Contents").Select(e => Value(e, "Key")).ToList();
            foreach (string key in keys)
            {
                (await SendAsync(HttpMethod.Delete, bucket, key)).RequireGone("DeleteObject");
            }

            if (keys.Count == 0)
            {
                return;
            }
        }
    }

    public static string Value(XElement element, string name) =>
        element.Descendants().FirstOrDefault(e => e.Name.LocalName == name)?.Value ?? throw new GateException($"No {name} in the answer.");
}
