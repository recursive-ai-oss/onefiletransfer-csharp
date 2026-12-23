using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Amazon.Runtime;
using Amazon.S3;
using Amazon.S3.Model;
using Amazon.S3.Transfer;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Interop;
using RecursiveAI.OneFileTransfer.S3;
using RecursiveAI.OneFileTransfer.Sessions;
using RecursiveAI.OneFileTransfer.Tls;
using RecursiveAI.OneFileTransfer.Users;

// The AWS SDK for .NET as a client of S3Server on loopback, over HTTP and over HTTPS, onto local disk. Every transfer is
// compared with the bytes on the server's disk. WORK names the directory for the run (default: below the temporary one);
// what an earlier run left in it is deleted. All keys and the certificate are made for the run.
string work = Path.GetFullPath(Environment.GetEnvironmentVariable("WORK") is { Length: > 0 } given
    ? given
    : Path.Combine(Path.GetTempPath(), "s3-sdk-interop"));
if (Directory.Exists(work))
{
    Directory.Delete(work, recursive: true);
}

string root = Path.Combine(work, "storage");
Directory.CreateDirectory(root);
// Local disk, or the target the environment names (../Shared/InteropTarget.cs).
Storage storage = InteropTarget.Create(Storage.Local(root));
var files = new StoredFiles(storage, "sdk");
Console.WriteLine($"target: {InteropTarget.Name}");

// Nothing of the caller's configuration reaches the SDK.
foreach (string variable in Environment.GetEnvironmentVariables().Keys.Cast<string>().Where(k => k.StartsWith("AWS_", StringComparison.Ordinal)).ToList())
{
    Environment.SetEnvironmentVariable(variable, null);
}

Environment.SetEnvironmentVariable("AWS_EC2_METADATA_DISABLED", "true");
Environment.SetEnvironmentVariable("AWS_CONFIG_FILE", Path.Combine(work, "no-config"));
Environment.SetEnvironmentVariable("AWS_SHARED_CREDENTIALS_FILE", Path.Combine(work, "no-credentials"));

string keyId = "TEST" + RandomNumberGenerator.GetHexString(16);
string secret = RandomNumberGenerator.GetHexString(40);
var users = new StaticUserProvider([new StaticUser("sdk", storage)
{
    AccessKeys = [new AccessKeyConfiguration { AccessKeyId = keyId, SecretAccessKey = secret }],
}]);

using var rsa = RSA.Create(2048);
var request = new CertificateRequest("CN=s3 interop test", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
var names = new SubjectAlternativeNameBuilder();
names.AddIpAddress(IPAddress.Loopback);
request.CertificateExtensions.Add(names.Build());
using X509Certificate2 made = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddHours(-1), DateTimeOffset.UtcNow.AddDays(2));
using X509Certificate2 certificate = X509CertificateLoader.LoadPkcs12(made.Export(X509ContentType.Pkcs12), null);
using var tls = new TlsSettings(certificate);

int failures = 0;
foreach (bool secure in new[] { false, true })
{
    await RunAsync(secure);
}

Console.WriteLine(failures == 0 ? "all passed" : $"{failures} failed");
return failures == 0 ? 0 : 1;

async Task RunAsync(bool secure)
{
    string mode = secure ? "https" : "http";
    await using S3Server server = S3Server.Start(new S3ServerSettings
    {
        Host = new TransferHost(new TransferHostSettings { Authenticator = users }),
        EndPoint = new IPEndPoint(IPAddress.Loopback, 0),
        Tls = secure ? tls : null,
        OnError = e => Console.WriteLine("server error: " + e.Message),
    });
    string endpoint = $"{mode}://127.0.0.1:{server.LocalEndPoint.Port}";
    var wire = new Wire(secure ? certificate : null);
    AmazonS3Client Client(string id, string key, Wire through) => new(new BasicAWSCredentials(id, key), new AmazonS3Config
    {
        ServiceURL = endpoint,
        ForcePathStyle = true,
        AuthenticationRegion = "us-east-1",
        MaxErrorRetry = 0,
        HttpClientFactory = new Factory(through),
    });

    using AmazonS3Client s3 = Client(keyId, secret, wire);
    string bucket = "sdk-" + mode;
    await CheckAsync("make and list bucket", async () =>
    {
        await s3.PutBucketAsync(bucket);
        return (await s3.ListBucketsAsync()).Buckets.Any(b => b.BucketName == bucket);
    });

    // What the server holds for an object, read from the storage itself.
    bool Exists(string key) => files.StatAsync(bucket + "/" + key).AsTask().GetAwaiter().GetResult() is not null;
    bool OnDisk(string key, byte[] expected) => files.HoldsAsync(bucket + "/" + key, expected).GetAwaiter().GetResult();

    async Task<byte[]> ReadAsync(GetObjectRequest get)
    {
        using GetObjectResponse response = await s3.GetObjectAsync(get);
        var buffer = new MemoryStream();
        await response.ResponseStream.CopyToAsync(buffer);
        return buffer.ToArray();
    }

    Task<byte[]> GetAsync(string key) => ReadAsync(new GetObjectRequest { BucketName = bucket, Key = key });

    Task<PutObjectResponse> PutAsync(AmazonS3Client client, string key, byte[] content) =>
        client.PutObjectAsync(new PutObjectRequest { BucketName = bucket, Key = key, InputStream = new MemoryStream(content) });

    byte[] small = RandomNumberGenerator.GetBytes(300_000);
    const string Name = "dir/a b+c%20d ünï ☃.bin";
    string etag = "";
    wire.Clear();
    await CheckAsync("put with the SDK's default checksum and signing", async () =>
    {
        PutObjectRequest put = new() { BucketName = bucket, Key = Name, InputStream = new MemoryStream(small), ContentType = "text/x-test" };
        put.Metadata.Add("note", "hello");
        etag = (await s3.PutObjectAsync(put)).ETag;
        return OnDisk(Name, small);
    });
    Console.WriteLine($"     sent: {wire.Last}");
    Console.WriteLine($"     client: {wire.Agent}");
    await CheckAsync("get", async () => (await GetAsync(Name)).AsSpan().SequenceEqual(small));
    // Local disk keeps neither a content type nor user metadata; the server says what it has.
    await CheckAsync(InteropTarget.IsLocal ? "head: length and entity tag; no type or metadata kept on local disk" : "head: length and entity tag", async () =>
    {
        GetObjectMetadataResponse head = await s3.GetObjectMetadataAsync(bucket, Name);
        if (!InteropTarget.IsLocal)
        {
            Console.WriteLine($"     head: type {head.Headers.ContentType}, {head.Metadata.Count} metadata entries");
            return head.ContentLength == small.Length && head.ETag == etag;
        }

        return head.ContentLength == small.Length && head.ETag == etag && head.Headers.ContentType == "binary/octet-stream" && head.Metadata.Count == 0;
    });
    await CheckAsync("ranged get", async () =>
        (await ReadAsync(new GetObjectRequest { BucketName = bucket, Key = Name, ByteRange = new ByteRange(1000, 1999) })).AsSpan().SequenceEqual(small.AsSpan(1000, 1000)));
    await CheckAsync("get if the entity tag matches", async () =>
        (await ReadAsync(new GetObjectRequest { BucketName = bucket, Key = Name, EtagToMatch = etag })).Length == small.Length);
    await RefusedAsync("get if it matches another tag", HttpStatusCode.PreconditionFailed, () =>
        ReadAsync(new GetObjectRequest { BucketName = bucket, Key = Name, EtagToMatch = "\"00000000000000000000000000000000\"" }));
    await RefusedAsync("get if it differs from its own tag", HttpStatusCode.NotModified, () =>
        ReadAsync(new GetObjectRequest { BucketName = bucket, Key = Name, EtagToNotMatch = etag }));
    await RefusedAsync("put only if absent, over an object", HttpStatusCode.PreconditionFailed, () =>
        s3.PutObjectAsync(new PutObjectRequest { BucketName = bucket, Key = Name, ContentBody = "other", IfNoneMatch = "*" }));
    await CheckAsync("the object is unchanged", () => Task.FromResult(OnDisk(Name, small)));
    await CheckAsync("copy", async () =>
    {
        await s3.CopyObjectAsync(bucket, Name, bucket, "copy.bin");
        return OnDisk("copy.bin", small);
    });
    await CheckAsync("delete", async () =>
    {
        await s3.DeleteObjectAsync(bucket, "copy.bin");
        return !Exists("copy.bin");
    });
    await CheckAsync("list 45 keys in pages of 7, then delete them in one request", async () =>
    {
        for (int i = 0; i < 45; i++)
        {
            await s3.PutObjectAsync(new PutObjectRequest { BucketName = bucket, Key = $"many/{i:D3}.txt", ContentBody = "number " + i });
        }

        var keys = new List<string>();
        var list = new ListObjectsV2Request { BucketName = bucket, Prefix = "many/", MaxKeys = 7 };
        int pages = 0;
        ListObjectsV2Response page;
        do
        {
            page = await s3.ListObjectsV2Async(list);
            keys.AddRange((page.S3Objects ?? []).Select(o => o.Key));
            list.ContinuationToken = page.NextContinuationToken;
            pages++;
        }
        while (page.IsTruncated == true);
        bool listed = pages == 7 && keys.SequenceEqual(Enumerable.Range(0, 45).Select(i => $"many/{i:D3}.txt"));
        await s3.DeleteObjectsAsync(new DeleteObjectsRequest { BucketName = bucket, Objects = [.. keys.Select(k => new KeyVersion { Key = k })] });
        return listed && !(await files.ListAsync(bucket)).Keys.Any(k => k.EndsWith(".txt", StringComparison.Ordinal))
            && ((await s3.ListObjectsV2Async(new ListObjectsV2Request { BucketName = bucket, Prefix = "many/" })).S3Objects?.Count ?? 0) == 0;
    });

    byte[] large = RandomNumberGenerator.GetBytes(40 << 20);
    string source = Path.Combine(work, "large");
    File.WriteAllBytes(source, large);
    wire.Clear();
    await CheckAsync("transfer utility: multipart upload of 40 MiB", async () =>
    {
        using var transfer = new TransferUtility(s3);
        await transfer.UploadAsync(source, bucket, "large.bin");
        return OnDisk("large.bin", large) && wire.Parts > 1;
    });
    Console.WriteLine($"     {wire.Parts} parts; last part sent: {wire.Last}");
    await CheckAsync("transfer utility: download", async () =>
    {
        using var transfer = new TransferUtility(s3);
        await transfer.DownloadAsync(source + ".down", bucket, "large.bin");
        return File.ReadAllBytes(source + ".down").AsSpan().SequenceEqual(large);
    });
    await CheckAsync("parts uploaded one by one and completed", async () =>
    {
        InitiateMultipartUploadResponse started = await s3.InitiateMultipartUploadAsync(bucket, "parts.bin");
        var complete = new CompleteMultipartUploadRequest { BucketName = bucket, Key = "parts.bin", UploadId = started.UploadId };
        byte[] whole = large[..((5 << 20) * 2 + 1234)];
        for (int i = 0, at = 0; at < whole.Length; i++, at += 5 << 20)
        {
            int length = Math.Min(5 << 20, whole.Length - at);
            complete.AddPartETags(await s3.UploadPartAsync(new UploadPartRequest
            {
                BucketName = bucket,
                Key = "parts.bin",
                UploadId = started.UploadId,
                PartNumber = i + 1,
                PartSize = length,
                InputStream = new MemoryStream(whole, at, length),
            }));
        }

        await s3.CompleteMultipartUploadAsync(complete);
        return OnDisk("parts.bin", whole) && (await GetAsync("parts.bin")).AsSpan().SequenceEqual(whole);
    });

    // A multipart upload over a longer object, cut in the middle of its second part and then aborted.
    byte[] old = RandomNumberGenerator.GetBytes(24 << 20);
    await CheckAsync("an object of 24 MiB to be replaced", async () =>
    {
        await PutAsync(s3, "keep.bin", old);
        return OnDisk("keep.bin", old);
    });
    string upload = "";
    var finished = new CompleteMultipartUploadRequest { BucketName = bucket, Key = "keep.bin" };
    await CheckAsync("first part of its replacement", async () =>
    {
        upload = (await s3.InitiateMultipartUploadAsync(bucket, "keep.bin")).UploadId;
        finished.UploadId = upload;
        finished.AddPartETags(await s3.UploadPartAsync(new UploadPartRequest
        {
            BucketName = bucket,
            Key = "keep.bin",
            UploadId = upload,
            PartNumber = 1,
            PartSize = 8 << 20,
            InputStream = new MemoryStream(large, 0, 8 << 20),
        }));
        return true;
    });
    using (var cut = new CancellationTokenSource())
    {
        try
        {
            await s3.UploadPartAsync(
                new UploadPartRequest
                {
                    BucketName = bucket,
                    Key = "keep.bin",
                    UploadId = upload,
                    PartNumber = 2,
                    PartSize = 8 << 20,
                    InputStream = new Cut(large, 8 << 20, 8 << 20, 3 << 20, cut),
                },
                cut.Token);
            Check("second part cut midway", false, "it went through");
        }
        catch (Exception e)
        {
            Check("second part cut midway", cut.IsCancellationRequested, e.GetType().Name);
        }
    }

    await CheckAsync("after the cut the old object is whole", async () => OnDisk("keep.bin", old) && (await GetAsync("keep.bin")).AsSpan().SequenceEqual(old));
    await CheckAsync("abort; the old object is still whole", async () =>
    {
        await s3.AbortMultipartUploadAsync(bucket, "keep.bin", upload);
        return OnDisk("keep.bin", old) && (await GetAsync("keep.bin")).AsSpan().SequenceEqual(old);
    });
    await RefusedAsync("complete after abort", HttpStatusCode.NotFound, () => s3.CompleteMultipartUploadAsync(finished));
    await CheckAsync("and the old object is still whole", () => Task.FromResult(OnDisk("keep.bin", old)));

    await CheckAsync("presigned put and get with a plain HTTP client", async () =>
    {
        using var plain = new HttpClient(new Wire(secure ? certificate : null));
        string put = Presigned("signed.bin", HttpVerb.PUT, 300);
        using HttpResponseMessage sent = await plain.PutAsync(new Uri(put), new ByteArrayContent(small));
        byte[] got = await plain.GetByteArrayAsync(new Uri(Presigned("signed.bin", HttpVerb.GET, 300)));
        return sent.IsSuccessStatusCode && OnDisk("signed.bin", small) && got.AsSpan().SequenceEqual(small);
    });
    using (var plain = new HttpClient(new Wire(secure ? certificate : null)))
    {
        string expiring = Presigned("signed.bin", HttpVerb.PUT, 2);
        string tampered = Presigned("signed.bin", HttpVerb.PUT, 300).Replace("/signed.bin?", "/signed.bin.other?", StringComparison.Ordinal);
        await Task.Delay(4000);
        foreach ((string what, string url) in new[] { ("expired presigned put", expiring), ("presigned put moved to another key", tampered) })
        {
            using HttpResponseMessage response = await plain.PutAsync(new Uri(url), new ByteArrayContent(old[..1000]));
            string body = await response.Content.ReadAsStringAsync();
            Check($"refused: {what}", response.StatusCode == HttpStatusCode.Forbidden && OnDisk("signed.bin", small) && !Exists("signed.bin.other"),
                $"{(int)response.StatusCode} {Between(body, "<Code>", "</Code>")}: {Between(body, "<Message>", "</Message>")}");
        }
    }

    using (AmazonS3Client wrong = Client(keyId, new string('0', 40), new Wire(secure ? certificate : null)))
    {
        await RefusedAsync("wrong secret key", HttpStatusCode.Forbidden, () => PutAsync(wrong, "keep.bin", small));
    }

    using (AmazonS3Client changed = Client(keyId, secret, new Wire(secure ? certificate : null) { TamperHeader = true }))
    {
        await RefusedAsync("signed metadata changed on the way", HttpStatusCode.Forbidden, () =>
        {
            var put = new PutObjectRequest { BucketName = bucket, Key = "keep.bin", InputStream = new MemoryStream(small) };
            put.Metadata.Add("note", "hello");
            return changed.PutObjectAsync(put);
        });
    }

    using (AmazonS3Client changed = Client(keyId, secret, new Wire(secure ? certificate : null) { TamperBody = true }))
    {
        await RefusedAsync("body changed on the way", null, () => PutAsync(changed, "keep.bin", small));
    }

    await CheckAsync("after the refusals the old object is still whole", () => Task.FromResult(OnDisk("keep.bin", old)));

    string Presigned(string key, HttpVerb verb, int seconds) => s3.GetPreSignedURL(new GetPreSignedUrlRequest
    {
        BucketName = bucket,
        Key = key,
        Verb = verb,
        Expires = DateTime.UtcNow.AddSeconds(seconds),
        Protocol = secure ? Protocol.HTTPS : Protocol.HTTP,
    });

    void Check(string what, bool passed, string detail = "")
    {
        failures += passed ? 0 : 1;
        Console.WriteLine($"{(passed ? "ok  " : "FAIL")} {mode} {what}{(detail.Length == 0 ? "" : " (" + detail + ")")}");
    }

    async Task CheckAsync(string what, Func<Task<bool>> check)
    {
        try
        {
            Check(what, await check());
        }
        catch (Exception e)
        {
            Check(what, false, $"{e.GetType().Name}: {e.Message}");
        }
    }

    async Task RefusedAsync<T>(string what, HttpStatusCode? status, Func<Task<T>> attempt)
    {
        try
        {
            await attempt();
            Check("refused: " + what, false, "it succeeded");
        }
        catch (AmazonS3Exception e)
        {
            bool expected = status is null ? (int)e.StatusCode is >= 400 and < 500 : e.StatusCode == status;
            Check("refused: " + what, expected, $"{(int)e.StatusCode} {e.ErrorCode}");
        }
        catch (Exception e)
        {
            Check("refused: " + what, false, $"{e.GetType().Name}: {e.Message}");
        }
    }
}

static string Between(string text, string from, string to)
{
    int start = text.IndexOf(from, StringComparison.Ordinal);
    int end = start < 0 ? -1 : text.IndexOf(to, start, StringComparison.Ordinal);
    return end < 0 ? "" : text[(start + from.Length)..end];
}

// What the SDK puts on the wire is noted here, and, for the refusals, changed after it has been signed.
internal sealed class Wire : DelegatingHandler
{
    private int _parts;

    public Wire(X509Certificate2? pinned)
        : base(new SocketsHttpHandler { AllowAutoRedirect = false, UseCookies = false })
    {
        if (pinned is not null)
        {
            ((SocketsHttpHandler)InnerHandler!).SslOptions.RemoteCertificateValidationCallback =
                (_, certificate, _, _) => certificate is not null && certificate.GetRawCertData().AsSpan().SequenceEqual(pinned.RawData);
        }
    }

    public bool TamperHeader { get; init; }

    public bool TamperBody { get; init; }

    public string Last { get; private set; } = "";

    public string Agent { get; private set; } = "";

    public int Parts => _parts;

    public void Clear()
    {
        _parts = 0;
        Last = "";
    }

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        if (request.Method == HttpMethod.Put)
        {
            string Header(string name) =>
                request.Headers.TryGetValues(name, out var values) || (request.Content?.Headers.TryGetValues(name, out values) ?? false)
                    ? string.Join(",", values!)
                    : "-";
            Last = $"x-amz-content-sha256={Cut64(Header("x-amz-content-sha256"))} x-amz-trailer={Header("x-amz-trailer")} content-encoding={Header("content-encoding")} checksum-algorithm={Header("x-amz-sdk-checksum-algorithm")}";
            Agent = Header("User-Agent");
            if (request.RequestUri!.Query.Contains("partNumber", StringComparison.Ordinal))
            {
                Interlocked.Increment(ref _parts);
            }

            if (TamperHeader && request.Headers.Remove("x-amz-meta-note"))
            {
                request.Headers.TryAddWithoutValidation("x-amz-meta-note", "altered");
            }

            if (TamperBody && request.Content is { } content)
            {
                byte[] body = await content.ReadAsByteArrayAsync(cancellationToken);
                body[body.Length / 2] ^= 1;
                var altered = new ByteArrayContent(body);
                foreach (var header in content.Headers)
                {
                    altered.Headers.TryAddWithoutValidation(header.Key, header.Value);
                }

                request.Content = altered;
            }
        }

        return await base.SendAsync(request, cancellationToken);
    }

    // A signature is not worth printing; the names of the signing modes are short.
    private static string Cut64(string value) => value.Length == 64 && value.All(char.IsAsciiHexDigit) ? "<payload hash>" : value;
}

internal sealed class Factory(Wire wire) : Amazon.Runtime.HttpClientFactory
{
    public override HttpClient CreateHttpClient(IClientConfig clientConfig) => new(wire, disposeHandler: false);

    public override bool UseSDKHttpClientCaching(IClientConfig clientConfig) => false;

    public override bool DisposeHttpClientsAfterUse(IClientConfig clientConfig) => false;
}

// Hands out part of a buffer and, after <cutAt> bytes, cancels the request that is reading it.
internal sealed class Cut(byte[] data, int offset, int length, int cutAt, CancellationTokenSource cancel) : MemoryStream(data, offset, length, writable: false)
{
    public override int Read(byte[] buffer, int offset, int count)
    {
        Stop();
        return base.Read(buffer, offset, Math.Min(count, 65536));
    }

    public override int Read(Span<byte> buffer)
    {
        Stop();
        return base.Read(buffer[..Math.Min(buffer.Length, 65536)]);
    }

    public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) => new(Read(buffer.Span));

    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) => Task.FromResult(Read(buffer, offset, count));

    private void Stop()
    {
        if (Position >= cutAt)
        {
            cancel.Cancel();
            cancel.Token.ThrowIfCancellationRequested();
        }
    }
}
