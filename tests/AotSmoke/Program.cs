using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Linq;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.As2;
using RecursiveAI.OneFileTransfer.Events;
using RecursiveAI.OneFileTransfer.Http;
using RecursiveAI.OneFileTransfer.S3;
using RecursiveAI.OneFileTransfer.Sessions;
using RecursiveAI.OneFileTransfer.Stores;
using RecursiveAI.OneFileTransfer.Tls;
using RecursiveAI.OneFileTransfer.Users;
using RecursiveAI.OneFileTransfer.WebDav;

// Run after a Native AOT publish: a server side and a client side exchange a file over TLS on loopback, the server writing
// through a session.
var uploaded = new List<string>();
int audited = 0;
var storage = Storage.Memory();
var host = new TransferHost(new TransferHostSettings
{
    Authenticator = CallbackAuthenticator.Passwords((name, password) =>
        SecretComparer.FixedTimeEquals(password, "smoke-test") ? new User(name, storage) { QuotaBytes = 1 << 20 } : null),
    Audit = _ => audited++,
    Events = new TransferEvents
    {
        PreCommit = (upload, _) => new(upload.Length > 0),
        OnUpload = (upload, _) =>
        {
            uploaded.Add(upload.Path.Value);
            return default;
        },
    },
});

// Users from JSON, which is read with generated serialization code.
var configured = StaticUserProvider.FromJson(
    Encoding.UTF8.GetBytes($$"""{ "users": [ { "name": "bob", "passwordHash": "{{PasswordHash.Create("smoke-test", iterations: 1000)}}" } ] }"""),
    new Dictionary<string, Storage> { ["default"] = storage });
Require(await configured.AuthenticateAsync(new PasswordCredential("bob", "smoke-test"), Connection(), default) is not null, "configured user");

// A public key and a certificate name, which take an ASN.1 reader and a chain build.
byte[] publicKey = Convert.FromBase64String("AAAAC3NzaC1lZDI1NTE5AAAAIFqJa5BvNjKprSGWVDlzOjT976ie/f9QnOOBwcErvTGj");
var keyed = new StaticUserProvider(
[
    new StaticUser("carol", storage) { AuthorizedKeys = ["restrict ssh-ed25519 " + Convert.ToBase64String(publicKey)] },
]);
Require(await keyed.AuthenticateAsync(new PublicKeyCredential("carol", "ssh-ed25519", publicKey), Connection(), default) is not null, "public key");
using (var authorityKey = ECDsa.Create(ECCurve.NamedCurves.nistP256))
using (var clientKey = ECDsa.Create(ECCurve.NamedCurves.nistP256))
{
    var authorityRequest = new CertificateRequest("CN=smoke CA", authorityKey, HashAlgorithmName.SHA256);
    authorityRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
    using X509Certificate2 root = authorityRequest.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
    var clientRequest = new CertificateRequest("CN=dave", clientKey, HashAlgorithmName.SHA256);
    clientRequest.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.2")], false));
    var names = new SubjectAlternativeNameBuilder();
    names.AddEmailAddress("dave@example.com");
    clientRequest.CertificateExtensions.Add(names.Build());
    using X509Certificate2 client = clientRequest.Create(root, DateTimeOffset.UtcNow.AddHours(-1), DateTimeOffset.UtcNow.AddHours(1), [1, 2, 3]);
    var certified = new StaticUserProvider(
    [
        new StaticUser("dave", storage)
        {
            Certificates = [CertificateMatch.EmailAddress(new ClientCertificateAuthority([root]), "dave@example.com")],
        },
    ]);
    Require(await certified.AuthenticateAsync(new ClientCertificateCredential(client), Connection(), default) is not null, "certificate");
}

byte[] content = Encoding.UTF8.GetBytes(new string('a', 200_000));
using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
var request = new CertificateRequest("CN=smoke.invalid", key, HashAlgorithmName.SHA256);
using X509Certificate2 certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddHours(1));
using TlsSettings tls = TlsSettings.FromPem(certificate.ExportCertificatePem(), key.ExportPkcs8PrivateKeyPem());

using var listener = new TcpListener(IPAddress.Loopback, 0);
listener.Start();
Task server = ServeAsync();
using (var client = new TcpClient())
{
    await client.ConnectAsync((IPEndPoint)listener.LocalEndpoint);
    string expected = tls.Certificate.Thumbprint;
    await using var stream = new SslStream(client.GetStream(), false, (_, presented, _, _) => presented!.GetCertHashString() == expected);
    await stream.AuthenticateAsClientAsync("smoke.invalid");
    await stream.WriteAsync(content);
    await stream.ShutdownAsync();
    await server;
}

await using (TransferSession session = await host.LoginAsync(new PasswordCredential("alice", "smoke-test"), Connection()))
{
    VirtualPath file = session.Resolve(VirtualPath.Root, "in/data.bin");
    var copy = new MemoryStream();
    await using (FileDownload download = await session.OpenDownloadAsync(file))
    {
        await using Stream source = await download.OpenReadAsync();
        await source.CopyToAsync(copy);
        await download.CompleteAsync();
    }

    Require(copy.ToArray().AsSpan().SequenceEqual(content), "round trip");

    string id = await session.CreateMultipartUploadAsync(session.ResolveName("parts"));
    UploadPart part = await session.UploadPartAsync(session.ResolveName("parts"), id, 1, new MemoryStream(content));
    await session.CompleteMultipartUploadAsync(session.ResolveName("parts"), id, [part]);
    await session.RenameAsync(file, session.ResolveName("moved"));
    await session.DeleteDirectoryAsync(session.ResolveName("in"));
    Require((await session.GetSpaceAsync()).UsedBytes == 2 * content.Length, "usage");

    try
    {
        session.Resolve(VirtualPath.Root, "../escape");
        Require(false, "escape");
    }
    catch (PermissionDeniedException)
    {
    }
}

// Local disk: paged listing and a multipart upload.
string directory = Directory.CreateTempSubdirectory("onefiletransfer-smoke-").FullName;
try
{
    StorageLocation local = Storage.Local(directory).Resolve("alice");
    var disk = (LocalFileStore)local.Store;
    VirtualPath joined = local.Root.Append("joined");
    string upload = await disk.CreateMultipartUploadAsync(joined, new FileWriteOptions { Overwrite = false });
    UploadPart second = await disk.UploadPartAsync(joined, upload, 2, new MemoryStream(content));
    UploadPart first = await disk.UploadPartAsync(joined, upload, 1, new MemoryStream(content));
    await using (IFileUpload assembled = await disk.AssembleAsync(joined, upload, [first, second]))
    {
        Require((await assembled.CommitAsync()).Length == 2 * content.Length, "local multipart");
    }

    await disk.CopyFileAsync(joined, local.Root.Append("copy"), overwrite: false);
    ListPage page = await disk.ListAsync(local.Root, new ListRequest { PageSize = 1 });
    ListPage rest = await disk.ListAsync(local.Root, new ListRequest { ContinuationToken = page.ContinuationToken });
    Require(page.Entries.Concat(rest.Entries).Select(e => e.Name).SequenceEqual(["copy", "joined"]), "local listing");
}
finally
{
    Directory.Delete(directory, recursive: true);
}

var store = new MemoryFileStore();
await store.UploadAsync(VirtualPath.Parse("client-side"), new MemoryStream(content), content.Length);

// The HTTP server over TLS with Basic authentication.
var basic = new HttpBasicAuthentication(host);
await using (HttpServer http = HttpServer.Listen(new HttpServerSettings
{
    Host = host,
    Tls = tls,
    EndPoint = new IPEndPoint(IPAddress.Loopback, 0),
    Handler = async exchange =>
    {
        if (await basic.AuthenticateAsync(exchange, "smoke") is { } session)
        {
            await using (session)
            {
                await exchange.RequestBody.CopyToAsync(exchange.ResponseBody);
            }
        }
    },
}))
{
    using var client = new TcpClient();
    await client.ConnectAsync(http.LocalEndPoint);
    await using var stream = new SslStream(
        client.GetStream(), false, (_, presented, _, _) => presented!.GetCertHashString() == tls.Certificate.Thumbprint);
    await stream.AuthenticateAsClientAsync("smoke.invalid");
    string login = Convert.ToBase64String("alice:smoke-test"u8);
    await stream.WriteAsync(Encoding.ASCII.GetBytes(
        $"POST /echo HTTP/1.1\r\nHost: localhost\r\nAuthorization: Basic {login}\r\nContent-Length: 4\r\nConnection: close\r\n\r\nping"));
    using var reply = new StreamReader(stream, Encoding.Latin1);
    Require((await reply.ReadToEndAsync()).EndsWith("4\r\nping\r\n0\r\n\r\n", StringComparison.Ordinal), "http");
}

// AS2: a signed, encrypted and compressed message from a partner and its signed receipt.
using var rsa = RSA.Create(2048);
using X509Certificate2 as2Certificate = new CertificateRequest("CN=smoke partner", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
    .CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddHours(1));
var identity = new As2Identity { Name = "smoke", Keys = [new As2KeyPair(as2Certificate)] };
var partner = new As2Partner { Name = "smoke", SigningCertificates = [as2Certificate], Compression = As2Compression.BeforeSigning };
using (As2OutgoingMessage sent = await As2MessageBuilder.BuildAsync(identity, partner, [new As2Attachment { Content = new MemoryStream(content) }]))
using (As2IncomingMessage received = await As2MessageReader.ReadAsync(identity, _ => partner, sent.Headers, sent.Content))
using (As2OutgoingMessage receipt = await received.CreateReceiptAsync())
{
    MessageDispositionNotification mdn = await MessageDispositionNotification.ReadAsync(identity, partner, sent.Sent!, receipt.Headers, receipt.Content);
    Require(received.IsAccepted && mdn.IsDelivered && mdn.IsSigned, "as2");
}

Require(uploaded.SequenceEqual(["/in/data.bin", "/parts"]), "events");
Require(audited > 0, "audit");
Require(await SftpSmoke.RunAsync(), "sftp round trip");
#if SFTP_SSH
Require(await SftpSshSmoke.RunAsync(), "sftp over ssh round trip");
#endif
Require(await As2Smoke.RunAsync(), "as2 round trip");

// WebDAV over TLS: a lock, an upload under it, a client-set property, a listing and a download.
await using (WebDavServer dav = WebDavServer.Start(new WebDavServerSettings { Host = host, Tls = tls, EndPoint = new IPEndPoint(IPAddress.Loopback, 0) }))
{
    using var client = new HttpClient(new SocketsHttpHandler
    {
        UseProxy = false,
        SslOptions = { RemoteCertificateValidationCallback = (_, presented, _, _) => presented?.GetCertHashString() == tls.Certificate.Thumbprint },
    });
    client.DefaultRequestHeaders.Authorization = new("Basic", Convert.ToBase64String("alice:smoke-test"u8));
    client.BaseAddress = new Uri($"https://localhost:{dav.LocalEndPoint.Port}");
    async Task<(int Status, string Body, HttpResponseMessage Reply)> Dav(string method, string path, string? body = null, string? condition = null)
    {
        using var message = new HttpRequestMessage(new HttpMethod(method), path) { Content = body is null ? null : new StringContent(body) };
        message.Headers.Add("Depth", "0");
        if (condition is not null)
        {
            message.Headers.TryAddWithoutValidation("If", condition);
        }

        HttpResponseMessage response = await client.SendAsync(message);
        return ((int)response.StatusCode, await response.Content.ReadAsStringAsync(), response);
    }

    var locked = await Dav("LOCK", "/dav.txt", "<lockinfo xmlns='DAV:'><lockscope><exclusive/></lockscope><locktype><write/></locktype><owner>smoke</owner></lockinfo>");
    string token = locked.Reply.Headers.GetValues("Lock-Token").Single();
    Require(locked.Status == 201 && locked.Body.Contains("smoke"), "webdav lock");
    Require((await Dav("PUT", "/dav.txt", "no token")).Status == 423, "webdav locked");
    Require((await Dav("PUT", "/dav.txt", "over dav", $"({token})")).Status == 201, "webdav put");
    var patched = await Dav("PROPPATCH", "/dav.txt", "<propertyupdate xmlns='DAV:'><set><prop><mark xmlns='x:'>kept</mark></prop></set></propertyupdate>", $"({token})");
    Require(patched.Status == 207 && patched.Body.Contains("200 OK"), "webdav proppatch");
    var found = await Dav("PROPFIND", "/dav.txt");
    Require(found.Status == 207 && found.Body.Contains(">kept<") && found.Body.Contains("activelock"), "webdav propfind");
    Require((await Dav("GET", "/dav.txt")).Body == "over dav", "webdav get");

    // The WebDAV client against the same server: a directory, both directions through storage, a lock and a listing.
    await using WebDavClient davClient = await WebDavClient.ConnectAsync(new WebDavClientSettings
    {
        Url = new Uri($"https://localhost:{dav.LocalEndPoint.Port}/"),
        UserName = "alice",
        Password = "smoke-test",
        AcceptAnyCertificate = true, // the certificate above names no host
    });
    await davClient.CreateDirectoryAsync("client");
    await davClient.UploadAsync(new MemoryStream([1, 2, 3]), "client/a b");
    var local = Storage.Memory().Resolve("smoke");
    await davClient.DownloadAsync("client/a b", local, "copy");
    WebDavLock davLock = await davClient.LockAsync("client");
    await davClient.UploadAsync(local, "copy", "client/again");
    await davClient.UnlockAsync(davLock);
    var fetched = new MemoryStream();
    await davClient.DownloadAsync("client/again", fetched);
    Require(fetched.ToArray() is [1, 2, 3] && (await davClient.ListAsync("client")).Count == 2, "webdav client");
}

// The S3 server, driven over loopback by the library's own client: single and multipart uploads, listing and download.
var s3ServerStore = new MemoryFileStore();
await s3ServerStore.CreateDirectoryAsync(VirtualPath.Parse("erin"));
await s3ServerStore.CreateDirectoryAsync(VirtualPath.Parse("erin/smoke"));
var keyUsers = new StaticUserProvider(
[
    new StaticUser("erin", Storage.Custom(s3ServerStore)) { AccessKeys = [new AccessKeyConfiguration { AccessKeyId = "SMOKEKEY", SecretAccessKey = "smoke-test-secret" }] },
]);
await using (S3Server s3Server = S3Server.Listen(0, tls: null, keyUsers, address: IPAddress.Loopback))
{
    var client = new S3Client(new S3ClientSettings
    {
        Endpoint = new Uri($"http://127.0.0.1:{s3Server.LocalEndPoint.Port}"),
        AllowInsecureHttp = true,
        Addressing = S3AddressingStyle.Path,
        Credentials = AwsCredentialProviders.Static("SMOKEKEY", "smoke-test-secret"),
        Region = "us-east-1",
    });
    await client.PutObjectAsync("smoke", "a b", new byte[] { 1, 2, 3 });
    string upload = await client.CreateMultipartUploadAsync("smoke", "parts");
    UploadPart part = await client.UploadPartAsync("smoke", "parts", upload, 1, new byte[] { 4, 5 });
    await client.CompleteMultipartUploadAsync("smoke", "parts", upload, [part]);
    Require((await client.ListObjectsAsync("smoke")).Items.Select(static i => i.Key).SequenceEqual(["a b", "parts"]), "s3 server listing");
    await using Stream body = await client.GetObjectAsync("smoke", "a b");
    var received = new MemoryStream();
    await body.CopyToAsync(received);
    Require(received.ToArray().SequenceEqual(new byte[] { 1, 2, 3 }), "s3 server round trip");
}
Require(await FtpSmoke.RunAsync(), "ftp round trip");

// The S3 client: signing and reading a listing, answered without a network.
var s3 = new S3Client(new S3ClientSettings
{
    Credentials = AwsCredentialProviders.Static("test-access-key", "test-secret-key"),
    Region = "us-east-1",
    HttpHandler = new CannedListing(),
});
Require((await s3.ListObjectsAsync("bucket")).Items.Single().Key == "a b", "s3 listing");
Require((await s3.PresignAsync(HttpMethod.Get, "bucket", "a b", TimeSpan.FromMinutes(1))).Query.Contains("X-Amz-Signature="), "s3 presign");

// Azure Blob: shared key signing, a shared access signature and an XML listing.
var azure = new AzureBlobClient(new AzureBlobClientSettings
{
    ConnectionString = "UseDevelopmentStorage=true",
    HttpHandler = new Canned("<EnumerationResults><Blobs><Blob><Name>a b</Name><Properties><Content-Length>1</Content-Length></Properties></Blob></Blobs></EnumerationResults>"),
});
Require((await azure.ListBlobsAsync("container")).Items.Single().Key == "a b", "azure listing");
Require((await azure.CreateSasUriAsync("container", "a b", "r", TimeSpan.FromMinutes(1))).Query.Contains("sig="), "azure sas");

// Cloud Storage: a service account key signing a token request and a URL, and JSON both ways.
using var serviceKey = RSA.Create(2048);
string serviceAccount = $$"""
    {"type":"service_account","client_email":"test@test.example","private_key":"{{serviceKey.ExportPkcs8PrivateKeyPem().Replace("\n", "\\n")}}"}
    """;
var google = GoogleCredentialProviders.FromJson(serviceAccount, new GoogleCredentialChainSettings
{
    HttpHandler = new Canned("""{"access_token":"test-token","expires_in":3600}"""),
});
Require((await google.GetTokenAsync()).Expiration is not null, "google token");
var gcs = new GcsClient(new GcsClientSettings
{
    Credentials = google,
    HttpHandler = new Canned("""{"name":"a b","size":"1","generation":"2","items":[{"name":"a b","size":"1","generation":"2"}]}"""),
});
Require((await gcs.ListObjectsAsync("bucket")).Items.Single().Key == "a b", "gcs listing");
Require((await gcs.PutObjectAsync("bucket", "a b", new byte[] { 1 }, new GcsPutOptions { Metadata = new Dictionary<string, string> { ["k"] = "v" } })).Generation == 2, "gcs insert");
Require((await gcs.SignUrlAsync(HttpMethod.Get, "bucket", "a b", TimeSpan.FromMinutes(1))).Query.Contains("X-Goog-Signature="), "gcs signed url");
Require(await AspNetCoreSmoke.RunAsync(), "asp.net core round trip");
Console.WriteLine("ok");
return 0;

async Task ServeAsync()
{
    using TcpClient accepted = await listener.AcceptTcpClientAsync();
    await using var stream = new SslStream(accepted.GetStream());
    await stream.AuthenticateAsServerAsync(tls.CreateServerOptions());
    using IDisposable connection = host.OpenConnection(Connection());
    await using TransferSession session = await host.LoginAsync(new PasswordCredential("alice", "smoke-test"), Connection());
    await session.CreateDirectoryAsync(session.ResolveName("in"));
    await using FileUpload upload = await session.OpenUploadAsync(
        session.Resolve(VirtualPath.Root, "in/data.bin"),
        new UploadOptions { ExpectedLength = content.Length });
    await upload.CopyFromAsync(stream);
    await upload.CompleteAsync();
}

static TransferConnection Connection() => new("smoke", new IPEndPoint(IPAddress.Loopback, 1), isEncrypted: true);

static void Require(bool condition, string what)
{
    if (!condition)
    {
        throw new InvalidOperationException("smoke check failed: " + what);
    }
}

internal sealed class CannedListing : HttpMessageHandler
{
    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
        Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent(
                "<ListBucketResult><IsTruncated>false</IsTruncated><EncodingType>url</EncodingType>"
                + "<Contents><Key>a+b</Key><Size>1</Size></Contents></ListBucketResult>"),
        });
}

internal sealed class Canned(string body) : HttpMessageHandler
{
    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
        Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(body) });
}
