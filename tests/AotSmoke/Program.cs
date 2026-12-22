using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Linq;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Events;
using RecursiveAI.OneFileTransfer.Http;
using RecursiveAI.OneFileTransfer.Sessions;
using RecursiveAI.OneFileTransfer.Stores;
using RecursiveAI.OneFileTransfer.Tls;
using RecursiveAI.OneFileTransfer.Users;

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

byte[] content = Encoding.UTF8.GetBytes(new string('a', 200_000));
using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
var request = new CertificateRequest("CN=smoke test", key, HashAlgorithmName.SHA256);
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
    await stream.AuthenticateAsClientAsync("smoke test");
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
    await stream.AuthenticateAsClientAsync("smoke test");
    string login = Convert.ToBase64String("alice:smoke-test"u8);
    await stream.WriteAsync(Encoding.ASCII.GetBytes(
        $"POST /echo HTTP/1.1\r\nHost: localhost\r\nAuthorization: Basic {login}\r\nContent-Length: 4\r\nConnection: close\r\n\r\nping"));
    using var reply = new StreamReader(stream, Encoding.Latin1);
    Require((await reply.ReadToEndAsync()).EndsWith("4\r\nping\r\n0\r\n\r\n", StringComparison.Ordinal), "http");
}

Require(uploaded.SequenceEqual(["/in/data.bin", "/parts"]), "events");
Require(audited > 0, "audit");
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
