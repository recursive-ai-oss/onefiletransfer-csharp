using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using OneFileTransfer.Tests.As2;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.As2;
using RecursiveAI.OneFileTransfer.Auditing;
using RecursiveAI.OneFileTransfer.Http;
using RecursiveAI.OneFileTransfer.Limits;
using RecursiveAI.OneFileTransfer.Sessions;
using RecursiveAI.OneFileTransfer.Tls;
using RecursiveAI.OneFileTransfer.Users;
using RecursiveAI.OneFileTransfer.WebDav;

namespace OneFileTransfer.Tests;

/// <summary>
/// A user who has as many sessions as allowed is told to try again, never that a file is too large or a password wrong. The
/// limit is reached by holding the one session allowed, so nothing here depends on timing.
/// </summary>
public sealed class SessionLimitTests
{
    // One failed login would start a back-off, which the successful request at the end of each test would meet.
    private static TransferLimits OneSession => new() { MaxSessionsPerUser = 1, MaxLoginFailuresPerAddress = 1 };

    private static TransferConnection Connection() => new("test", new IPEndPoint(IPAddress.Loopback, 1), false);

    private static void AssertAudited(AuditLog audit, int refusals)
    {
        AuditEvent[] denied = [.. audit.Where(a => a.Outcome == AuditOutcome.Denied)];
        Assert.Equal(refusals, denied.Length);
        Assert.All(denied, a => Assert.Equal("too many sessions", a.Detail));
    }

    [Fact]
    public async Task S3SaysSlowDown()
    {
        await using S3Rig rig = await new S3Rig(OneSession).WithBucketsAsync();
        TransferSession held;
        using (AccessKeyLogin login = await rig.Host.BeginAccessKeyLoginAsync("TEST-alice", Connection()))
        {
            held = await login.AcceptAsync();
        }

        for (int i = 0; i < 3; i++)
        {
            S3Reply reply = await rig.SendAsync("alice", "PUT", "/bkt/k", "content");
            Assert.Equal((503, "SlowDown"), (reply.Status, reply.Code));
            Assert.Equal("1", reply.Headers["Retry-After"]);
        }

        AssertAudited(rig.Audit, 3);
        await held.DisposeAsync();
        Assert.Equal(200, (await rig.SendAsync("alice", "PUT", "/bkt/k", "content")).Status);
    }

    [Fact]
    public async Task S3SaysSlowDownForTooManyPendingUploads()
    {
        await using S3Rig rig = await new S3Rig(new() { MaxPendingUploadsPerUser = 1 }).WithBucketsAsync();
        Assert.Equal(200, (await rig.SendAsync("alice", "POST", "/bkt/one?uploads")).Status);

        S3Reply reply = await rig.SendAsync("alice", "POST", "/bkt/two?uploads");

        Assert.Equal((503, "SlowDown"), (reply.Status, reply.Code));
        Assert.Equal("1", reply.Headers["Retry-After"]);
    }

    [Fact]
    public async Task WebDavWithAPasswordSays503()
    {
        await using var rig = new WebDavRig(limits: OneSession);
        TransferSession held = await LoginAsync(rig.Server.Host, "alice");

        WebDavRig.Reply reply = await rig.Send("PUT", "/k", "content");

        Assert.Equal(503, reply.Status);
        Assert.Equal("1", reply.Headers["Retry-After"]);
        AssertAudited(rig.Audit, 1);
        await held.DisposeAsync();
        Assert.Equal(201, (await rig.Send("PUT", "/k", "content")).Status);
    }

    [Fact]
    public async Task WebDavWithAClientCertificateSays503()
    {
        using X509Certificate2 server = HttpRig.SelfSigned("server");
        using X509Certificate2 made = HttpRig.SelfSigned("alice");

        // A client signs with its own key, and Windows cannot sign with one that only exists in memory.
        using X509Certificate2 client = X509CertificateLoader.LoadPkcs12(made.Export(X509ContentType.Pkcs12), null);
        using var tls = new TlsSettings(server)
        {
            ClientCertificates = ClientCertificateMode.Request,
            ClientCertificateValidator = (_, presented, _, _) => presented!.GetCertHashString() == client.Thumbprint,
        };
        Storage storage = Storage.Memory();
        var audit = new AuditLog();
        var host = new TransferHost(new TransferHostSettings
        {
            Authenticator = new CallbackAuthenticator((_, _, _) => new(new User("alice", storage))),
            Limits = OneSession,
            Audit = audit.Add,
        });
        await using WebDavServer dav = WebDavServer.Start(new WebDavServerSettings { Host = host, Tls = tls, EndPoint = new IPEndPoint(IPAddress.Loopback, 0) });
        using var handler = new SocketsHttpHandler
        {
            UseProxy = false,
            SslOptions = new SslClientAuthenticationOptions
            {
                ClientCertificates = [client],
                LocalCertificateSelectionCallback = (_, _, _, _, _) => client,
                RemoteCertificateValidationCallback = (_, presented, _, _) => presented!.GetCertHashString() == server.Thumbprint,
            },
        };
        using var http = new HttpClient(handler);
        async Task<HttpResponseMessage> PropFindAsync()
        {
            using var request = new HttpRequestMessage(new HttpMethod("PROPFIND"), $"https://127.0.0.1:{dav.LocalEndPoint.Port}/");
            request.Headers.Add("Depth", "0");
            return await http.SendAsync(request);
        }

        TransferSession held = await LoginAsync(host, "alice");
        using (HttpResponseMessage reply = await PropFindAsync())
        {
            Assert.Equal(HttpStatusCode.ServiceUnavailable, reply.StatusCode);
            Assert.Equal(TimeSpan.FromSeconds(1), reply.Headers.RetryAfter?.Delta);
        }

        AssertAudited(audit, 1);
        await held.DisposeAsync();
        using (HttpResponseMessage reply = await PropFindAsync())
        {
            Assert.Equal(HttpStatusCode.MultiStatus, reply.StatusCode);
        }
    }

    [Fact]
    public async Task As2SaysToSendTheMessageAgain()
    {
        await using As2Bob bob = As2Bob.Start(limits: OneSession);
        using As2OutgoingMessage message = await As2Exchange.Build(As2TestPartners.BobPartner);
        TransferSession held = await bob.Host.LoginAsync(new PartnerCredential(As2TestPartners.Alice), Connection());

        (int status, As2Headers headers, _) = await As2Raw.PostAsync(bob.Url, message);

        Assert.Equal(503, status);
        Assert.Equal("5", headers["Retry-After"]);
        AssertAudited(bob.Audit, 1);
        await held.DisposeAsync();
        Assert.Equal(200, (await As2Raw.PostAsync(bob.Url, message)).Status);
        Assert.Single(bob.Uploads);
    }

    [Fact]
    public async Task FtpSays421()
    {
        await using var rig = FtpRig.WithLimits(OneSession);
        TransferSession held = await rig.Rig.LoginAsync();
        using (FtpProbe probe = await rig.ConnectAsync())
        {
            await probe.ExpectAsync("AUTH TLS", 234);
            await probe.SecureAsync();
            await probe.ExpectAsync("USER alice", 331);
            Assert.Equal("421 Too many sessions for this user.", (await probe.ExpectAsync("PASS " + Rig.Password, 421)).TrimEnd());
        }

        AssertAudited(rig.Rig.Audit, 1);
        await held.DisposeAsync();
        using FtpProbe again = await rig.LoginAsync();
    }

    [Fact]
    public async Task AFileOverTheSizeLimitIsStillTooLarge()
    {
        var limits = new TransferLimits { MaxSessionsPerUser = 1, MaxFileBytes = 8 };
        await using S3Rig s3 = await new S3Rig(limits).WithBucketsAsync();
        S3Reply reply = await s3.SendAsync("alice", "PUT", "/bkt/k", "123456789");
        Assert.Equal((400, "EntityTooLarge"), (reply.Status, reply.Code));

        await using var dav = new WebDavRig(limits: limits);
        Assert.Equal(413, await dav.Status("PUT", "/k", "123456789"));

        Assert.Equal(413, HttpStatus.FromException(new LimitExceededException("The file is too large.")));
    }

    private static ValueTask<TransferSession> LoginAsync(TransferHost host, string user) =>
        host.LoginAsync(new PasswordCredential(user, WebDavRig.Password), Connection());
}
