using System.Diagnostics;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Auditing;
using RecursiveAI.OneFileTransfer.Ftp;
using RecursiveAI.OneFileTransfer.Http;
using RecursiveAI.OneFileTransfer.Limits;
using RecursiveAI.OneFileTransfer.Sessions;
using RecursiveAI.OneFileTransfer.Tls;
using RecursiveAI.OneFileTransfer.Users;
using RecursiveAI.OneFileTransfer.WebDav;

namespace OneFileTransfer.Tests;

/// <summary>What an operator sees of peers that fail or misbehave, and what holds them back.</summary>
public sealed class ServerProblemTests
{
    private static readonly TimeSpan Patience = TimeSpan.FromSeconds(20);

    [Fact]
    public void HandshakeReportsAreBoundedAndTheRestAreCounted()
    {
        var rig = new Rig(new TransferLimits { MaxHandshakeReportsPerMinute = 3 });
        TransferConnection From(int n) => new("test", new IPEndPoint(IPAddress.Parse($"192.0.2.{n}"), 1000), isEncrypted: false);
        var error = new IOException("cut\r\noff");

        for (int i = 0; i < 100; i++)
        {
            rig.Host.ReportHandshakeFailure(From(1), error);
        }

        Assert.Single(rig.Audit);
        for (int i = 2; i < 200; i++)
        {
            rig.Host.ReportHandshakeFailure(From(i), error);
        }

        Assert.Equal(3, rig.Audit.Count);
        rig.Time.Now += TimeSpan.FromMinutes(1);
        rig.Host.ReportHandshakeFailure(From(1), new OperationCanceledException());

        Assert.Equal(4, rig.Audit.Count);
        Assert.Equal("cut??off", rig.Audit[0].Detail);
        Assert.Equal("timed out (196 other failed handshakes were not recorded)", rig.Audit[3].Detail);
        Assert.All(rig.Audit, a => Assert.Equal((AuditAction.Handshake, AuditOutcome.Failed), (a.Action, a.Outcome)));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AFailedHandshakeOnTheHttpServerIsRecorded(bool untrusted)
    {
        using X509Certificate2 certificate = HttpRig.SelfSigned("server");
        using X509Certificate2 trusted = Stored("alice");
        using X509Certificate2 stranger = Stored("mallory");
        using TlsSettings tls = Requiring(certificate, trusted);
        await using var rig = new HttpRig(tls: tls);
        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, rig.Port);

        await FailAsync(client.GetStream(), untrusted ? stranger : null);

        await AssertRecorded(rig.Rig, "http");
        Assert.Empty(rig.Errors);
    }

    [Fact]
    public async Task AHandshakeThatStallsIsRecorded()
    {
        using var tls = new TlsSettings(HttpRig.SelfSigned("server"));
        await using var rig = new HttpRig(new TransferLimits { LoginTimeout = TimeSpan.FromSeconds(1) }, tls);
        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, rig.Port);

        await client.GetStream().WriteAsync(new byte[] { 0x16, 0x03, 0x01 });

        await AssertRecorded(rig.Rig, "http");
        Assert.Equal("timed out", Assert.Single(rig.Rig.Audit).Detail);
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public async Task AFailedHandshakeOnAnFtpControlConnectionIsRecorded(bool implicitTls, bool untrusted)
    {
        using X509Certificate2 certificate = HttpRig.SelfSigned("server");
        using X509Certificate2 trusted = Stored("alice");
        using X509Certificate2 stranger = Stored("mallory");
        using TlsSettings tls = Requiring(certificate, trusted);
        await using var server = new FtpRig(configure: s => s with { ImplicitTls = implicitTls, Tls = tls });
        using var client = new TcpClient();
        await client.ConnectAsync(server.Server.LocalEndPoint);
        NetworkStream stream = client.GetStream();
        if (!implicitTls)
        {
            await ReadLineAsync(stream);
            await stream.WriteAsync("AUTH TLS\r\n"u8.ToArray());
            Assert.StartsWith("234", await ReadLineAsync(stream), StringComparison.Ordinal);
        }

        await FailAsync(stream, untrusted ? stranger : null);

        await AssertRecorded(server.Rig, "ftp");
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AFailedHandshakeOnAnFtpDataConnectionIsRecorded(bool untrusted)
    {
        using X509Certificate2 certificate = HttpRig.SelfSigned("server");
        using X509Certificate2 trusted = Stored("alice");
        using X509Certificate2 stranger = Stored("mallory");
        using TlsSettings tls = Requiring(certificate, trusted);
        await using var server = new FtpRig(configure: s => s with { Tls = tls });
        await server.Rig.SeedAsync("alice/a.txt", "content");
        using FtpProbe ftp = await server.ConnectAsync();
        await ftp.ExpectAsync("AUTH TLS", 234);
        await ftp.SecureAsync(trusted, tls);
        await ftp.ExpectAsync("USER alice", 331);
        await ftp.ExpectAsync("PASS " + Rig.Password, 230);
        await ftp.ExpectAsync("PBSZ 0", 200);
        await ftp.ExpectAsync("PROT P", 200);
        using TcpClient data = await ftp.OpenDataAsync();
        await ftp.SendAsync("RETR a.txt");

        await FailAsync(data.GetStream(), untrusted ? stranger : null);

        string reply = await ftp.ReadReplyAsync();
        while (reply.StartsWith('1'))
        {
            reply = await ftp.ReadReplyAsync();
        }

        Assert.StartsWith("522", reply, StringComparison.Ordinal);
        await AssertRecorded(server.Rig, "ftp");
    }

    [Theory]
    [InlineData("PORT 192,0,2,1,200,1", "another address")]
    [InlineData("EPRT |1|192.0.2.1|51201|", "another address")]
    [InlineData("PORT 127,0,0,1,0,25", "privileged port")]
    public async Task ARefusedActiveTargetIsAudited(string command, string detail)
    {
        await using var server = new FtpRig();
        using FtpProbe ftp = await server.LoginAsync();

        await ftp.ExpectAsync(command, 504);

        AuditEvent refused = Assert.Single(server.Rig.Audit, a => a.Action == AuditAction.Connect);
        Assert.Equal((AuditOutcome.Denied, "alice", "ftp"), (refused.Outcome, refused.UserName, refused.Protocol));
        Assert.Contains(detail, refused.Detail, StringComparison.Ordinal);
    }

    [Fact]
    public async Task RefusedDataConnectionsFromElsewhereAreAuditedOnce()
    {
        Assert.SkipUnless(Loopback.HasSecondAddress, "Only 127.0.0.1 is configured on the loopback interface.");
        await using var server = new FtpRig(configure: s => s with { DataConnectionTimeout = TimeSpan.FromSeconds(2) });
        await server.Rig.SeedAsync("alice/a.txt", "content");
        using FtpProbe ftp = await server.LoginAsync();
        int port = await ftp.PassivePortAsync();
        using var first = new TcpClient(new IPEndPoint(IPAddress.Parse("127.0.0.2"), 0));
        await first.ConnectAsync(IPAddress.Loopback, port);
        using var second = new TcpClient(new IPEndPoint(IPAddress.Parse("127.0.0.2"), 0));
        await second.ConnectAsync(IPAddress.Loopback, port);

        await ftp.SendAsync("RETR a.txt");
        string reply = await ftp.ReadReplyAsync();
        while (reply.StartsWith('1'))
        {
            reply = await ftp.ReadReplyAsync();
        }

        Assert.StartsWith("425", reply, StringComparison.Ordinal);
        AuditEvent refused = Assert.Single(server.Rig.Audit, a => a.Action == AuditAction.Connect);
        Assert.Equal((AuditOutcome.Denied, "alice"), (refused.Outcome, refused.UserName));
        Assert.Equal((IPEndPoint)first.Client.LocalEndPoint!, refused.RemoteEndPoint);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AClientThatStopsReadingAResponseIsDisconnected(bool secure)
    {
        var limits = new TransferLimits { MinResponseBytesPerSecond = 1024 * 1024, ResponseGracePeriod = TimeSpan.FromSeconds(1) };
        using TlsSettings? tls = secure ? new TlsSettings(HttpRig.SelfSigned("server")) : null;
        var failed = new TaskCompletionSource<Exception>(TaskCreationOptions.RunContinuationsAsynchronously);
        await using var rig = new HttpRig(limits, tls, handler: async exchange =>
        {
            try
            {
                byte[] block = new byte[64 * 1024];
                for (int i = 0; i < 4096; i++)
                {
                    await exchange.ResponseBody.WriteAsync(block);
                }

                failed.SetException(new InvalidOperationException("All of it was taken."));
            }
            catch (TransferProtocolException e)
            {
                failed.SetResult(e);
                throw;
            }
        });
        using var client = new TcpClient { ReceiveBufferSize = 8 * 1024 };
        await client.ConnectAsync(IPAddress.Loopback, rig.Port);
        await using Stream stream = await OpenAsync(client, tls);

        await stream.WriteAsync("GET / HTTP/1.1\r\nHost: localhost\r\n\r\n"u8.ToArray());

        await failed.Task.WaitAsync(Patience);
        Assert.Empty(rig.Errors);
    }

    [Fact]
    public async Task AClientReadingSlowlyAboveTheRateGetsAllOfIt()
    {
        var limits = new TransferLimits { MinResponseBytesPerSecond = 256 * 1024, ResponseGracePeriod = TimeSpan.FromSeconds(1) };
        const int Size = 8 * 1024 * 1024;
        await using var rig = new HttpRig(limits, handler: async exchange =>
        {
            exchange.ResponseContentLength = Size;
            byte[] block = new byte[64 * 1024];
            for (int sent = 0; sent < Size; sent += block.Length)
            {
                await exchange.ResponseBody.WriteAsync(block);
            }
        });
        using var client = new TcpClient { ReceiveBufferSize = 64 * 1024 };
        await client.ConnectAsync(IPAddress.Loopback, rig.Port);
        NetworkStream stream = client.GetStream();
        await stream.WriteAsync("GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"u8.ToArray());

        // About 1.3 MiB a second, for longer than the grace period several times over.
        byte[] buffer = new byte[64 * 1024];
        long received = 0;
        var clock = Stopwatch.StartNew();
        for (int read; (read = await stream.ReadAsync(buffer).AsTask().WaitAsync(Patience)) > 0;)
        {
            received += read;
            TimeSpan due = TimeSpan.FromSeconds(received / (1.3 * 1024 * 1024));
            if (due > clock.Elapsed)
            {
                await Task.Delay(due - clock.Elapsed);
            }
        }

        Assert.InRange(received, Size, Size + 1024);
        Assert.True(clock.Elapsed > TimeSpan.FromSeconds(4));
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public async Task AbortedFiresWhenThePeerLeavesAnIdleHandler(bool secure, bool withBody)
    {
        using TlsSettings? tls = secure ? new TlsSettings(HttpRig.SelfSigned("server")) : null;
        var waiting = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var aborted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        await using var rig = new HttpRig(tls: tls, handler: async exchange =>
        {
            await exchange.RequestBody.CopyToAsync(Stream.Null);
            using CancellationTokenRegistration registration = exchange.Aborted.Register(() => aborted.TrySetResult());
            waiting.SetResult();
            await aborted.Task;
        });
        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, rig.Port);
        Stream stream = await OpenAsync(client, tls);
        await stream.WriteAsync(Encoding.ASCII.GetBytes(withBody
            ? "POST / HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n"
            : "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n"));
        await waiting.Task.WaitAsync(Patience);
        Assert.False(aborted.Task.IsCompleted);

        await stream.DisposeAsync();
        client.Dispose();

        await aborted.Task.WaitAsync(Patience);
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public async Task WatchingForThePeerKeepsAPipelinedRequest(bool secure, bool together)
    {
        using TlsSettings? tls = secure ? new TlsSettings(HttpRig.SelfSigned("server")) : null;
        var waiting = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var seen = new List<string>();
        await using var rig = new HttpRig(tls: tls, handler: async exchange =>
        {
            seen.Add(exchange.Target.Path);
            if (seen.Count == 1)
            {
                waiting.SetResult();
                await release.Task;
                Assert.False(exchange.Aborted.IsCancellationRequested);
            }

            exchange.ResponseHeaders["X-Path"] = exchange.Target.Path;
        });
        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, rig.Port);
        await using Stream stream = await OpenAsync(client, tls);
        const string First = "GET /first HTTP/1.1\r\nHost: localhost\r\n\r\n";
        const string Second = "GET /second HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";

        // Sent with the first it is already buffered; sent later it is what the watching read picks up.
        await stream.WriteAsync(Encoding.ASCII.GetBytes(together ? First + Second : First));
        await waiting.Task.WaitAsync(Patience);
        if (!together)
        {
            await stream.WriteAsync(Encoding.ASCII.GetBytes(Second));
            await Task.Delay(200);
        }

        release.SetResult();
        string replies = await new StreamReader(stream).ReadToEndAsync().WaitAsync(Patience);

        Assert.Equal(["/first", "/second"], seen);
        Assert.Contains("X-Path: /second", replies, StringComparison.Ordinal);
        Assert.Empty(rig.Errors);
    }

    [Fact]
    public async Task TheFtpClientOffersACertificateWhoseKeyIsOnlyInMemory()
    {
        using X509Certificate2 identity = HttpRig.SelfSigned("alice");
        using X509Certificate2 certificate = HttpRig.SelfSigned("server");
        using TlsSettings tls = Requiring(certificate, identity);
        await using var server = new FtpRig(configure: s => s with { Tls = tls });
        await server.Rig.SeedAsync("alice/a.txt", "content");
        await using FtpClient client = await FtpClient.ConnectAsync(new FtpClientSettings
        {
            Host = "127.0.0.1",
            Port = server.Server.LocalEndPoint.Port,
            CertificateHostName = "localhost",
            UserName = "alice",
            Password = Rig.Password,
            AcceptAnyCertificate = true,
            ClientCertificates = [identity],
        });

        var into = new MemoryStream();
        await client.DownloadAsync("a.txt", into);

        Assert.Equal("content", Encoding.ASCII.GetString(into.ToArray()));
    }

    [Fact]
    public async Task TheWebDavClientOffersACertificateWhoseKeyIsOnlyInMemory()
    {
        using X509Certificate2 identity = HttpRig.SelfSigned("alice");
        using X509Certificate2 certificate = HttpRig.SelfSigned("server");
        using TlsSettings tls = Requiring(certificate, identity);
        Storage storage = Storage.Memory();
        await using WebDavServer dav = WebDavServer.Listen(
            0, tls, new CallbackAuthenticator((_, _, _) => new(new User("alice", storage))), address: IPAddress.Loopback);
        await using WebDavClient client = await WebDavClient.ConnectAsync(new WebDavClientSettings
        {
            Url = new Uri($"https://127.0.0.1:{dav.LocalEndPoint.Port}/"),
            UserName = "alice",
            Password = Rig.Password,
            AcceptAnyCertificate = true,
            ClientCertificates = [identity],
        });

        Assert.Empty(await client.ListAsync());
    }

    private static TlsSettings Requiring(X509Certificate2 server, X509Certificate2 client)
    {
        string thumbprint = client.Thumbprint;
        return new TlsSettings(X509CertificateLoader.LoadPkcs12(server.Export(X509ContentType.Pkcs12), null))
        {
            ClientCertificates = ClientCertificateMode.Require,
            ClientCertificateValidator = (_, presented, _, _) => presented!.GetCertHashString() == thumbprint,
        };
    }

    // Clear text where TLS belongs, or a client certificate the server does not accept.
    private static async Task FailAsync(NetworkStream stream, X509Certificate2? stranger)
    {
        if (stranger is null)
        {
            await stream.WriteAsync("GET / HTTP/1.1\r\nHost: localhost\r\n\r\n"u8.ToArray());
            return;
        }

        using var tls = new SslStream(stream, leaveInnerStreamOpen: true, (_, presented, _, _) => presented is not null);
        try
        {
            // With TLS 1.3 the client is done before the server has judged its certificate.
            await tls.AuthenticateAsClientAsync(
                new SslClientAuthenticationOptions
                {
                    TargetHost = "localhost",
                    LocalCertificateSelectionCallback = (_, _, _, _, _) => stranger,
                    ClientCertificates = [stranger],
                }).WaitAsync(Patience);
            await tls.ReadAsync(new byte[1]).AsTask().WaitAsync(Patience);
        }
        catch (Exception e) when (e is IOException or System.Security.Authentication.AuthenticationException)
        {
            // Refused, as it should be.
        }
    }

    private static X509Certificate2 Stored(string name)
    {
        using X509Certificate2 made = HttpRig.SelfSigned(name);
        return X509CertificateLoader.LoadPkcs12(made.Export(X509ContentType.Pkcs12), null);
    }

    private static async Task AssertRecorded(Rig rig, string protocol)
    {
        var clock = Stopwatch.StartNew();
        while (!rig.Audit.ToArray().Any(a => a.Action == AuditAction.Handshake) && clock.Elapsed < Patience)
        {
            await Task.Delay(20);
        }

        AuditEvent recorded = Assert.Single(rig.Audit.ToArray(), a => a.Action == AuditAction.Handshake);
        Assert.Equal((AuditOutcome.Failed, protocol), (recorded.Outcome, recorded.Protocol));
        IPAddress peer = recorded.RemoteEndPoint!.Address;
        Assert.Equal(IPAddress.Loopback, peer.IsIPv4MappedToIPv6 ? peer.MapToIPv4() : peer);
        Assert.False(string.IsNullOrWhiteSpace(recorded.Detail));
        TestContext.Current.TestOutputHelper?.WriteLine(recorded.Detail);
    }

    private static async Task<Stream> OpenAsync(TcpClient client, TlsSettings? tls)
    {
        if (tls is null)
        {
            return client.GetStream();
        }

        var secured = new SslStream(
            client.GetStream(), false, (_, presented, _, _) => presented!.GetCertHashString() == tls.Certificate.Thumbprint);
        await secured.AuthenticateAsClientAsync("localhost").WaitAsync(Patience);
        return secured;
    }

    private static async Task<string> ReadLineAsync(NetworkStream stream)
    {
        var line = new StringBuilder();
        byte[] one = new byte[1];
        using var limit = new CancellationTokenSource(Patience);
        while (await stream.ReadAsync(one, limit.Token) == 1 && one[0] != '\n')
        {
            line.Append((char)one[0]);
        }

        return line.ToString();
    }
}
