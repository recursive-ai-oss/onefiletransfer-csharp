using System.Buffers.Binary;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Ftp;
using RecursiveAI.OneFileTransfer.Tls;

namespace OneFileTransfer.Tests;

/// <summary>
/// Whether the FTP client's data connections resume the control connection's TLS session, against a server that refuses them
/// unless they do. <see cref="SslStream"/> does not say whether it resumed, so the server reads it from its own first flight,
/// which is not encrypted: RFC 8446 §4.2.11 (the server accepts with pre_shared_key) and RFC 5246 §7.3 (no Certificate
/// message).
/// </summary>
public sealed class FtpClientTlsResumptionTests
{
    [Theory]
    [InlineData(SslProtocols.Tls12)]
    [InlineData(SslProtocols.Tls12 | SslProtocols.Tls13)]
    public async Task TransfersWorkAgainstAServerThatDemandsResumption(SslProtocols protocols)
    {
        using X509Certificate2 certificate = HttpRig.SelfSigned("server");
        using var tls = new TlsSettings(certificate);
        Assert.SkipUnless(
            await PlatformResumesAsync(tls, protocols), "this platform's TLS does not resume a session between two .NET streams");
        using var server = new DemandingServer(tls, protocols);
        var settings = new FtpClientSettings
        {
            Host = "127.0.0.1",
            Port = server.Port,
            CertificateHostName = "localhost",
            AcceptAnyCertificate = true,
            TlsProtocols = protocols,
        };
        await using FtpClient client = await FtpClient.ConnectAsync(settings);

        // Other connections to the same name in this process, as an HTTPS client would make them.
        using X509Certificate2 other = HttpRig.SelfSigned("other");
        using var otherTls = new TlsSettings(other);
        using var stop = new CancellationTokenSource();
        await ConnectElsewhereAsync(otherTls, protocols, "localhost");
        Task beside = Task.Run(async () =>
        {
            while (!stop.IsCancellationRequested)
            {
                await ConnectElsewhereAsync(otherTls, protocols, "localhost");
            }
        });

        for (int i = 0; i < 3; i++)
        {
            await DownloadAsync(client);
            await client.UploadAsync(new MemoryStream("content"u8.ToArray()), "/file");
        }

        await stop.CancelAsync();
        await beside;
        Assert.Equal(6, server.Resumed.Count);
        Assert.DoesNotContain(false, server.Resumed);
        Assert.Equal(1, server.Logins);
    }

    // A connection to another server under exactly the name the client sent replaces the session the platform holds for it,
    // so the next data connection cannot resume.
    [Theory]
    [InlineData(SslProtocols.Tls12)]
    [InlineData(SslProtocols.Tls12 | SslProtocols.Tls13)]
    public async Task ARefusedTransferIsTriedAgainAfterANewLogin(SslProtocols protocols)
    {
        using X509Certificate2 certificate = HttpRig.SelfSigned("server");
        using var tls = new TlsSettings(certificate);
        using X509Certificate2 other = HttpRig.SelfSigned("other");
        using var otherTls = new TlsSettings(other);
        Assert.SkipUnless(
            await PlatformResumesAsync(tls, protocols), "this platform's TLS does not resume a session between two .NET streams");
        using var server = new DemandingServer(tls, protocols);
        await using FtpClient client = await FtpClient.ConnectAsync(Settings(server, protocols));
        Task Displace() => ConnectElsewhereAsync(otherTls, protocols, server.ControlName!);

        await DownloadAsync(client);
        await Displace();
        await DownloadAsync(client);
        Assert.Equal((2, 1), (server.Logins, server.Refused));

        await Displace();
        await client.UploadAsync(new MemoryStream("content"u8.ToArray()), "/file");
        Assert.Equal((3, 2), (server.Logins, server.Refused));
        Assert.Equal(["content"], server.Stored);

        // The listing is made inside the directory, so the new connection has to stand there too.
        await Displace();
        Assert.Single(await client.ListAsync("dir"));
        Assert.Equal((4, 3), (server.Logins, server.Refused));
        Assert.Equal(["dir"], server.ListedIn);

        // A source that cannot be read again is not sent twice.
        await Displace();
        var failure = await Assert.ThrowsAsync<TransferProtocolException>(
            () => client.UploadAsync(new ForwardOnly("content"u8.ToArray()), "/file"));
        Assert.Equal(522, failure.ReplyCode);
        Assert.Equal(["content"], server.Stored);
    }

    [Theory]
    [InlineData("download")]
    [InlineData("upload")]
    public async Task AServerThatGoesOnRefusingIsGivenThreeTries(string direction)
    {
        using X509Certificate2 certificate = HttpRig.SelfSigned("server");
        using var tls = new TlsSettings(certificate);
        const SslProtocols Protocols = SslProtocols.Tls12 | SslProtocols.Tls13;
        using var server = new DemandingServer(tls, Protocols) { RefuseAll = true };
        await using FtpClient client = await FtpClient.ConnectAsync(Settings(server, Protocols));

        var received = new MemoryStream();
        var failure = await Assert.ThrowsAsync<TransferProtocolException>(() => direction == "download"
            ? client.DownloadAsync("/file", received)
            : client.UploadAsync(new MemoryStream("content"u8.ToArray()), "/file"));

        Assert.Equal(522, failure.ReplyCode);
        Assert.Equal((3, 3), (server.Logins, server.Refused));
        Assert.Empty(server.Stored);
        Assert.Equal(0, received.Length);
    }

    private static FtpClientSettings Settings(DemandingServer server, SslProtocols protocols) => new()
    {
        Host = "127.0.0.1",
        Port = server.Port,
        CertificateHostName = "localhost",
        AcceptAnyCertificate = true,
        TlsProtocols = protocols,
    };

    private static async Task DownloadAsync(FtpClient client)
    {
        var received = new MemoryStream();
        await client.DownloadAsync("/file", received);
        Assert.Equal("content", Encoding.ASCII.GetString(received.ToArray()));
    }

    private static async Task<bool> PlatformResumesAsync(TlsSettings tls, SslProtocols protocols)
    {
        await ConnectElsewhereAsync(tls, protocols, "probe.localhost");
        return await ConnectElsewhereAsync(tls, protocols, "probe.localhost");
    }

    // One TLS connection of its own to a server with that certificate. Says whether it resumed an earlier one.
    private static async Task<bool> ConnectElsewhereAsync(TlsSettings tls, SslProtocols protocols, string name)
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var client = new TcpClient();
        Task connect = client.ConnectAsync((IPEndPoint)listener.LocalEndpoint);
        using TcpClient accepted = await listener.AcceptTcpClientAsync();
        await connect;
        var recorded = new Recording(accepted.GetStream());
        using var server = new SslStream(recorded);
        using var peer = new SslStream(client.GetStream(), false, (_, presented, _, _) => presented!.GetCertHashString() == tls.Certificate.GetCertHashString());
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        Task serve = Task.Run(async () =>
        {
            await server.AuthenticateAsServerAsync(Options(tls, protocols), limit.Token);
            await server.WriteAsync("x"u8.ToArray(), limit.Token);
        });
        await peer.AuthenticateAsClientAsync(
            new SslClientAuthenticationOptions { TargetHost = name, EnabledSslProtocols = protocols }, limit.Token);

        // Reading is what takes in the session ticket of TLS 1.3.
        await peer.ReadExactlyAsync(new byte[1], limit.Token);
        await serve;
        return recorded.Resumed();
    }

    private static SslServerAuthenticationOptions Options(TlsSettings tls, SslProtocols protocols)
    {
        SslServerAuthenticationOptions options = tls.CreateServerOptions();
        options.EnabledSslProtocols = protocols;
        return options;
    }

    private sealed class ForwardOnly(byte[] content) : MemoryStream(content)
    {
        public override bool CanSeek => false;
    }

    /// <summary>Keeps the start of what is written through it.</summary>
    private sealed class Recording(Stream inner) : Stream
    {
        private readonly MemoryStream _sent = new();

        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => true;

        public override long Length => throw new NotSupportedException();

        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

        public override int Read(byte[] buffer, int offset, int count) => inner.Read(buffer, offset, count);

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            inner.ReadAsync(buffer, cancellationToken);

        public override void Write(byte[] buffer, int offset, int count)
        {
            Keep(buffer.AsSpan(offset, count));
            inner.Write(buffer, offset, count);
        }

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            Keep(buffer.Span);
            return inner.WriteAsync(buffer, cancellationToken);
        }

        public override void Flush() => inner.Flush();

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        /// <summary>Whether the server's first flight is that of a resumed session.</summary>
        public bool Resumed()
        {
            ReadOnlySpan<byte> records = _sent.ToArray();
            var handshake = new List<byte>();

            // Handshake records (22) up to the first of another type: change_cipher_spec, or protected data.
            while (records.Length >= 5 && records[0] == 22)
            {
                int length = BinaryPrimitives.ReadUInt16BigEndian(records[3..]);
                handshake.AddRange(records.Slice(5, length));
                records = records[(5 + length)..];
            }

            ReadOnlySpan<byte> messages = handshake.ToArray();
            Assert.Equal(2, messages[0]); // ServerHello
            int helloLength = (messages[1] << 16) | (messages[2] << 8) | messages[3];
            ReadOnlySpan<byte> hello = messages.Slice(4, helloLength);
            ReadOnlySpan<byte> extensions = hello[(2 + 32 + 1 + hello[34] + 2 + 1)..];
            bool tls13 = false;
            if (extensions.Length >= 2)
            {
                for (extensions = extensions[2..]; extensions.Length >= 4;)
                {
                    int type = BinaryPrimitives.ReadUInt16BigEndian(extensions);
                    int length = BinaryPrimitives.ReadUInt16BigEndian(extensions[2..]);
                    if (type == 41)
                    {
                        return true;
                    }

                    tls13 |= type == 43 && BinaryPrimitives.ReadUInt16BigEndian(extensions[4..]) == 0x0304;
                    extensions = extensions[(4 + length)..];
                }
            }

            if (tls13)
            {
                return false;
            }

            for (messages = messages[(4 + helloLength)..]; messages.Length >= 4;)
            {
                if (messages[0] == 11)
                {
                    return false; // Certificate
                }

                messages = messages[(4 + ((messages[1] << 16) | (messages[2] << 8) | messages[3]))..];
            }

            return true;
        }

        private void Keep(ReadOnlySpan<byte> bytes)
        {
            if (_sent.Length < 32 * 1024)
            {
                _sent.Write(bytes);
            }
        }
    }

    /// <summary>FTPS sessions, one after another, that answer 522 to a data connection whose TLS session is new.</summary>
    private sealed class DemandingServer : IDisposable
    {
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        private readonly CancellationTokenSource _stop = new(TimeSpan.FromMinutes(1));
        private readonly TlsSettings _tls;
        private readonly SslProtocols _protocols;

        public DemandingServer(TlsSettings tls, SslProtocols protocols)
        {
            _tls = tls;
            _protocols = protocols;
            _listener.Start();
            _ = Task.Run(ServeAsync);
        }

        public int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;

        /// <summary>One entry for each data connection.</summary>
        public List<bool> Resumed { get; } = [];

        public bool RefuseAll { get; init; }

        public int Logins { get; private set; }

        public int Refused { get; private set; }

        /// <summary>The name the client sent on the latest control connection.</summary>
        public string? ControlName { get; private set; }

        public List<string> Stored { get; } = [];

        public List<string> ListedIn { get; } = [];

        public void Dispose()
        {
            _stop.Cancel();
            _listener.Dispose();
        }

        private async Task ServeAsync()
        {
            while (!_stop.IsCancellationRequested)
            {
                using TcpClient client = await _listener.AcceptTcpClientAsync(_stop.Token);
                await SessionAsync(client);
            }
        }

        private async Task SessionAsync(TcpClient client)
        {
            string directory = "/";
            Stream control = client.GetStream();
            await SendAsync(control, "220 demanding");
            TcpListener? data = null;
            while (await ReadLineAsync(control) is { } line)
            {
                switch (line.Split(' ')[0])
                {
                    case "AUTH":
                        await SendAsync(control, "234 go ahead");
                        var secured = new SslStream(control);
                        await secured.AuthenticateAsServerAsync(Options(_tls, _protocols), _stop.Token);
                        control = secured;
                        ControlName = secured.TargetHostName;
                        break;
                    case "USER":
                        Logins++;
                        await SendAsync(control, "230 in");
                        break;
                    case "PASS":
                        await SendAsync(control, "230 in");
                        break;
                    case "PBSZ" or "PROT" or "TYPE" or "NOOP":
                        await SendAsync(control, "200 ok");
                        break;
                    case "PWD":
                        await SendAsync(control, "257 \"/\"");
                        break;
                    case "SIZE":
                        await SendAsync(control, "213 7");
                        break;
                    case "EPSV":
                        data?.Dispose();
                        data = new TcpListener(IPAddress.Loopback, 0);
                        data.Start();
                        await SendAsync(control, $"229 ok (|||{((IPEndPoint)data.LocalEndpoint).Port}|)");
                        break;
                    case "CWD":
                        directory = line[4..];
                        await SendAsync(control, "250 there");
                        break;
                    case "RETR" or "STOR" or "LIST":
                        await TransferAsync(control, data!, line.Split(' ')[0], directory);
                        break;
                    case "QUIT":
                        await SendAsync(control, "221 bye");
                        return;
                    default:
                        await SendAsync(control, "502 no");
                        break;
                }
            }

            data?.Dispose();
        }

        private async Task TransferAsync(Stream control, TcpListener listener, string verb, string directory)
        {
            using TcpClient data = await listener.AcceptTcpClientAsync(_stop.Token);
            await SendAsync(control, "150 here it comes");
            var recorded = new Recording(data.GetStream());
            await using var secured = new SslStream(recorded);
            await secured.AuthenticateAsServerAsync(Options(_tls, _protocols), _stop.Token);
            bool resumed = recorded.Resumed();
            Resumed.Add(resumed);
            if (!resumed || RefuseAll)
            {
                Refused++;
                data.Close();
                await SendAsync(control, "522 session reuse required");
                return;
            }

            if (verb == "STOR")
            {
                var content = new MemoryStream();
                await secured.CopyToAsync(content, _stop.Token);
                Stored.Add(Encoding.ASCII.GetString(content.ToArray()));
            }
            else if (verb == "LIST")
            {
                ListedIn.Add(directory);
                await secured.WriteAsync("-rw-r--r-- 1 a a 7 Jan 1 2020 file\r\n"u8.ToArray(), _stop.Token);
            }
            else
            {
                await secured.WriteAsync("content"u8.ToArray(), _stop.Token);
            }

            await secured.ShutdownAsync();
            data.Client.Shutdown(SocketShutdown.Send);
            await SendAsync(control, "226 done");
        }

        private async Task SendAsync(Stream control, string reply) =>
            await control.WriteAsync(Encoding.ASCII.GetBytes(reply + "\r\n"), _stop.Token);

        // A byte at a time, so that nothing of the handshake that follows AUTH TLS is taken.
        private async Task<string?> ReadLineAsync(Stream control)
        {
            var line = new StringBuilder();
            byte[] one = new byte[1];
            while (await control.ReadAsync(one, _stop.Token) == 1)
            {
                if (one[0] == '\n')
                {
                    return line.ToString().TrimEnd('\r');
                }

                line.Append((char)one[0]);
            }

            return null;
        }
    }
}
