using System.Globalization;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Ftp;
using RecursiveAI.OneFileTransfer.Limits;
using RecursiveAI.OneFileTransfer.Tls;

namespace OneFileTransfer.Tests;

internal static class Loopback
{
    /// <summary>Whether a test can connect from a second loopback address, 127.0.0.2.</summary>
    public static bool HasSecondAddress { get; } = CanBind();

    private static bool CanBind()
    {
        using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        try
        {
            socket.Bind(new IPEndPoint(IPAddress.Parse("127.0.0.2"), 0));
            return true;
        }
        catch (SocketException)
        {
            return false;
        }
    }
}

/// <summary>A server on loopback over a <see cref="Rig"/>.</summary>
internal sealed class FtpRig : IAsyncDisposable
{
    private static readonly Lazy<TlsSettings> Certificate = new(() =>
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=test.invalid", key, HashAlgorithmName.SHA256);
        using X509Certificate2 certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(1));
        return TlsSettings.FromPem(certificate.ExportCertificatePem(), key.ExportPkcs8PrivateKeyPem());
    });

    public FtpRig(Rig? rig = null, Func<FtpServerSettings, FtpServerSettings>? configure = null)
    {
        Rig = rig ?? new Rig();
        var settings = new FtpServerSettings { Host = Rig.Host, EndPoint = new IPEndPoint(IPAddress.Loopback, 0), Tls = Certificate.Value };
        Server = FtpServer.Start(configure?.Invoke(settings) ?? settings);
    }

    public Rig Rig { get; }

    public FtpServer Server { get; }

    public static TlsSettings Tls => Certificate.Value;

    public static FtpRig WithLimits(TransferLimits limits) => new(new Rig(limits));

    public Task<FtpProbe> ConnectAsync() => FtpProbe.ConnectAsync(Server.LocalEndPoint);

    /// <summary>Connected, under TLS, logged in and ready for protected transfers.</summary>
    public async Task<FtpProbe> LoginAsync(string user = "alice")
    {
        FtpProbe probe = await ConnectAsync();
        await probe.ExpectAsync("AUTH TLS", 234);
        await probe.SecureAsync();
        await probe.ExpectAsync("USER " + user, 331);
        await probe.ExpectAsync("PASS " + Rig.Password, 230);
        await probe.ExpectAsync("PBSZ 0", 200);
        await probe.ExpectAsync("PROT P", 200);
        return probe;
    }

    public ValueTask DisposeAsync() => Server.DisposeAsync();
}

/// <summary>A bare FTP client that does exactly what a test says, including what a real client would not.</summary>
internal sealed class FtpProbe : IDisposable
{
    private static readonly TimeSpan Patience = TimeSpan.FromSeconds(20);

    private readonly TcpClient _control;
    private readonly List<byte> _buffer = [];
    private Stream _stream;
    private bool _tls;

    private FtpProbe(TcpClient control)
    {
        _control = control;
        _stream = control.GetStream();
    }

    public static async Task<FtpProbe> ConnectAsync(IPEndPoint server, bool greet = true)
    {
        var control = new TcpClient();
        await control.ConnectAsync(server).WaitAsync(Patience);
        var probe = new FtpProbe(control);
        if (greet)
        {
            Assert.StartsWith("220", await probe.ReadReplyAsync(), StringComparison.Ordinal);
        }

        return probe;
    }

    public async Task SecureAsync(X509Certificate2? identity = null, TlsSettings? server = null)
    {
        _stream = await TlsAsync(_stream, identity, server);
        _buffer.Clear();
        _tls = true;
    }

    public static async Task<SslStream> TlsAsync(Stream inner, X509Certificate2? identity = null, TlsSettings? server = null)
    {
        var tls = new SslStream(inner, false, (_, presented, _, _) => presented?.GetCertHashString() == (server ?? FtpRig.Tls).Certificate.GetCertHashString());
        using var limit = new CancellationTokenSource(Patience);
        await tls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions { TargetHost = server is null ? "test.invalid" : "localhost", ClientCertificates = identity is null ? null : [identity] }, limit.Token);
        return tls;
    }

    public Task SendRawAsync(byte[] bytes) => _stream.WriteAsync(bytes).AsTask();

    public Task SendAsync(string command) => SendRawAsync(Encoding.UTF8.GetBytes(command + "\r\n"));

    /// <summary>The next reply, all its lines; an empty string when the server has closed.</summary>
    public async Task<string> ReadReplyAsync()
    {
        var reply = new StringBuilder();
        string? code = null;
        while (true)
        {
            int newline;
            while ((newline = _buffer.IndexOf((byte)'\n')) < 0)
            {
                byte[] chunk = new byte[4096];
                int read;
                try
                {
                    read = await _stream.ReadAsync(chunk).AsTask().WaitAsync(Patience);
                }
                catch (IOException)
                {
                    read = 0;
                }

                if (read == 0)
                {
                    return reply.ToString();
                }

                _buffer.AddRange(chunk.AsSpan(0, read));
            }

            string line = Encoding.UTF8.GetString(_buffer.GetRange(0, newline + 1).ToArray()).TrimEnd('\r', '\n');
            _buffer.RemoveRange(0, newline + 1);
            reply.Append(line).Append('\n');
            code ??= line.Length >= 3 ? line[..3] : line;
            if (line.StartsWith(code + " ", StringComparison.Ordinal))
            {
                return reply.ToString().TrimEnd('\n');
            }
        }
    }

    public async Task<string> ExpectAsync(string? command, int code)
    {
        if (command is not null)
        {
            await SendAsync(command);
        }

        string reply = await ReadReplyAsync();
        Assert.True(reply.StartsWith(code.ToString(CultureInfo.InvariantCulture), StringComparison.Ordinal), $"{command}: expected {code}, got '{reply}'");
        return reply;
    }

    public async Task<int> PassivePortAsync()
    {
        string reply = await ExpectAsync("EPSV", 229);
        return int.Parse(reply.Split('|')[3], CultureInfo.InvariantCulture);
    }

    public async Task<TcpClient> OpenDataAsync(string from = "127.0.0.1")
    {
        int port = await PassivePortAsync();
        var data = new TcpClient(new IPEndPoint(IPAddress.Parse(from), 0));
        await data.ConnectAsync(IPAddress.Loopback, port);
        return data;
    }

    /// <summary>Sends a transfer command and returns the data connection, secured when the control connection is.</summary>
    public async Task<(TcpClient Socket, Stream Stream)> BeginTransferAsync(string command)
    {
        TcpClient data = await OpenDataAsync();
        await ExpectAsync(command, 150);
        return (data, _tls ? await TlsAsync(data.GetStream()) : data.GetStream());
    }

    public async Task<string> DownloadAsync(string command, int code = 226)
    {
        (TcpClient socket, Stream stream) = await BeginTransferAsync(command);
        using (socket)
        {
            var content = new MemoryStream();
            await stream.CopyToAsync(content).WaitAsync(Patience);
            await ExpectAsync(null, code);
            return Encoding.UTF8.GetString(content.ToArray());
        }
    }

    /// <summary>Uploads and ends the data connection properly, with close_notify under TLS.</summary>
    public async Task<string> UploadAsync(string command, string content, int code = 226)
    {
        (TcpClient socket, Stream stream) = await BeginTransferAsync(command);
        using (socket)
        {
            await stream.WriteAsync(Encoding.UTF8.GetBytes(content));
            await EndAsync(socket, stream);
            return await ExpectAsync(null, code);
        }
    }

    public static async Task EndAsync(TcpClient socket, Stream stream)
    {
        if (stream is SslStream tls)
        {
            await tls.ShutdownAsync();
        }

        socket.Client.Shutdown(SocketShutdown.Send);
    }

    public void Dispose()
    {
        _stream.Dispose();
        _control.Dispose();
    }
}
