using System.Net;
using System.Net.Sockets;
using RecursiveAI.OneFileTransfer.Ftp;

namespace OneFileTransfer.Tests;

/// <summary>
/// A plaintext FTP server that answers from a script, for the ways a real one does not misbehave. A handler replaces the
/// built-in answer to a command.
/// </summary>
internal sealed class FakeFtpServer : IDisposable
{
    private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
    private readonly CancellationTokenSource _stop = new();

    public FakeFtpServer()
    {
        _listener.Start();
        _ = Task.Run(async () =>
        {
            while (!_stop.IsCancellationRequested)
            {
                TcpClient client = await _listener.AcceptTcpClientAsync(_stop.Token);
                _ = Task.Run(() => ServeAsync(client));
            }
        });
    }

    public Dictionary<string, Func<Session, string, Task>> Handlers { get; } = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>The lines received, over all connections.</summary>
    public List<string> Received { get; } = [];

    public string Greeting { get; set; } = "220 fake";

    public string Features { get; set; } = "211-Features:\r\n MLST type*;size*;\r\n SIZE\r\n REST STREAM\r\n UTF8\r\n211 End";

    /// <summary>What LIST and MLSD send.</summary>
    public string Listing { get; set; } = "";

    public Dictionary<string, byte[]> Files { get; } = [];

    public FtpClientSettings Settings => new()
    {
        Host = "127.0.0.1",
        Port = ((IPEndPoint)_listener.LocalEndpoint).Port,
        Security = FtpSecurity.UnencryptedPlaintext,
        ReplyTimeout = TimeSpan.FromSeconds(2),
        DataTimeout = TimeSpan.FromSeconds(1),
        ConnectTimeout = TimeSpan.FromSeconds(5),
    };

    public bool Saw(string verb)
    {
        lock (Received)
        {
            return Received.Any(line => line == verb || line.StartsWith(verb + " ", StringComparison.Ordinal));
        }
    }

    public void Dispose()
    {
        _stop.Cancel();
        _listener.Dispose();
    }

    private async Task ServeAsync(TcpClient client)
    {
        using var session = new Session(client);
        try
        {
            if (Greeting.Length > 0)
            {
                await session.SendAsync(Greeting);
            }

            while (await session.ReadLineAsync(_stop.Token) is { } line)
            {
                lock (Received)
                {
                    Received.Add(line);
                }

                string[] parts = line.Split(' ', 2);
                string argument = parts.Length > 1 ? parts[1] : "";
                if (Handlers.TryGetValue(parts[0], out var handler))
                {
                    await handler(session, argument);
                }
                else
                {
                    await AnswerAsync(session, parts[0], argument);
                }
            }
        }
        catch (Exception e) when (e is IOException or SocketException or ObjectDisposedException or OperationCanceledException)
        {
            // The client went away.
        }
    }

    private async Task AnswerAsync(Session session, string verb, string argument)
    {
        switch (verb)
        {
            case "USER": await session.SendAsync("331 password"); break;
            case "PASS": await session.SendAsync("230 in"); break;
            case "FEAT": await session.SendAsync(Features); break;
            case "OPTS" or "TYPE" or "NOOP": await session.SendAsync("200 ok"); break;
            case "PWD": await session.SendAsync("257 \"/\" here"); break;
            case "CWD": await session.SendAsync("250 ok"); break;
            case "QUIT": await session.SendAsync("221 bye"); break;
            case "EPSV": await session.SendAsync($"229 ok (|||{session.ListenForData()}|)"); break;
            case "SIZE":
                await session.SendAsync(Files.TryGetValue(argument, out byte[]? sized) ? $"213 {sized.Length}" : "550 no");
                break;
            case "MLSD" or "LIST":
                await session.TransferAsync(data => data.WriteAsync(Encoding.UTF8.GetBytes(Listing)).AsTask());
                break;
            case "RETR":
                await session.TransferAsync(data => data.WriteAsync(Files[argument]).AsTask());
                break;
            default: await session.SendAsync("502 no"); break;
        }
    }

    internal sealed class Session(TcpClient client) : IDisposable
    {
        private readonly StreamReader _reader = new(client.GetStream());
        private TcpListener? _data;

        public async Task<string?> ReadLineAsync(CancellationToken cancellationToken) => await _reader.ReadLineAsync(cancellationToken);

        public async Task SendAsync(string reply) => await client.GetStream().WriteAsync(Encoding.UTF8.GetBytes(reply + "\r\n"));

        public int ListenForData()
        {
            _data?.Dispose();
            _data = new TcpListener(IPAddress.Loopback, 0);
            _data.Start();
            return ((IPEndPoint)_data.LocalEndpoint).Port;
        }

        public async Task TransferAsync(Func<NetworkStream, Task> send, string done = "226 done")
        {
            using TcpClient data = await _data!.AcceptTcpClientAsync().WaitAsync(TimeSpan.FromSeconds(5));
            await SendAsync("150 here it comes");
            try
            {
                await send(data.GetStream());
            }
            catch (IOException)
            {
                // The client hung up on the data.
            }

            data.Close();
            await SendAsync(done);
        }

        public void Dispose()
        {
            _data?.Dispose();
            _reader.Dispose();
            client.Dispose();
        }
    }
}
