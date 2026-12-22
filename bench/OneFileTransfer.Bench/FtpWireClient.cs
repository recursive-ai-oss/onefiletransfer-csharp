using System.Globalization;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Text;
using System.Threading.Tasks;

namespace OneFileTransfer.Bench;

/// <summary>
/// The one FTP client both servers are driven with: passive mode, binary type, and TLS on both connections when asked.
/// It does the least the protocol needs, so that what is timed is the server.
/// </summary>
internal sealed class FtpWireClient : IBenchClient
{
    private readonly TcpClient _control;
    private readonly Tls? _tls;
    private readonly byte[] _line = new byte[8192];
    private Stream _stream;
    private int _start;
    private int _end;

    private FtpWireClient(TcpClient control, Tls? tls)
    {
        _control = control;
        _tls = tls;
        _stream = control.GetStream();
    }

    public static async Task<FtpWireClient> ConnectAsync(int port, Tls? tls, string user, string password)
    {
        var control = new TcpClient { NoDelay = true };
        await control.ConnectAsync(IPAddress.Loopback, port);
        var client = new FtpWireClient(control, tls);
        await client.ExpectAsync(220);
        if (tls is not null)
        {
            await client.CommandAsync("AUTH TLS", 234);
            client._stream = await tls.AuthenticateAsync(client._stream);
        }

        await client.CommandAsync($"USER {user}", 331);
        await client.CommandAsync($"PASS {password}", 230);
        if (tls is not null)
        {
            await client.CommandAsync("PBSZ 0", 200);
            await client.CommandAsync("PROT P", 200);
        }

        await client.CommandAsync("TYPE I", 200);
        return client;
    }

    public Task UploadAsync(string path, ReadOnlyMemory<byte> content) =>
        TransferAsync($"STOR {path}", async data => await data.WriteAsync(content), isUpload: true);

    public async Task<int> DownloadAsync(string path, byte[] into)
    {
        int length = 0;
        await TransferAsync($"RETR {path}", async data => length = await ReadToEndAsync(data, into), isUpload: false);
        return length;
    }

    public async Task<int> ListAsync(string path)
    {
        using var listing = new MemoryStream();
        await TransferAsync($"MLSD {path}", data => data.CopyToAsync(listing), isUpload: false);
        int entries = 0;
        foreach (string line in Encoding.UTF8.GetString(listing.GetBuffer(), 0, (int)listing.Length).Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            if (!line.Contains("type=cdir", StringComparison.OrdinalIgnoreCase) && !line.Contains("type=pdir", StringComparison.OrdinalIgnoreCase))
            {
                entries++;
            }
        }

        return entries;
    }

    public async ValueTask DisposeAsync()
    {
        try
        {
            await CommandAsync("QUIT", 221);
        }
        catch (IOException)
        {
            // The server may close first.
        }

        await _stream.DisposeAsync();
        _control.Dispose();
    }

    private static async Task<int> ReadToEndAsync(Stream data, byte[] into)
    {
        int length = 0;
        int read;
        while (length < into.Length && (read = await data.ReadAsync(into.AsMemory(length))) > 0)
        {
            length += read;
        }

        return await data.ReadAsync(new byte[1]) == 0 ? length : throw new IOException("The server sent more than the file holds.");
    }

    private async Task TransferAsync(string command, Func<Stream, Task> move, bool isUpload)
    {
        // RFC 2428: "229 Entering Extended Passive Mode (|||port|)".
        string passive = await CommandAsync("EPSV", 229);
        string[] parts = passive.Split('|');
        using var socket = new TcpClient();
        await socket.ConnectAsync(IPAddress.Loopback, int.Parse(parts[3], CultureInfo.InvariantCulture));
        await SendAsync(command);

        // Servers differ on whether the handshake comes before or after the preliminary reply, so both are awaited together.
        Task<Stream> handshake = _tls is null
            ? Task.FromResult<Stream>(socket.GetStream())
            : _tls.AuthenticateAsync(socket.GetStream());
        await ExpectAsync(150, 125);
        await using (Stream data = await handshake)
        {
            await move(data);
            if (isUpload)
            {
                if (data is SslStream secured)
                {
                    await secured.ShutdownAsync();
                }

                socket.Client.Shutdown(SocketShutdown.Send);

                // Closing while the server's TLS messages lie unread would reset the connection under it.
                if (await data.ReadAsync(new byte[1]) != 0)
                {
                    throw new IOException("The server sent data during an upload.");
                }
            }
        }

        await ExpectAsync(226, 250);
    }

    private async Task<string> CommandAsync(string command, int expected)
    {
        await SendAsync(command);
        return await ExpectAsync(expected);
    }

    private async Task SendAsync(string command) => await _stream.WriteAsync(Encoding.UTF8.GetBytes(command + "\r\n"));

    private async Task<string> ExpectAsync(int expected, int alternative = 0)
    {
        string line = await ReadLineAsync();

        // RFC 959: a reply over several lines opens with "123-" and ends with the line that opens "123 ".
        if (line.Length > 3 && line[3] == '-')
        {
            string last = line[..3] + " ";
            while (!(line = await ReadLineAsync()).StartsWith(last, StringComparison.Ordinal))
            {
            }
        }

        int code = int.Parse(line.AsSpan(0, 3), CultureInfo.InvariantCulture);
        return code == expected || code == alternative ? line : throw new IOException($"Expected {expected}, the server said: {line}");
    }

    private async Task<string> ReadLineAsync()
    {
        while (true)
        {
            int newline = Array.IndexOf(_line, (byte)'\n', _start, _end - _start);
            if (newline >= 0)
            {
                string line = Encoding.UTF8.GetString(_line, _start, newline - _start).TrimEnd('\r');
                _start = newline + 1;
                return line;
            }

            _line.AsSpan(_start, _end - _start).CopyTo(_line);
            _end -= _start;
            _start = 0;
            int read = await _stream.ReadAsync(_line.AsMemory(_end));
            _end += read > 0 ? read : throw new IOException("The server closed the control connection.");
        }
    }
}
