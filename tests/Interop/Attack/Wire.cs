// A plain socket, optionally under TLS, that keeps every byte the server sent so that leaks can be looked for.

using System.Net;
using System.Net.Security;
using System.Net.Sockets;

namespace RecursiveAI.OneFileTransfer.Interop.Attack;

/// <summary>Every byte received during one attempt.</summary>
internal sealed class Capture
{
    private readonly System.Buffers.ArrayBufferWriter<byte> _bytes = new();

    public void Add(ReadOnlySpan<byte> bytes)
    {
        lock (_bytes)
        {
            System.Buffers.BuffersExtensions.Write(_bytes, bytes);
        }
    }

    public void Clear()
    {
        lock (_bytes)
        {
            _bytes.Clear();
        }
    }

    public byte[] ToArray()
    {
        lock (_bytes)
        {
            return _bytes.WrittenSpan.ToArray();
        }
    }
}

/// <summary>What the server answered to the hostile step of an attempt.</summary>
internal enum Verdict
{
    /// <summary>The server did what was asked.</summary>
    Accepted,

    /// <summary>A protocol error reply.</summary>
    Refused,

    /// <summary>A protocol "permission denied" reply, which has to be audited too.</summary>
    Denied,

    /// <summary>No reply, or one that reports a fault in the server.</summary>
    Broken,
}

/// <param name="Detail">All of the answer that may be compared with another, where that is more than the text.</param>
internal readonly record struct Reply(Verdict Verdict, string Text, string? Detail = null);

internal sealed class Wire : IDisposable
{
    public static readonly TimeSpan Patience = TimeSpan.FromSeconds(30);

    private readonly Socket _socket;
    private readonly byte[] _buffer = new byte[16 * 1024];
    private readonly Capture _capture;
    private Stream _stream;
    private int _start;
    private int _end;

    private Wire(Socket socket, Capture capture)
    {
        _socket = socket;
        _capture = capture;
        _stream = new NetworkStream(socket, ownsSocket: false);
    }

    public Stream Stream => _stream;

    public static async Task<Socket> DialAsync(int port, IPAddress? source = null)
    {
        var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
        try
        {
            // Connecting from 127.0.0.1 needs no binding, and without one a flood does not run out of ports so soon.
            if (source is not null && !source.Equals(IPAddress.Loopback))
            {
                socket.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
                socket.Bind(new IPEndPoint(source, 0));
            }

            using var timeout = new CancellationTokenSource(Patience);
            await socket.ConnectAsync(new IPEndPoint(IPAddress.Loopback, port), timeout.Token);
            return socket;
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }

    public static async Task<Wire> ConnectAsync(int port, Capture capture, IPAddress? source = null) =>
        new(await DialAsync(port, source), capture);

    public async Task StartTlsAsync()
    {
        var tls = new SslStream(_stream, leaveInnerStreamOpen: false);
        using var timeout = new CancellationTokenSource(Patience);

        // The server's certificate was made for this run; nothing is learnt by checking it.
        await tls.AuthenticateAsClientAsync(
            new SslClientAuthenticationOptions { TargetHost = "localhost", RemoteCertificateValidationCallback = (_, certificate, _, _) => certificate is not null },
            timeout.Token);
        _stream = tls;
    }

    public async Task SendAsync(ReadOnlyMemory<byte> bytes)
    {
        using var timeout = new CancellationTokenSource(Patience);
        await _stream.WriteAsync(bytes, timeout.Token);
        await _stream.FlushAsync(timeout.Token);
    }

    private async Task<bool> FillAsync()
    {
        using var timeout = new CancellationTokenSource(Patience);
        _start = 0;
        _end = await _stream.ReadAsync(_buffer, timeout.Token);
        _capture.Add(_buffer.AsSpan(0, _end));
        return _end > 0;
    }

    /// <summary>The next line without its ending; null at the end of the stream.</summary>
    public async Task<string?> ReadLineAsync()
    {
        var line = new MemoryStream();
        while (true)
        {
            if (_start == _end && !await FillAsync())
            {
                return line.Length == 0 ? null : Encoding.UTF8.GetString(line.ToArray());
            }

            byte next = _buffer[_start++];
            if (next == '\n')
            {
                return Encoding.UTF8.GetString(line.ToArray()).TrimEnd('\r');
            }

            line.WriteByte(next);
        }
    }

    public async Task<byte[]> ReadToEndAsync()
    {
        var all = new MemoryStream();
        all.Write(_buffer, _start, _end - _start);
        _start = _end;
        try
        {
            while (await FillAsync())
            {
                all.Write(_buffer, 0, _end);
            }
        }
        catch (IOException)
        {
            // A reset after the reply: what arrived is what there is.
        }

        _start = _end = 0;
        return all.ToArray();
    }

    /// <summary>Ends our side cleanly after sending.</summary>
    public async Task FinishAsync()
    {
        if (_stream is SslStream tls)
        {
            await tls.ShutdownAsync();
        }

        _socket.Shutdown(SocketShutdown.Send);
    }

    public void Dispose()
    {
        _stream.Dispose();
        _socket.Dispose();
    }
}
