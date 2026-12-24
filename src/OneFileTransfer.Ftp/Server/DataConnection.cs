using System.Net;
using System.Net.Security;
using System.Net.Sockets;

namespace RecursiveAI.OneFileTransfer.Ftp.Server;

/// <summary>Remembers whether the transport has reached its end, which tells a TLS close_notify from a bare TCP close.</summary>
internal sealed class EndTrackingStream(Stream inner) : Stream
{
    /// <summary>
    /// True once the transport itself has ended. <see cref="SslStream"/> returns end of data both after close_notify and after a
    /// plain close between records, but only in the second case has it had to read the transport to its end.
    /// </summary>
    public bool ReachedEnd { get; private set; }

    public override bool CanRead => true;

    public override bool CanSeek => false;

    public override bool CanWrite => true;

    public override long Length => throw new NotSupportedException();

    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        int read = await inner.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
        ReachedEnd |= read == 0 && buffer.Length > 0;
        return read;
    }

    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
        ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    public override int Read(byte[] buffer, int offset, int count)
    {
        int read = inner.Read(buffer, offset, count);
        ReachedEnd |= read == 0 && count > 0;
        return read;
    }

    public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) =>
        inner.WriteAsync(buffer, cancellationToken);

    public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
        inner.WriteAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    public override void Write(byte[] buffer, int offset, int count) => inner.Write(buffer, offset, count);

    public override void Flush() => inner.Flush();

    public override Task FlushAsync(CancellationToken cancellationToken) => inner.FlushAsync(cancellationToken);

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            inner.Dispose();
        }

        base.Dispose(disposing);
    }
}

/// <summary>One established data connection. Every read and write is bounded by the idle timeout.</summary>
internal sealed class DataConnection : IAsyncDisposable
{
    private readonly Socket _socket;
    private readonly EndTrackingStream _transport;
    private readonly TimeSpan _idleTimeout;
    private readonly CancellationToken _cancellation;
    private readonly CancellationTokenSource _operation;
    private SslStream? _tls;

    public DataConnection(Socket socket, TimeSpan idleTimeout, CancellationToken cancellationToken)
    {
        _socket = socket;
        _transport = new EndTrackingStream(new NetworkStream(socket, ownsSocket: false));
        _idleTimeout = idleTimeout;
        _cancellation = cancellationToken;
        _operation = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
    }

    private Stream Stream => (Stream?)_tls ?? _transport;

    /// <summary>
    /// Whether the peer's end of data, once read, was a proper end. Under TLS that takes close_notify; in clear text any orderly
    /// TCP close counts, which is all that stream mode offers.
    /// </summary>
    public bool EndedCleanly => _tls is null || !_transport.ReachedEnd;

    /// <summary>The server side of TLS, whichever end opened the connection (RFC 4217 section 7).</summary>
    public async Task SecureAsync(SslServerAuthenticationOptions options, CancellationToken cancellationToken)
    {
        _tls = new SslStream(_transport, leaveInnerStreamOpen: true);
        await _tls.AuthenticateAsServerAsync(options, cancellationToken).ConfigureAwait(false);
    }

    public System.Security.Cryptography.X509Certificates.X509Certificate? RemoteCertificate => _tls?.RemoteCertificate;

    // Whether more has arrived than has been taken from the connection, so that another read is unlikely to wait.
    public bool HasWaitingData => _socket.Available > 0;

    public async ValueTask<int> ReadAsync(Memory<byte> buffer)
    {
        CancellationToken token = Arm();
        int read = await Stream.ReadAsync(buffer, token).ConfigureAwait(false);
        Disarm();
        return read;
    }

    public async ValueTask WriteAsync(ReadOnlyMemory<byte> data)
    {
        CancellationToken token = Arm();
        await Stream.WriteAsync(data, token).ConfigureAwait(false);
        Disarm();
    }

    /// <summary>Ends the data properly: close_notify under TLS, then a TCP close that does not turn into a reset.</summary>
    public async Task FinishAsync()
    {
        CancellationToken token = Arm();
        if (_tls is not null)
        {
            await _tls.ShutdownAsync().WaitAsync(token).ConfigureAwait(false);
        }

        _socket.Shutdown(SocketShutdown.Send);
        Disarm();
        await DrainAsync(_socket, _cancellation).ConfigureAwait(false);
    }

    /// <summary>
    /// Cuts the connection, so that the peer cannot take what it got for the whole: with a reset, except on macOS (see
    /// <see cref="SocketAbort"/>).
    /// </summary>
    public void Abort() => SocketAbort.Close(_socket);

    public async ValueTask DisposeAsync()
    {
        if (_tls is not null)
        {
            await _tls.DisposeAsync().ConfigureAwait(false);
        }

        await _transport.DisposeAsync().ConfigureAwait(false);
        _socket.Dispose();
        _operation.Dispose();
    }

    /// <summary>
    /// Reads and discards what the peer still sends, for a short while. Closing a socket with unread input makes TCP reset the
    /// connection, which can destroy data still on its way to the peer.
    /// </summary>
    internal static async Task DrainAsync(Socket socket, CancellationToken cancellationToken)
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        limit.CancelAfter(TimeSpan.FromSeconds(2));
        byte[] discard = new byte[1024];
        try
        {
            int total = 0;
            int read;
            while (total < 64 * 1024 && (read = await socket.ReceiveAsync(discard, SocketFlags.None, limit.Token).ConfigureAwait(false)) > 0)
            {
                total += read;
            }
        }
        catch (Exception e) when (e is SocketException or OperationCanceledException or ObjectDisposedException)
        {
            // Nothing more to wait for.
        }
    }

    private CancellationToken Arm()
    {
        _cancellation.ThrowIfCancellationRequested();
        _operation.CancelAfter(_idleTimeout);
        return _operation.Token;
    }

    private void Disarm() => _operation.CancelAfter(Timeout.InfiniteTimeSpan);
}

/// <summary>How the next data connection is to be made: by waiting for the client, or by connecting to it.</summary>
internal sealed class DataChannel : IDisposable
{
    private readonly Socket? _listener;
    private readonly IPEndPoint? _target;
    private readonly IPAddress _local;
    private readonly IPAddress _peer;

    private DataChannel(Socket? listener, IPEndPoint? target, IPAddress local, IPAddress peer)
    {
        _listener = listener;
        _target = target;
        _local = local;
        _peer = peer;
    }

    public int Port => ((IPEndPoint)_listener!.LocalEndPoint!).Port;

    /// <summary>Listens on the address the client reached, on a port of the range.</summary>
    /// <exception cref="SocketException">No port is free.</exception>
    public static DataChannel Passive(IPAddress local, IPAddress peer, PassivePortRange? ports)
    {
        int count = ports is { } r ? r.Last - r.First + 1 : 1;
        // A random start so that the next port is not predictable to someone who wants to race the client to it.
        int start = System.Security.Cryptography.RandomNumberGenerator.GetInt32(count);
        for (int i = 0; ; i++)
        {
            int port = ports is { } range ? range.First + ((start + i) % count) : 0;
            var listener = new Socket(local.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
            try
            {
                listener.Bind(new IPEndPoint(local, port));
                listener.Listen(8);
                return new DataChannel(listener, null, local, peer);
            }
            catch (SocketException) when (i + 1 < count)
            {
                listener.Dispose();
            }
            catch
            {
                listener.Dispose();
                throw;
            }
        }
    }

    public static DataChannel Active(IPAddress local, IPAddress peer, int port) => new(null, new IPEndPoint(peer, port), local, peer);

    /// <summary>
    /// The data connection's socket. In passive mode connections from any address but the control connection's are closed
    /// without a byte and the wait goes on (RFC 2577 section 8).
    /// </summary>
    /// <summary>Opens or accepts the connection. <paramref name="refused"/> is told of the first peer turned away, once.</summary>
    public async Task<Socket> ConnectAsync(Action<IPEndPoint?> refused, CancellationToken cancellationToken)
    {
        if (_listener is null)
        {
            var socket = new Socket(_local.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
            try
            {
                socket.Bind(new IPEndPoint(_local, 0));
                await socket.ConnectAsync(_target!, cancellationToken).ConfigureAwait(false);
                return socket;
            }
            catch
            {
                socket.Dispose();
                throw;
            }
        }

        bool reported = false;
        while (true)
        {
            Socket socket = await _listener.AcceptAsync(cancellationToken).ConfigureAwait(false);
            if (socket.RemoteEndPoint is IPEndPoint remote && FtpWire.Unmap(remote.Address).Equals(_peer))
            {
                return socket;
            }

            // One record for each listener, however many connections are thrown at it.
            if (!reported)
            {
                reported = true;
                refused(socket.RemoteEndPoint as IPEndPoint);
            }

            socket.LingerState = new LingerOption(true, 0);
            socket.Dispose();
        }
    }

    public void Dispose() => _listener?.Dispose();
}
