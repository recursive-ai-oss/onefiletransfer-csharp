using System.Diagnostics;
using System.Net;
using System.Net.Security;
using System.Linq;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using RecursiveAI.OneFileTransfer.Limits;

namespace RecursiveAI.OneFileTransfer.Http;

/// <summary>One accepted socket: the handshake, then requests in turn until either side closes.</summary>
internal sealed class Http1Connection
{
    private const int WriteSlice = 64 * 1024;
    private static readonly TimeSpan LingerTime = TimeSpan.FromSeconds(2);

    private readonly Socket _socket;
    private readonly IDisposable _lease;
    private readonly Lock _idleLock = new();
    private long _idleSince;
    private CancellationTokenSource? _idleWait;
    private readonly CancellationTokenSource _aborted;
    private CancellationTokenSource? _writeTimer;
    private readonly Lock _watchLock = new();
    private bool _handling;

    // Seconds the peer may still keep us waiting to send; what it takes earns more.
    private double _sendAllowance;
    private Stream _stream = Stream.Null;

    public Http1Connection(HttpServer server, Socket socket, IDisposable lease, IPEndPoint? remote)
    {
        Server = server;
        _socket = socket;
        _lease = lease;
        _aborted = CancellationTokenSource.CreateLinkedTokenSource(server.Aborting);
        RemoteEndPoint = remote;
        LocalEndPoint = (IPEndPoint?)socket.LocalEndPoint;
        _sendAllowance = server.Settings.Host.Limits.ResponseGracePeriod.TotalSeconds;
    }

    public HttpServer Server { get; }

    public TransferLimits Limits => Server.Settings.Host.Limits;

    public Http1Input Input { get; private set; } = null!;

    public IPEndPoint? RemoteEndPoint { get; }

    public IPEndPoint? LocalEndPoint { get; }

    public bool IsEncrypted { get; private set; }

    public X509Certificate2? ClientCertificate { get; private set; }

    public CancellationToken Aborted => _aborted.Token;

    /// <summary>When it began to wait for another request, in the server's order; 0 when it is not waiting.</summary>
    public long IdleSince => Interlocked.Read(ref _idleSince);

    /// <summary>Closes the connection if it is waiting for another request, and frees its place at once.</summary>
    public bool TryCloseIdle()
    {
        lock (_idleLock)
        {
            if (_idleSince == 0)
            {
                return false;
            }

            // Cancelling ends the pending read on every platform; shutting the socket down does not promise to. Under
            // the lock, so that the wait cannot end and dispose of the source meanwhile.
            Interlocked.Exchange(ref _idleSince, 0);
            _idleWait!.Cancel();
        }

        _lease.Dispose();
        return true;
    }

    public async Task RunAsync()
    {
        bool linger = false;
        try
        {
            _socket.NoDelay = true;
            var network = new NetworkStream(_socket, ownsSocket: false);
            _stream = network;
            if (Server.Settings.Tls is { } tls)
            {
                var secured = new SslStream(network);
                _stream = secured;
                SslServerAuthenticationOptions options = tls.CreateServerOptions();
                options.ApplicationProtocols = [SslApplicationProtocol.Http11];
                using var handshake = CancellationTokenSource.CreateLinkedTokenSource(_aborted.Token, Server.Stopping);
                handshake.CancelAfter(Limits.LoginTimeout);
                try
                {
                    await secured.AuthenticateAsServerAsync(options, handshake.Token).ConfigureAwait(false);
                }
                catch (Exception e) when (e is AuthenticationException or IOException or OperationCanceledException
                    && !_aborted.IsCancellationRequested && !Server.Stopping.IsCancellationRequested)
                {
                    Server.Settings.Host.ReportHandshakeFailure(new TransferConnection(Server.Settings.Protocol, RemoteEndPoint, isEncrypted: false), e);
                    throw;
                }

                IsEncrypted = true;
                ClientCertificate = secured.RemoteCertificate as X509Certificate2;
            }

            Input = new Http1Input(_stream);
            linger = await ServeAsync().ConfigureAwait(false);
        }
        catch (Exception e) when (e is IOException or SocketException or AuthenticationException or OperationCanceledException
            or ObjectDisposedException or TransferProtocolException)
        {
            // The peer went away, stalled, or could not agree on TLS.
        }
        catch (Exception e)
        {
            Server.Report(e);
        }
        finally
        {
            if (linger)
            {
                await LingerAsync().ConfigureAwait(false);
            }

            await _stream.DisposeAsync().ConfigureAwait(false);
            _socket.Dispose();
            await _aborted.CancelAsync().ConfigureAwait(false);
            _writeTimer?.Dispose();
            _aborted.Dispose();
            _lease.Dispose();
        }
    }

    /// <summary>
    /// Set while a response is being sent whose end is the end of the connection: only a reset tells that one from a whole
    /// response.
    /// </summary>
    public bool EndsAtClose { get; set; }

    /// <summary>Drops the connection, so that a response cut short cannot pass for a whole one.</summary>
    public bool IsGone => SocketAbort.IsClosedByPeer(_socket);

    public void Abort() => SocketAbort.Close(_socket, EndsAtClose);

    /// <summary>Called when reading or writing fails.</summary>
    public void Fail() => _aborted.Cancel();

    /// <summary>
    /// While a handler that has all of the request is busy, reads ahead so that a peer that leaves is noticed. What arrives is
    /// kept for the next request. A peer that only stops sending cannot be told from one that has gone.
    /// </summary>
    public void WatchForPeer()
    {
        lock (_watchLock)
        {
            if (_handling)
            {
                Input.ReadAhead(PeerGone, _aborted.Token);
            }
        }
    }

    private void PeerGone()
    {
        try
        {
            // Not Cancel, which would run the handler's continuations inside this read.
            _ = _aborted.CancelAsync();
        }
        catch (ObjectDisposedException)
        {
            // The connection is already closed.
        }
    }

    public async ValueTask WriteAsync(ReadOnlyMemory<byte> data)
    {
        try
        {
            while (!data.IsEmpty)
            {
                if (_writeTimer is null || !_writeTimer.TryReset())
                {
                    _writeTimer?.Dispose();
                    _writeTimer = CancellationTokenSource.CreateLinkedTokenSource(_aborted.Token);
                }

                // In slices, so that the timeout measures a stalled peer and not a large write.
                int count = Math.Min(data.Length, WriteSlice);
                TimeSpan timeout = Limits.IdleTimeout;
                int rate = Limits.MinResponseBytesPerSecond;
                double earned = rate > 0 ? (double)count / rate : 0;
                if (rate > 0 && (timeout == Timeout.InfiniteTimeSpan || _sendAllowance + earned < timeout.TotalSeconds))
                {
                    timeout = TimeSpan.FromSeconds(Math.Max(0, _sendAllowance + earned));
                }

                _writeTimer.CancelAfter(timeout);
                long started = Stopwatch.GetTimestamp();
                await _stream.WriteAsync(data[..count], _writeTimer.Token).ConfigureAwait(false);
                _writeTimer.CancelAfter(Timeout.InfiniteTimeSpan);

                // Not capped: the operating system takes a burst into its buffer and then nothing for as long as a slow peer
                // needs to drain it, which only what was earned over the whole connection covers.
                if (rate > 0)
                {
                    _sendAllowance += earned - Stopwatch.GetElapsedTime(started).TotalSeconds;
                }

                data = data[count..];
            }
        }
        catch (Exception e) when (e is IOException or SocketException or OperationCanceledException or ObjectDisposedException)
        {
            // Too slow: reset, so that what is buffered is dropped and cannot pass for a whole response.
            if (_writeTimer is { IsCancellationRequested: true } && !_aborted.IsCancellationRequested)
            {
                Abort();
            }

            Fail();
            throw new TransferProtocolException("The peer stopped receiving the response.", e);
        }
    }

    // True when the connection should be closed gently because the peer may still be sending.
    private async Task<bool> ServeAsync()
    {
        CancellationTokenSource? timer = null;
        try
        {
            for (bool first = true; !Server.Stopping.IsCancellationRequested; first = false)
            {
                if (timer is null || !timer.TryReset())
                {
                    timer?.Dispose();
                    timer = CancellationTokenSource.CreateLinkedTokenSource(_aborted.Token);
                }

                // Waiting for a request is what stopping interrupts; one that has started is allowed to finish.
                using (CancellationTokenSource idle = CancellationTokenSource.CreateLinkedTokenSource(_aborted.Token, Server.Stopping))
                {
                    idle.CancelAfter(first ? Limits.RequestHeaderTimeout : Limits.IdleTimeout);
                    // A new connection is not given up: only one that has had its turn.
                    if (!first && Input.Buffered == 0)
                    {
                        lock (_idleLock)
                        {
                            _idleWait = idle;
                            Interlocked.Exchange(ref _idleSince, Server.NextIdleStamp());
                        }
                    }

                    try
                    {
                        if (!await Input.WaitForDataAsync(idle.Token).ConfigureAwait(false))
                        {
                            return false;
                        }
                    }
                    finally
                    {
                        lock (_idleLock)
                        {
                            Interlocked.Exchange(ref _idleSince, 0);
                            _idleWait = null;
                        }
                    }

                    // Given up just as the next request arrived: its place is gone.
                    if (idle.IsCancellationRequested)
                    {
                        return false;
                    }
                }

                Http1RequestHead? head;
                try
                {
                    timer.CancelAfter(Limits.RequestHeaderTimeout);
                    head = await Http1RequestHead.ReadAsync(Input, Limits, timer.Token).ConfigureAwait(false);
                    timer.CancelAfter(Timeout.InfiniteTimeSpan);
                }
                catch (OperationCanceledException) when (!_aborted.IsCancellationRequested)
                {
                    await RefuseAsync(408).ConfigureAwait(false);
                    return true;
                }
                catch (TransferProtocolException e)
                {
                    int status = e.ReplyCode ?? 400;
                    await RefuseAsync(status, status == 400 ? Server.Settings.RefusalDocument?.Invoke(e.Message) : null).ConfigureAwait(false);
                    return true;
                }

                if (head is null)
                {
                    return false;
                }

                if (!IsAllowedHost(head))
                {
                    await RefuseAsync(421).ConfigureAwait(false);
                    return true;
                }

                using var exchange = new Http1Exchange(this, head);
                if (!await ServeAsync(exchange).ConfigureAwait(false))
                {
                    return true;
                }
            }

            return false;
        }
        finally
        {
            timer?.Dispose();
        }
    }

    // True when the connection can carry another request.
    private async Task<bool> ServeAsync(Http1Exchange exchange)
    {
        try
        {
            Task handled = Server.Settings.Handler(exchange);
            if (!handled.IsCompleted)
            {
                lock (_watchLock)
                {
                    _handling = true;
                }

                if (exchange.HasWholeRequest)
                {
                    WatchForPeer();
                }
            }

            try
            {
                await handled.ConfigureAwait(false);
            }
            finally
            {
                lock (_watchLock)
                {
                    _handling = false;
                }
            }
        }
        catch (Exception e)
        {
            if (_aborted.IsCancellationRequested)
            {
                Abort();
                return false;
            }

            // A failed body is the peer's doing and has its own status, whatever the handler made of it.
            Exception cause = exchange.BodyFailure ?? e;
            int status = HttpStatus.FromException(cause);
            if (status is 500 or 502)
            {
                Server.Report(cause);
            }

            if (exchange.ResponseStarted)
            {
                Abort();
                return false;
            }

            exchange.Reset(status, cause);
        }

        return await exchange.CompleteAsync().ConfigureAwait(false);
    }

    private bool IsAllowedHost(Http1RequestHead head)
    {
        if (Server.Settings.AllowedHosts is not { } allowed)
        {
            return true;
        }

        string name = HttpRequestTarget.HostName(head.Target.Authority ?? head.Headers["Host"] ?? string.Empty).ToString();
        return allowed.Contains(name, StringComparer.OrdinalIgnoreCase);
    }

    private ValueTask RefuseAsync(int status, byte[]? document = null)
    {
        string type = document is null ? "" : "Content-Type: application/xml\r\n";
        byte[] head = System.Text.Encoding.ASCII.GetBytes(
            $"HTTP/1.1 {status} {HttpStatus.ReasonPhrase(status)}\r\nDate: {HttpDate.Format(DateTimeOffset.UtcNow)}\r\n{type}Content-Length: {document?.Length ?? 0}\r\nConnection: close\r\n\r\n");
        return WriteAsync(document is null ? head : [.. head, .. document]);
    }

    // RFC 9112 §9.6: stop sending, then read what is still arriving for a short while, so that closing does not reset the
    // connection before the peer has read the reply.
    private async ValueTask LingerAsync()
    {
        try
        {
            using var limit = CancellationTokenSource.CreateLinkedTokenSource(_aborted.Token);
            limit.CancelAfter(LingerTime);
            if (_stream is SslStream secured)
            {
                await secured.ShutdownAsync().WaitAsync(limit.Token).ConfigureAwait(false);
            }

            _socket.Shutdown(SocketShutdown.Send);
            byte[] discard = new byte[16 * 1024];
            while (await _socket.ReceiveAsync(discard, SocketFlags.None, limit.Token).ConfigureAwait(false) > 0)
            {
            }
        }
        catch (Exception e) when (e is IOException or SocketException or OperationCanceledException or ObjectDisposedException or InvalidOperationException)
        {
            // Closing anyway.
        }
    }
}
