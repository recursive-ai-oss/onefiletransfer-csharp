using System.Net.Security;
using System.Net.Sockets;

namespace RecursiveAI.OneFileTransfer.Ftp.Client;

/// <summary>
/// The open data connection of one transfer. A read or write that moves nothing for the data timeout fails, and failures of
/// the network are reported apart from failures of the local side.
/// </summary>
internal sealed class FtpDataChannel(Stream stream, TimeSpan timeout, CancellationToken cancellationToken) : IDisposable
{
    private readonly CancellationTokenSource _idle = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);

    /// <summary>True once something, data or an orderly end, has been read from the server.</summary>
    public bool HasRead { get; private set; }

    /// <summary>True once any data has arrived.</summary>
    public bool Received { get; private set; }

    /// <summary>True once any data has been handed to the connection, whether or not it got there.</summary>
    public bool Sent { get; private set; }

    public async ValueTask<int> ReadAsync(Memory<byte> buffer)
    {
        _idle.CancelAfter(timeout);
        try
        {
            int read = await stream.ReadAsync(buffer, _idle.Token).ConfigureAwait(false);
            HasRead = true;
            Received |= read > 0;
            return read;
        }
        catch (Exception e) when (e is IOException or OperationCanceledException)
        {
            throw Failure(e);
        }
        finally
        {
            _idle.CancelAfter(Timeout.InfiniteTimeSpan);
        }
    }

    public async ValueTask WriteAsync(ReadOnlyMemory<byte> data)
    {
        _idle.CancelAfter(timeout);
        Sent |= !data.IsEmpty;
        try
        {
            await stream.WriteAsync(data, _idle.Token).ConfigureAwait(false);
        }
        catch (Exception e) when (e is IOException or OperationCanceledException)
        {
            throw Failure(e);
        }
        finally
        {
            _idle.CancelAfter(Timeout.InfiniteTimeSpan);
        }
    }

    /// <summary>
    /// Ends the connection in order. After an upload it waits for the server to close: closing a socket with unread bytes, such as
    /// TLS session tickets, resets the connection and can cut off what was sent.
    /// </summary>
    public async ValueTask FinishAsync(Socket socket, bool upload)
    {
        try
        {
            if (stream is SslStream ssl)
            {
                await ssl.ShutdownAsync().WaitAsync(timeout, cancellationToken).ConfigureAwait(false);
            }

            if (!upload)
            {
                return;
            }

            socket.Shutdown(SocketShutdown.Send);
        }
        catch (Exception e) when (e is IOException or SocketException or TimeoutException)
        {
            if (upload)
            {
                throw new TransferProtocolException("The data connection failed.", e);
            }

            return;
        }

        byte[] rest = new byte[1024];
        _idle.CancelAfter(timeout);
        try
        {
            for (int total = 0, read = 1; read > 0 && total < 64 * 1024; total += read)
            {
                read = await stream.ReadAsync(rest, _idle.Token).ConfigureAwait(false);
                HasRead = true;
            }
        }
        catch (Exception e) when (e is IOException or OperationCanceledException)
        {
            // The server's reply on the control connection says whether it has the file.
            cancellationToken.ThrowIfCancellationRequested();
        }
    }

    public void Dispose() => _idle.Dispose();

    private Exception Failure(Exception e) =>
        cancellationToken.IsCancellationRequested
            ? new OperationCanceledException(cancellationToken)
            : new TransferProtocolException(e is OperationCanceledException ? "The data connection stalled." : "The data connection failed.", e);
}
