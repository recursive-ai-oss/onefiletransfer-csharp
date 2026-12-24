using System.Collections.Immutable;
using RecursiveAI.OneSsh.Client;

namespace RecursiveAI.OneFileTransfer.Sftp;

/// <content>Connecting over SSH.</content>
public sealed partial class SftpClient
{
    /// <summary>
    /// Connects to an SSH server, checks its host key, logs in and opens the <c>sftp</c> subsystem. Disposing the client closes
    /// the connection.
    /// </summary>
    /// <exception cref="AuthenticationFailedException">The server refused the login.</exception>
    /// <exception cref="TransferProtocolException">The server does not speak SFTP as expected.</exception>
    /// <exception cref="RecursiveAI.OneSsh.SshHostKeyException">The host key is unknown, has changed or is revoked.</exception>
    /// <exception cref="RecursiveAI.OneSsh.SshException">The connection failed, or the server has no SFTP subsystem.</exception>
    /// <exception cref="System.Net.Sockets.SocketException">The server cannot be reached.</exception>
    /// <exception cref="TimeoutException">Connecting took longer than <see cref="SftpConnectionSettings.ConnectTimeout"/>.</exception>
    public static async Task<SftpClient> ConnectAsync(SftpConnectionSettings settings, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(settings);
        ArgumentNullException.ThrowIfNull(settings.Client);
        var credentials = ImmutableArray.CreateBuilder<SshCredential>();
        if (settings.PrivateKey is { } key)
        {
            credentials.Add(SshCredential.Key(key));
        }

        if (settings.Password is { } password)
        {
            credentials.Add(SshCredential.Password(password));
        }

        SshConnection connection;
        try
        {
            connection = await SshConnection.ConnectAsync(
                new SshClientSettings
                {
                    Host = settings.Host,
                    Port = settings.Port,
                    UserName = settings.UserName,
                    HostKeyVerifier = settings.HostKeyVerifier,
                    Credentials = credentials.ToImmutable(),
                    ConnectTimeout = settings.ConnectTimeout,
                },
                cancellationToken).ConfigureAwait(false);
        }
        catch (RecursiveAI.OneSsh.SshAuthenticationException e)
        {
            throw new AuthenticationFailedException("The server refused the login.", e);
        }

        SshSession? session = null;
        try
        {
            using (var silence = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken))
            {
                silence.CancelAfter(settings.Client.ReplyTimeout);
                try
                {
                    session = await connection.OpenSubsystemAsync("sftp", silence.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
                {
                    throw new TransferProtocolException("The server did not answer in time.");
                }
            }

            var output = new ConnectionStream(session.StandardInput, session, connection);
            SftpClientSettings client = settings.Client with { LeaveOpen = false, UserName = settings.Client.UserName ?? settings.UserName };
            return await ConnectAsync(session.StandardOutput, output, client, cancellationToken).ConfigureAwait(false);
        }
        catch
        {
            if (session is not null)
            {
                await session.DisposeAsync().ConfigureAwait(false);
            }

            await connection.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    // The bytes to the server. Disposing it, as the client does when it ends, closes the channel and the connection, which
    // also ends a write that the server has stopped taking.
    private sealed class ConnectionStream(Stream channel, SshSession session, SshConnection connection) : Stream
    {
        public override bool CanRead => false;

        public override bool CanSeek => false;

        public override bool CanWrite => true;

        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) =>
            channel.WriteAsync(buffer, cancellationToken);

        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            channel.WriteAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

        public override Task FlushAsync(CancellationToken cancellationToken) => channel.FlushAsync(cancellationToken);

        public override async ValueTask DisposeAsync()
        {
            try
            {
                // End of file first, so that a server which is still listening sees an orderly end.
                await channel.DisposeAsync().ConfigureAwait(false);
            }
            finally
            {
                await session.DisposeAsync().ConfigureAwait(false);
                await connection.DisposeAsync().ConfigureAwait(false);
                await base.DisposeAsync().ConfigureAwait(false);
            }
        }

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException("The stream is asynchronous only.");

        public override void Flush()
        {
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();
    }
}
