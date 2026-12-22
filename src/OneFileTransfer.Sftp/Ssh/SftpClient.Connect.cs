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
            session = await connection.OpenSubsystemAsync("sftp", cancellationToken).ConfigureAwait(false);
            var input = new ConnectionStream(session.StandardOutput, session, connection);
            return await ConnectAsync(input, session.StandardInput, settings.Client with { LeaveOpen = false }, cancellationToken).ConfigureAwait(false);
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

    // The server's bytes. Disposing it, as the client does when it ends, closes the channel and the connection with it.
    private sealed class ConnectionStream(Stream channel, SshSession session, SshConnection connection) : Stream
    {
        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => false;

        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            channel.ReadAsync(buffer, cancellationToken);

        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            channel.ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

        public override async ValueTask DisposeAsync()
        {
            await session.DisposeAsync().ConfigureAwait(false);
            await connection.DisposeAsync().ConfigureAwait(false);
            await base.DisposeAsync().ConfigureAwait(false);
        }

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException("The stream is asynchronous only.");

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override void Flush()
        {
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();
    }
}
