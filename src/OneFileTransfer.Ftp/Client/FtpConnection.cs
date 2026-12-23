using System.Globalization;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using RecursiveAI.OneFileTransfer.Tls;

namespace RecursiveAI.OneFileTransfer.Ftp.Client;

/// <summary>
/// One control connection and the data connections it opens, one at a time. Whatever leaves the control connection in an
/// unknown state closes it, so a connection that is not <see cref="IsClosed"/> is ready for the next command.
/// </summary>
internal sealed class FtpConnection : IAsyncDisposable
{
    private const int MaxArgumentBytes = 4096;

    // How often one transfer is tried when the server refuses its data connection.
    private const int TransferAttempts = 3;

    private static readonly HashSet<int> Slots = [];

    private readonly FtpClientSettings _settings;
    private Socket _socket;
    private readonly HashSet<string> _features = new(StringComparer.OrdinalIgnoreCase);
    private Stream _control;
    private FtpReplyReader _reader;
    private IPAddress _serverAddress = IPAddress.None;
    private bool _extendedPassive = true;
    private int _sessionSlot = -1;

    // Where the last CWD went, so that a connection opened again stands in the same place.
    private string? _directory;

    private FtpConnection(FtpClientSettings settings, Socket socket)
    {
        _settings = settings;
        _socket = socket;
        _control = Stream.Null;
        _reader = new FtpReplyReader(_control, settings.MaxReplyBytes);
    }

    public bool IsClosed { get; private set; }

    /// <summary>The working directory after login, which every command leaves in place.</summary>
    public string? LoginDirectory { get; private set; }

    private bool UsesTls => _settings.Security != FtpSecurity.UnencryptedPlaintext;

    private TimeSpan RecoveryTimeout => _settings.ReplyTimeout < TimeSpan.FromSeconds(5) ? _settings.ReplyTimeout : TimeSpan.FromSeconds(5);

    private string TargetHost => _settings.CertificateHostName ?? _settings.Host;

    public bool HasFeature(string name) => _features.Contains(name);

    public static async Task<FtpConnection> ConnectAsync(FtpClientSettings settings, CancellationToken cancellationToken)
    {
        CheckArgument(settings.UserName);
        CheckArgument(settings.Password);
        if (settings.Account is not null)
        {
            CheckArgument(settings.Account);
        }

        var connection = new FtpConnection(settings, new Socket(SocketType.Stream, ProtocolType.Tcp));
        try
        {
            await connection.OpenAsync(cancellationToken).ConfigureAwait(false);
            return connection;
        }
        catch
        {
            connection.Close();
            throw;
        }
    }

    /// <summary>Refuses what would end the command line early or start a second command.</summary>
    public static void CheckArgument(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        if (value.AsSpan().IndexOfAny('\r', '\n', '\0') >= 0)
        {
            throw new PermissionDeniedException("A name or argument may not contain CR, LF or NUL.");
        }

        try
        {
            if (FtpWire.StrictUtf8.GetByteCount(value) > MaxArgumentBytes)
            {
                throw new PermissionDeniedException("A name or argument is too long.");
            }
        }
        catch (EncoderFallbackException e)
        {
            throw new PermissionDeniedException("A name or argument is not well-formed text.", e);
        }
    }

    /// <summary>Sends a command and returns its final reply, whatever the code.</summary>
    public async Task<FtpReply> CommandAsync(string verb, string? argument, CancellationToken cancellationToken)
    {
        await SendAsync(verb, argument, cancellationToken).ConfigureAwait(false);
        FtpReply reply = await ReadFinalAsync(_settings.ReplyTimeout, cancellationToken).ConfigureAwait(false);
        if (verb == "CWD" && reply.IsCompletion)
        {
            _directory = argument;
        }

        return reply;
    }

    /// <summary>Sends a command that has to succeed.</summary>
    public async Task<FtpReply> ExpectAsync(string verb, string? argument, CancellationToken cancellationToken)
    {
        FtpReply reply = await CommandAsync(verb, argument, cancellationToken).ConfigureAwait(false);
        return reply.IsCompletion ? reply : throw reply.ToException(verb);
    }

    /// <summary>The size of a file (RFC 3659 §4), or null if the server will not say.</summary>
    public async Task<long?> TrySizeAsync(string path, CancellationToken cancellationToken)
    {
        FtpReply reply = await CommandAsync("SIZE", path, cancellationToken).ConfigureAwait(false);
        return reply.Code == 213 && long.TryParse(reply.Text.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out long size) ? size : null;
    }

    /// <summary>The modification time of a file (RFC 3659 §3), or null if the server will not say.</summary>
    public async Task<DateTimeOffset?> TryModifiedAsync(string path, CancellationToken cancellationToken)
    {
        FtpReply reply = await CommandAsync("MDTM", path, cancellationToken).ConfigureAwait(false);
        return reply.Code == 213 ? FtpParsers.ParseTime(reply.Text.Trim()) : null;
    }

    /// <summary>
    /// Opens a data connection, sends a transfer command and hands the connection to <paramref name="body"/>. After a failure the
    /// pending reply is collected, so the control connection is either usable again or closed.
    /// </summary>
    /// <remarks>
    /// A server that requires the data connection to resume the TLS session refuses one that did not, with 425 or 522. The
    /// platform does not promise resumption, so such a transfer is tried again after logging in anew, which makes a new session
    /// to resume: RFC 959 section 4.2 and RFC 4217 section 10 give these codes to a data connection that was not accepted, so
    /// the server has taken none of the file. A download or listing is only tried again if nothing of it arrived. An upload is
    /// only tried again if <paramref name="replay"/>, told whether anything was written to the refused connection, makes the
    /// source ready once more.
    /// </remarks>
    public async Task TransferAsync(
        string verb,
        string? argument,
        long offset,
        bool upload,
        Func<FtpDataChannel, Task> body,
        CancellationToken cancellationToken,
        Func<bool, ValueTask<bool>>? replay = null)
    {
        for (int attempt = 1; ; attempt++)
        {
            bool received = false;
            bool sent = false;
            try
            {
                await TransferOnceAsync(
                    verb,
                    argument,
                    offset,
                    upload,
                    async channel =>
                    {
                        try
                        {
                            await body(channel).ConfigureAwait(false);
                        }
                        finally
                        {
                            received = channel.Received;
                            sent = channel.Sent;
                        }
                    },
                    cancellationToken).ConfigureAwait(false);
                return;
            }
            catch (FileTransferException refusal) when (
                refusal.ReplyCode is 425 or 522 && attempt < TransferAttempts && !received
                && UsesTls && !IPAddress.TryParse(TargetHost, out _) && !cancellationToken.IsCancellationRequested)
            {
                if ((upload && (replay is null || !await replay(sent).ConfigureAwait(false)))
                    || !await TryReopenAsync(cancellationToken).ConfigureAwait(false))
                {
                    throw;
                }
            }
        }
    }

    // Logs in again on a new control connection. False if the server does not let the client back.
    private async Task<bool> TryReopenAsync(CancellationToken cancellationToken)
    {
        string? directory = _directory;
        await DisposeAsync().ConfigureAwait(false);
        try
        {
            _socket = new Socket(SocketType.Stream, ProtocolType.Tcp);
            _control = Stream.Null;
            _reader = new FtpReplyReader(_control, _settings.MaxReplyBytes);
            _features.Clear();
            _extendedPassive = true;
            IsClosed = false;
            await OpenAsync(cancellationToken).ConfigureAwait(false);
            if (directory is not null)
            {
                await ExpectAsync("CWD", directory, cancellationToken).ConfigureAwait(false);
            }

            return true;
        }
        catch (FileTransferException)
        {
            Close();
            return false;
        }
        catch
        {
            Close();
            throw;
        }
    }

    private async Task OpenAsync(CancellationToken cancellationToken)
    {
        int port = _settings.Port != 0 ? _settings.Port : _settings.Security == FtpSecurity.ImplicitTls ? 990 : 21;
        await ConnectSocketAsync(_socket, new DnsEndPoint(_settings.Host, port), cancellationToken).ConfigureAwait(false);
        await LogInAsync(cancellationToken).ConfigureAwait(false);
    }

    private async Task TransferOnceAsync(
        string verb,
        string? argument,
        long offset,
        bool upload,
        Func<FtpDataChannel, Task> body,
        CancellationToken cancellationToken)
    {
        Socket? listener = null;
        Socket? data = null;
        Stream? stream = null;
        bool replyPending = false;

        // A TLS 1.3 session ticket is used up by the data connection's handshake, and its successor arrives with the first thing
        // read back. A transfer that fails before then would leave no session for the next one, so it ends the connection.
        bool sessionSpent = false;
        try
        {
            if (_settings.DataConnectionMode == FtpDataConnectionMode.Passive)
            {
                data = await OpenPassiveAsync(cancellationToken).ConfigureAwait(false);
            }
            else
            {
                listener = await OpenActiveAsync(cancellationToken).ConfigureAwait(false);
            }

            if (offset > 0)
            {
                FtpReply restart = await CommandAsync("REST", offset.ToString(CultureInfo.InvariantCulture), cancellationToken).ConfigureAwait(false);
                if (restart.Code != 350)
                {
                    throw new OperationNotSupportedException("The server cannot resume a transfer.") { ReplyCode = restart.Code };
                }
            }

            await SendAsync(verb, argument, cancellationToken).ConfigureAwait(false);
            FtpReply first = await ReadReplyAsync(_settings.ReplyTimeout, cancellationToken).ConfigureAwait(false);
            if (first.IsCompletion && !upload && verb != "RETR")
            {
                return; // A listing with nothing to send: the server used no data connection.
            }

            if (!first.IsPreliminary)
            {
                throw first.ToException(verb);
            }

            replyPending = true;
            data ??= await AcceptAsync(listener!, cancellationToken).ConfigureAwait(false);
            stream = new NetworkStream(data, ownsSocket: false);
            if (UsesTls)
            {
                sessionSpent = true;
                SslStream ssl = await HandshakeAsync(stream, dataConnection: true, cancellationToken).ConfigureAwait(false);
                sessionSpent = ssl.SslProtocol == SslProtocols.Tls13;
                stream = ssl;
            }

            using (var channel = new FtpDataChannel(stream, _settings.DataTimeout, cancellationToken))
            {
                try
                {
                    await body(channel).ConfigureAwait(false);
                    await channel.FinishAsync(data, upload).ConfigureAwait(false);
                }
                finally
                {
                    sessionSpent &= !channel.HasRead;
                }
            }

            await stream.DisposeAsync().ConfigureAwait(false);
            data.Dispose();
            FtpReply final = await ReadFinalAsync(_settings.ReplyTimeout, cancellationToken).ConfigureAwait(false);
            replyPending = false;
            if (!final.IsCompletion)
            {
                throw TransferFailure(final, verb);
            }
        }
        catch (Exception e)
        {
            if (data is not null && upload)
            {
                // Reset instead of closing: an orderly end would tell the server that the file is complete.
                Abort(data);
            }

            data?.Dispose();
            listener?.Dispose();
            if (replyPending && !IsClosed)
            {
                FtpReply? refusal = await RecoverAsync().ConfigureAwait(false);
                if (refusal is { Code: >= 400 } && e is TransferProtocolException)
                {
                    CloseIf(sessionSpent);
                    throw TransferFailure(refusal, verb);
                }
            }

            CloseIf(sessionSpent);

            throw;
        }
        finally
        {
            if (stream is not null)
            {
                await stream.DisposeAsync().ConfigureAwait(false);
            }

            data?.Dispose();
            listener?.Dispose();
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (!IsClosed)
        {
            try
            {
                await WriteLineAsync("QUIT", CancellationToken.None).ConfigureAwait(false);
                await ReadReplyAsync(TimeSpan.FromSeconds(2), CancellationToken.None).ConfigureAwait(false);
            }
            catch (FileTransferException)
            {
                // The goodbye is a courtesy.
            }

            Close();
        }
    }

    public void Close()
    {
        IsClosed = true;
        ReturnSlot(Interlocked.Exchange(ref _sessionSlot, -1));
        _control.Dispose();
        _socket.Dispose();
    }

    // 522: the server would not take the data connection's TLS setup (RFC 4217 §10).
    private FileTransferException TransferFailure(FtpReply reply, string verb) =>
        reply.Code == 522 && IPAddress.TryParse(TargetHost, out _)
            ? new TransferProtocolException($"{reply.ToException(verb).Message}; a TLS session cannot be resumed when the server is named by an address; connect by host name, or set CertificateHostName.") { ReplyCode = 522 }
            : reply.ToException(verb);

    private void CloseIf(bool condition)
    {
        if (condition && !IsClosed)
        {
            Close();
        }
    }

    private static void Abort(Socket socket)
    {
        try
        {
            socket.LingerState = new LingerOption(true, 0);
        }
        catch (Exception e) when (e is SocketException or ObjectDisposedException)
        {
            // Already gone.
        }
    }

    // The platform keeps one TLS session for each exact spelling of a server's name, for the whole process: whatever else
    // connects to the name replaces it, and a TLS 1.3 ticket is used once. A data connection has to resume the session (many
    // servers insist). Host names ignore letter case (RFC 4343, RFC 6066 section 3), so each open FTP connection spells the
    // name its own way, and none as it is usually written: lower case, with capitals put in from the end.
    private string SpellHost(string host)
    {
        if (_sessionSlot < 0)
        {
            _sessionSlot = TakeSlot();
        }

        char[] name = host.ToCharArray();
        int letters = 0;
        for (int i = 0; i < name.Length; i++)
        {
            if (char.IsAsciiLetter(name[i]))
            {
                name[i] = char.ToLowerInvariant(name[i]);
                letters++;
            }
        }

        // Never 0, which is the usual spelling.
        long bits = letters == 0 ? 0 : (_sessionSlot % ((1L << Math.Min(letters, 30)) - 1)) + 1;
        for (int i = name.Length - 1; i >= 0 && bits != 0; i--)
        {
            if (char.IsAsciiLetter(name[i]))
            {
                if ((bits & 1) != 0)
                {
                    name[i] = char.ToUpperInvariant(name[i]);
                }

                bits >>= 1;
            }
        }

        return new string(name);
    }

    private static int TakeSlot()
    {
        lock (Slots)
        {
            int slot = 0;
            while (!Slots.Add(slot))
            {
                slot++;
            }

            return slot;
        }
    }

    private static void ReturnSlot(int slot)
    {
        lock (Slots)
        {
            Slots.Remove(slot);
        }
    }

    private async Task LogInAsync(CancellationToken cancellationToken)
    {
        _serverAddress = FtpWire.Unmap(((IPEndPoint)_socket.RemoteEndPoint!).Address);
        Use(new NetworkStream(_socket, ownsSocket: false));
        if (_settings.Security == FtpSecurity.ImplicitTls)
        {
            Use(await HandshakeAsync(_control, dataConnection: false, cancellationToken).ConfigureAwait(false));
        }

        FtpReply greeting = await ReadFinalAsync(_settings.ReplyTimeout, cancellationToken).ConfigureAwait(false);
        if (!greeting.IsCompletion)
        {
            throw greeting.ToException("the connection");
        }

        if (_settings.Security == FtpSecurity.ExplicitTls)
        {
            FtpReply auth = await CommandAsync("AUTH", "TLS", cancellationToken).ConfigureAwait(false);
            if (auth.Code != 234)
            {
                throw new TransferProtocolException($"The server refused TLS: {auth.Code} {auth.Text}") { ReplyCode = auth.Code };
            }

            // Anything already received would be read as if it had come through TLS.
            if (_reader.HasBufferedData)
            {
                throw new TransferProtocolException("The server sent data ahead of the TLS handshake.");
            }

            Use(await HandshakeAsync(_control, dataConnection: false, cancellationToken).ConfigureAwait(false));
        }

        if (UsesTls)
        {
            // RFC 4217 §9: a protection buffer size of 0, then private data connections.
            await ExpectAsync("PBSZ", "0", cancellationToken).ConfigureAwait(false);
            await ExpectAsync("PROT", "P", cancellationToken).ConfigureAwait(false);
        }

        FtpReply reply = await CommandAsync("USER", _settings.UserName, cancellationToken).ConfigureAwait(false);
        if (reply.Code == 331)
        {
            reply = await CommandAsync("PASS", _settings.Password, cancellationToken).ConfigureAwait(false);
        }

        if (reply.Code == 332 && _settings.Account is { } account)
        {
            reply = await CommandAsync("ACCT", account, cancellationToken).ConfigureAwait(false);
        }

        if (!reply.IsCompletion)
        {
            // The server's text is left out: it may quote what was sent.
            throw new AuthenticationFailedException($"Login failed with reply {reply.Code}.") { ReplyCode = reply.Code };
        }

        FtpReply features = await CommandAsync("FEAT", null, cancellationToken).ConfigureAwait(false);
        if (features.Code == 211)
        {
            // RFC 2389 §3.2: one feature per line, between the first and last lines of the reply.
            for (int i = 1; i < features.Lines.Count - 1; i++)
            {
                string line = features.Lines[i].Trim();
                int space = line.IndexOf(' ', StringComparison.Ordinal);
                _features.Add(space < 0 ? line : line[..space]);
            }
        }

        if (HasFeature("UTF8"))
        {
            // RFC 2640 has no switch, but several servers want this one; a refusal changes nothing.
            await CommandAsync("OPTS", "UTF8 ON", cancellationToken).ConfigureAwait(false);
        }

        await ExpectAsync("TYPE", "I", cancellationToken).ConfigureAwait(false);
        FtpReply directory = await CommandAsync("PWD", null, cancellationToken).ConfigureAwait(false);
        LoginDirectory = directory.Code == 257 ? ParseDirectory(directory.Lines[0]) : null;
    }

    // RFC 959 appendix II: the name is between quotes, a quote in it doubled.
    private static string? ParseDirectory(string text)
    {
        int start = text.IndexOf('"', StringComparison.Ordinal);
        int end = text.LastIndexOf('"');
        return start >= 0 && end > start + 1 ? text[(start + 1)..end].Replace("\"\"", "\"", StringComparison.Ordinal) : null;
    }

    private void Use(Stream stream)
    {
        _control = stream;
        _reader = new FtpReplyReader(stream, _settings.MaxReplyBytes);
    }

    private async Task ConnectSocketAsync(Socket socket, EndPoint endPoint, CancellationToken cancellationToken)
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        limit.CancelAfter(_settings.ConnectTimeout);
        try
        {
            await socket.ConnectAsync(endPoint, limit.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException e) when (!cancellationToken.IsCancellationRequested)
        {
            throw new TransferProtocolException("Connecting to the server timed out.", e);
        }
        catch (SocketException e)
        {
            throw new TransferProtocolException("Could not connect to the server.", e);
        }
    }

    private async Task<SslStream> HandshakeAsync(Stream inner, bool dataConnection, CancellationToken cancellationToken)
    {
        var options = new SslClientAuthenticationOptions
        {
            TargetHost = SpellHost(TargetHost),
            EnabledSslProtocols = _settings.TlsProtocols,
            CertificateRevocationCheckMode = _settings.CertificateRevocationCheck, // A custom chain policy carries its own.
            ClientCertificates = TlsCertificates.ForClient(_settings.ClientCertificates),
            AllowRenegotiation = false,
        };
        if (_settings.AcceptAnyCertificate)
        {
            // Only reached when the caller asked for it by name.
            bool acceptAny = _settings.AcceptAnyCertificate;
            options.RemoteCertificateValidationCallback = (_, _, _, errors) => acceptAny || errors == SslPolicyErrors.None;
        }
        else if (_settings.TrustedRoots is { } roots)
        {
            var policy = new X509ChainPolicy
            {
                TrustMode = X509ChainTrustMode.CustomRootTrust,
                RevocationMode = _settings.CertificateRevocationCheck,
            };
            policy.CustomTrustStore.AddRange(roots);
            options.CertificateChainPolicy = policy;
        }

        var ssl = new SslStream(inner, leaveInnerStreamOpen: false);
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        limit.CancelAfter(_settings.ConnectTimeout);
        try
        {
            await ssl.AuthenticateAsClientAsync(options, limit.Token).ConfigureAwait(false);
            return ssl;
        }
        catch (Exception e)
        {
            await ssl.DisposeAsync().ConfigureAwait(false);
            cancellationToken.ThrowIfCancellationRequested();
            throw e switch
            {
                AuthenticationException when !dataConnection => new AuthenticationFailedException(
                    $"The TLS handshake failed or the server's certificate was not accepted. {e.Message}",
                    e),
                AuthenticationException or IOException => new TransferProtocolException("The TLS handshake failed.", e),
                OperationCanceledException => new TransferProtocolException("The TLS handshake timed out.", e),
                _ => e,
            };
        }
    }

    private async Task<Socket> OpenPassiveAsync(CancellationToken cancellationToken)
    {
        IPEndPoint? endPoint = null;
        if (_extendedPassive)
        {
            FtpReply reply = await CommandAsync("EPSV", null, cancellationToken).ConfigureAwait(false);
            if (reply.Code == 229)
            {
                endPoint = new IPEndPoint(_serverAddress, FtpParsers.ParseExtendedPassive(reply.Lines[^1]));
            }
            else if (reply.Code >= 500 && _serverAddress.AddressFamily == AddressFamily.InterNetwork)
            {
                _extendedPassive = false; // RFC 2428 §3: an older server; PASV only speaks IPv4.
            }
            else
            {
                throw reply.ToException("EPSV");
            }
        }

        if (endPoint is null)
        {
            FtpReply reply = await CommandAsync("PASV", null, cancellationToken).ConfigureAwait(false);
            if (reply.Code != 227)
            {
                throw reply.ToException("PASV");
            }

            IPEndPoint named = FtpParsers.ParsePassive(reply.Lines[^1]);
            if (!named.Address.Equals(_serverAddress) && !named.Address.Equals(IPAddress.Any) && !_settings.ReplacePassiveAddress)
            {
                // RFC 2577: a server must not be able to aim the client at a third party.
                throw new TransferProtocolException("The server's passive reply names another host.");
            }

            endPoint = new IPEndPoint(_serverAddress, named.Port);
        }

        var socket = new Socket(endPoint.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
        try
        {
            await ConnectSocketAsync(socket, endPoint, cancellationToken).ConfigureAwait(false);
            return socket;
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }

    private async Task<Socket> OpenActiveAsync(CancellationToken cancellationToken)
    {
        IPAddress local = FtpWire.Unmap(((IPEndPoint)_socket.LocalEndPoint!).Address);
        var listener = new Socket(local.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
        try
        {
            listener.Bind(new IPEndPoint(local, 0));
            listener.Listen(1);
            int port = ((IPEndPoint)listener.LocalEndPoint!).Port;
            bool ipv4 = local.AddressFamily == AddressFamily.InterNetwork;
            FtpReply reply = await CommandAsync("EPRT", string.Create(CultureInfo.InvariantCulture, $"|{(ipv4 ? 1 : 2)}|{local}|{port}|"), cancellationToken).ConfigureAwait(false);
            if (reply.Code >= 500 && ipv4)
            {
                byte[] a = local.GetAddressBytes();
                reply = await CommandAsync("PORT", string.Create(CultureInfo.InvariantCulture, $"{a[0]},{a[1]},{a[2]},{a[3]},{port >> 8},{port & 255}"), cancellationToken).ConfigureAwait(false);
            }

            return reply.IsCompletion ? listener : throw reply.ToException("PORT");
        }
        catch
        {
            listener.Dispose();
            throw;
        }
    }

    private async Task<Socket> AcceptAsync(Socket listener, CancellationToken cancellationToken)
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        limit.CancelAfter(_settings.ConnectTimeout);
        try
        {
            for (int strangers = 0; strangers < 8; strangers++)
            {
                Socket accepted = await listener.AcceptAsync(limit.Token).ConfigureAwait(false);
                if (FtpWire.Unmap(((IPEndPoint)accepted.RemoteEndPoint!).Address).Equals(_serverAddress))
                {
                    return accepted;
                }

                accepted.Dispose();
            }
        }
        catch (OperationCanceledException e) when (!cancellationToken.IsCancellationRequested)
        {
            throw new TransferProtocolException("The server did not open the data connection.", e);
        }

        throw new TransferProtocolException("Only other hosts connected to the data port.");
    }

    /// <summary>
    /// Collects the reply to a transfer that failed on this side, then checks with NOOP that nothing else is on its way. Closes
    /// the control connection if that does not work out.
    /// </summary>
    private async Task<FtpReply?> RecoverAsync()
    {
        FtpReply? refusal = null;
        try
        {
            refusal = await ReadFinalAsync(RecoveryTimeout, CancellationToken.None).ConfigureAwait(false);
            await WriteLineAsync("NOOP", CancellationToken.None).ConfigureAwait(false);
            for (int i = 0; i < 3; i++)
            {
                // A server may follow 426 with 226; only 200 answers the NOOP.
                if ((await ReadReplyAsync(RecoveryTimeout, CancellationToken.None).ConfigureAwait(false)).Code == 200 && !_reader.HasBufferedData)
                {
                    return refusal;
                }
            }

            Close();
        }
        catch (FileTransferException)
        {
            Close();
        }

        return refusal;
    }

    private async Task SendAsync(string verb, string? argument, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (argument is not null)
        {
            CheckArgument(argument);
        }

        if (!IsClosed && _reader.HasBufferedData)
        {
            Close();
            throw new TransferProtocolException("The server sent a reply to no command.");
        }

        await WriteLineAsync(argument is null ? verb : $"{verb} {argument}", cancellationToken).ConfigureAwait(false);
    }

    private async Task WriteLineAsync(string line, CancellationToken cancellationToken)
    {
        if (IsClosed)
        {
            throw new TransferProtocolException("The connection to the server is closed.");
        }

        using var limit = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        limit.CancelAfter(_settings.ReplyTimeout);
        try
        {
            await _control.WriteAsync(FtpWire.StrictUtf8.GetBytes(line + "\r\n"), limit.Token).ConfigureAwait(false);
            await _control.FlushAsync(limit.Token).ConfigureAwait(false);
        }
        catch (Exception e) when (e is IOException or ObjectDisposedException or OperationCanceledException)
        {
            Close();
            cancellationToken.ThrowIfCancellationRequested();
            throw new TransferProtocolException("The connection to the server failed.", e);
        }
    }

    private async Task<FtpReply> ReadReplyAsync(TimeSpan timeout, CancellationToken cancellationToken)
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        limit.CancelAfter(timeout);
        try
        {
            FtpReply reply = await _reader.ReadAsync(limit.Token).ConfigureAwait(false);
            if (reply.Code == 421)
            {
                Close(); // RFC 959: the server is closing the control connection.
            }

            return reply;
        }
        catch (OperationCanceledException e)
        {
            // A reply may still be on its way, so the connection cannot be used again.
            Close();
            cancellationToken.ThrowIfCancellationRequested();
            throw new TransferProtocolException("The server did not reply in time.", e);
        }
        catch (Exception e) when (e is IOException or ObjectDisposedException)
        {
            Close();
            throw new TransferProtocolException("The connection to the server failed.", e);
        }
        catch (TransferProtocolException)
        {
            Close();
            throw;
        }
    }

    private async Task<FtpReply> ReadFinalAsync(TimeSpan timeout, CancellationToken cancellationToken)
    {
        for (int i = 0; i < 8; i++)
        {
            FtpReply reply = await ReadReplyAsync(timeout, cancellationToken).ConfigureAwait(false);
            if (!reply.IsPreliminary)
            {
                return reply;
            }
        }

        Close();
        throw new TransferProtocolException("The server sent only preliminary replies.");
    }
}
