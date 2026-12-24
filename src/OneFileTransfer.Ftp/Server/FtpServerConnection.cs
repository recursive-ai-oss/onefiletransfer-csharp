using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Text;
using RecursiveAI.OneFileTransfer.Sessions;
using RecursiveAI.OneFileTransfer.Users;

namespace RecursiveAI.OneFileTransfer.Ftp.Server;

internal readonly record struct Reply(int Code, string Text);

/// <summary>One control connection: its command loop and state. Data transfers are in the other part of the class.</summary>
internal sealed partial class FtpServerConnection : IAsyncDisposable
{
    // Guesses allowed on one connection; the host's back-off applies across connections.
    private const int MaxLoginFailures = 3;

    private const string Protocol = "ftp";

    // How long after a transfer a stopping server still answers questions about it.
    private static readonly TimeSpan Farewell = TimeSpan.FromSeconds(2);

    private readonly FtpServerSettings _settings;
    private readonly TransferHost _host;
    private readonly Socket _socket;
    private readonly IPEndPoint _remote;
    private readonly IPAddress _localAddress;
    private readonly IPAddress _peerAddress;
    private readonly CancellationToken _stopping;

    // Cancelled when the server cuts everything off, or the application ends this user's sessions.
    private readonly CancellationTokenSource _cut;
    private readonly CancellationToken _abort;
    private readonly CancellationToken _forced;
    private CancellationTokenRegistration _ended;

    // Bounds what the connection is waiting for: the time to log in before login, the server stopping always.
    private readonly CancellationTokenSource _waiting;
    private readonly EndTrackingStream _transport;
    private readonly CommandReader _reader;

    private Stream _control;
    private SslStream? _tls;
    private TransferSession? _session;
    private string? _userName;
    private int _loginFailures;
    private VirtualPath _directory;
    private bool _bufferSizeSet;
    private bool _protected;
    private bool _extendedPassiveOnly;
    private DataChannel? _data;
    private long _restart;
    private VirtualPath? _renameFrom;
    private VirtualPath? _shortSize;
    private MlsdFacts _facts = MlsdFacts.All;
    private Task<CommandLine>? _pending;
    private long _arrived;
    private bool _closing;

    // When the last data transfer got its final reply, as a Stopwatch timestamp.
    private long? _transferEnded;

    public FtpServerConnection(FtpServer server, Socket socket, CancellationToken stopping, CancellationToken abort)
    {
        _settings = server.Settings;
        _host = _settings.Host;
        _socket = socket;
        _remote = (IPEndPoint)socket.RemoteEndPoint!;
        _peerAddress = FtpWire.Unmap(_remote.Address);
        _localAddress = FtpWire.Unmap(((IPEndPoint)socket.LocalEndPoint!).Address);
        _stopping = stopping;
        _cut = CancellationTokenSource.CreateLinkedTokenSource(abort);
        _abort = _cut.Token;
        _forced = abort;
        _waiting = CancellationTokenSource.CreateLinkedTokenSource(stopping, _abort);
        _transport = new EndTrackingStream(new NetworkStream(socket, ownsSocket: false));
        _control = _transport;
        _reader = new CommandReader(_control, _host.Limits.MaxCommandBytes);
    }

    private TimeSpan IdleTimeout => _host.Limits.IdleTimeout;

    public async Task RunAsync()
    {
        _socket.NoDelay = true;

        // A client may send the Telnet Data Mark before ABOR as urgent data; keep it in the stream where it can be skipped.
        _socket.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.OutOfBandInline, true);
        IDisposable lease;
        try
        {
            lease = _host.OpenConnection(new TransferConnection(Protocol, _remote, isEncrypted: false));
        }
        catch (LimitExceededException)
        {
            if (!_settings.ImplicitTls)
            {
                await ReplyAsync(421, "Too many connections; try again later.").ConfigureAwait(false);
                await CloseAsync().ConfigureAwait(false);
            }

            return;
        }

        using (lease)
        {
            // Also covers the TLS handshake, so a client that stalls in it cannot hold the connection.
            _arrived = _host.Time.GetTimestamp();
            _waiting.CancelAfter(_host.Limits.LoginTimeout);
            if (_settings.ImplicitTls)
            {
                await SecureControlAsync(_waiting.Token).ConfigureAwait(false);
                _protected = true;
            }

            await ReplyAsync(220, "FTP server ready.").ConfigureAwait(false);
            while (!_closing)
            {
                CommandLine line;
                try
                {
                    line = await NextCommandAsync().ConfigureAwait(false);
                }
                catch (Exception e) when (e is TimeoutException or OperationCanceledException)
                {
                    string why = _session is { Ended.IsCancellationRequested: true } ? "The session has been ended."
                        : _stopping.IsCancellationRequested || _abort.IsCancellationRequested ? "The server is shutting down."
                        : "Timed out.";
                    await ReplyAsync(421, why).ConfigureAwait(false);
                    break;
                }

                if (line.Status == CommandLineStatus.EndOfStream)
                {
                    break;
                }

                // RFC 959: 421 may answer any command once the server knows it must shut down. Section 5.4 makes the dialogue
                // alternate, so it is not sent unasked while a client that has just transferred a file is about to ask after it.
                if (_stopping.IsCancellationRequested && !IsFollowUp(line))
                {
                    await ReplyAsync(421, "The server is shutting down.").ConfigureAwait(false);
                    break;
                }

                await ExecuteAsync(line).ConfigureAwait(false);
            }

            await CloseAsync().ConfigureAwait(false);
        }
    }

    // What a client asks about a file it has just sent, and leaving.
    private static bool IsFollowUp(CommandLine line) =>
        line.Status == CommandLineStatus.Line && line.Verb is "SIZE" or "MDTM" or "MFMT" or "MLST" or "NOOP" or "QUIT";

    /// <summary>
    /// Reads the next command. Throws <see cref="TimeoutException"/> or <see cref="OperationCanceledException"/> when the
    /// connection is to end with 421: idle too long, or the server stopping.
    /// </summary>
    private async Task<CommandLine> NextCommandAsync()
    {
        Task<CommandLine> pending = _pending ??= _reader.ReadAsync(_abort).AsTask();
        if (!_stopping.IsCancellationRequested)
        {
            try
            {
                CommandLine next = await pending.WaitAsync(_session is null ? Timeout.InfiniteTimeSpan : IdleTimeout, _waiting.Token).ConfigureAwait(false);
                _pending = null;
                return next;
            }
            catch (OperationCanceledException) when (_stopping.IsCancellationRequested && !_abort.IsCancellationRequested)
            {
                // Stopping is handled below.
            }
        }

        // A client that has just finished a transfer may still check on it, until a fixed time after the transfer so that it
        // cannot keep the connection open. Any other is told at once.
        TimeSpan left = _transferEnded is { } ended ? Farewell - Stopwatch.GetElapsedTime(ended) : TimeSpan.Zero;
        if (left <= TimeSpan.Zero)
        {
            throw new TimeoutException();
        }

        CommandLine line = await pending.WaitAsync(left, _abort).ConfigureAwait(false);
        _pending = null;
        return line;
    }

    public async ValueTask DisposeAsync()
    {
        // Waits for a cut that is running, before what it cancels is disposed.
        await _ended.DisposeAsync().ConfigureAwait(false);
        _data?.Dispose();
        if (_session is not null)
        {
            await _session.DisposeAsync().ConfigureAwait(false);
        }

        if (_tls is not null)
        {
            await _tls.DisposeAsync().ConfigureAwait(false);
        }

        await _transport.DisposeAsync().ConfigureAwait(false);
        _waiting.Dispose();
        _cut.Dispose();
    }

    private async Task CloseAsync()
    {
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(2));
        if (_tls is not null)
        {
            await _tls.ShutdownAsync().WaitAsync(limit.Token).ConfigureAwait(false);
        }

        _socket.Shutdown(SocketShutdown.Send);
        if (_pending is null)
        {
            await DataConnection.DrainAsync(_socket, limit.Token).ConfigureAwait(false);
        }
    }

    private async Task SecureControlAsync(CancellationToken cancellationToken)
    {
        _tls = new SslStream(_transport, leaveInnerStreamOpen: true);
        _control = _tls;

        // Before the handshake: anything already buffered was sent in clear text.
        _reader.Reset(_tls);
        try
        {
            await _tls.AuthenticateAsServerAsync(_settings.Tls!.CreateServerOptions(), cancellationToken).ConfigureAwait(false);
        }
        catch (Exception e) when (e is AuthenticationException or IOException or OperationCanceledException
            && !_stopping.IsCancellationRequested && !_abort.IsCancellationRequested)
        {
            _host.ReportHandshakeFailure(new TransferConnection(Protocol, _remote, isEncrypted: false), e);
            throw;
        }
    }

    private ValueTask ReplyAsync(Reply reply) => ReplyAsync(reply.Code, reply.Text);

    private ValueTask ReplyAsync(int code, string text) => SendControlAsync(string.Create(CultureInfo.InvariantCulture, $"{code} {text}\r\n"));

    /// <summary>A multi-line reply (RFC 959 section 4.2). Lines in the middle start with a space so none can pass for the last.</summary>
    private ValueTask ReplyAsync(int code, string first, IEnumerable<string> lines, string last)
    {
        var reply = new StringBuilder().Append(CultureInfo.InvariantCulture, $"{code}-{first}\r\n");
        foreach (string line in lines)
        {
            reply.Append(' ').Append(line).Append("\r\n");
        }

        return SendControlAsync(reply.Append(CultureInfo.InvariantCulture, $"{code} {last}\r\n").ToString());
    }

    private async ValueTask SendControlAsync(string text)
    {
        using var limit = new CancellationTokenSource(IdleTimeout);
        await _control.WriteAsync(Encoding.UTF8.GetBytes(text), limit.Token).ConfigureAwait(false);
    }

    private async Task ExecuteAsync(CommandLine line)
    {
        if (line.Status == CommandLineStatus.TooLong)
        {
            await ReplyAsync(500, "Command line too long.").ConfigureAwait(false);
            _closing = true;
            return;
        }

        if (line.Status == CommandLineStatus.NotUtf8)
        {
            await ReplyAsync(501, "The command is not valid UTF-8.").ConfigureAwait(false);
            return;
        }

        string verb = line.Verb;
        string argument = line.Argument;

        // RFC 3659 section 5: a restart point is for the transfer that follows it, so any other business drops it.
        if (verb is not ("RETR" or "STOR" or "APPE" or "REST" or "PASV" or "EPSV" or "PORT" or "EPRT" or "TYPE" or "MODE" or "STRU"
            or "SIZE" or "MDTM" or "NOOP" or "PBSZ" or "PROT" or "OPTS" or "STAT" or "PWD" or "ALLO"))
        {
            _restart = 0;
        }

        if (verb is not ("RNTO" or "NOOP"))
        {
            _renameFrom = null;
        }

        try
        {
            if (_session is null)
            {
                await ExecuteBeforeLoginAsync(verb, argument).ConfigureAwait(false);
            }
            else
            {
                await ExecuteAfterLoginAsync(verb, argument, _session).ConfigureAwait(false);
            }
        }
        catch (FileTransferException e)
        {
            await ReplyAsync(ReplyFor(e)).ConfigureAwait(false);
        }
        catch (Exception e) when (e is not (IOException or SocketException or OperationCanceledException or ObjectDisposedException or AuthenticationException or TimeoutException))
        {
            _host.ReportHandlerError(e);
            await ReplyAsync(451, "The command failed.").ConfigureAwait(false);
        }
    }

    private async Task ExecuteBeforeLoginAsync(string verb, string argument)
    {
        if (await ExecuteAnytimeAsync(verb, argument).ConfigureAwait(false))
        {
            return;
        }

        switch (verb)
        {
            case "USER":
                await UserAsync(argument).ConfigureAwait(false);
                break;
            case "PASS":
                await PassAsync(argument).ConfigureAwait(false);
                break;
            case "AUTH":
                await AuthAsync(argument).ConfigureAwait(false);
                break;
            case "HOST":
                // RFC 7151. There is one virtual host, so any name is it.
                if (_userName is not null)
                {
                    await ReplyAsync(503, "HOST must come before USER.").ConfigureAwait(false);
                }
                else if (argument.Length is 0 or > 255 || argument.Contains(' ', StringComparison.Ordinal))
                {
                    await ReplyAsync(501, "Not a host name.").ConfigureAwait(false);
                }
                else
                {
                    await ReplyAsync(220, "Host accepted.").ConfigureAwait(false);
                }

                break;
            case "":
                await ReplyAsync(500, "Unknown command.").ConfigureAwait(false);
                break;
            default:
                await ReplyAsync(530, "Log in first.").ConfigureAwait(false);
                break;
        }
    }

    private async Task<bool> ExecuteAnytimeAsync(string verb, string argument)
    {
        switch (verb)
        {
            case "QUIT":
                await ReplyAsync(221, "Goodbye.").ConfigureAwait(false);
                _closing = true;
                return true;
            case "NOOP":
                await ReplyAsync(200, "OK.").ConfigureAwait(false);
                return true;
            case "SYST":
                await ReplyAsync(215, "UNIX Type: L8").ConfigureAwait(false);
                return true;
            case "FEAT":
                await FeaturesAsync().ConfigureAwait(false);
                return true;
            case "OPTS":
                await OptionsAsync(argument).ConfigureAwait(false);
                return true;
            case "HELP":
                await ReplyAsync(214, "See RFC 959, 2389, 2428, 3659 and 4217.").ConfigureAwait(false);
                return true;
            case "PBSZ":
                await PbszAsync(argument).ConfigureAwait(false);
                return true;
            case "PROT":
                await ProtAsync(argument).ConfigureAwait(false);
                return true;
            case "CCC":
                await ReplyAsync(_tls is null ? 533 : 534, "The control connection stays as it is.").ConfigureAwait(false);
                return true;
            case "REIN":
                // RFC 4217 section 13 requires REIN to drop TLS, which is not offered.
                await ReplyAsync(502, "REIN is not supported; reconnect.").ConfigureAwait(false);
                return true;
            default:
                return false;
        }
    }

    private async Task UserAsync(string name)
    {
        _userName = null;
        if (_tls is null && !_settings.AllowPlaintextLogin)
        {
            await ReplyAsync(530, "Logging in needs TLS; send AUTH TLS first.").ConfigureAwait(false);
        }
        else if (!_settings.AllowAnonymous && (name.Equals("anonymous", StringComparison.OrdinalIgnoreCase) || name.Equals("ftp", StringComparison.OrdinalIgnoreCase)))
        {
            await ReplyAsync(530, "Anonymous logins are not accepted.").ConfigureAwait(false);
        }
        else if (name.Length == 0)
        {
            await ReplyAsync(501, "A user name is required.").ConfigureAwait(false);
        }
        else
        {
            // The same reply for every name, so that names cannot be probed.
            _userName = name;
            await ReplyAsync(331, "Password required.").ConfigureAwait(false);
        }
    }

    private async Task PassAsync(string password)
    {
        if (_userName is not { } name)
        {
            await ReplyAsync(503, "Send USER first.").ConfigureAwait(false);
            return;
        }

        _userName = null;
        var connection = new TransferConnection(Protocol, _remote, _tls is not null)
        {
            IsGone = () => SocketAbort.IsClosedByPeer(_socket),
            Arrived = _arrived,
            Forced = _forced,
        };
        try
        {
            _session = await _host.LoginAsync(new PasswordCredential(name, password), connection, _waiting.Token).ConfigureAwait(false);
        }
        catch (AuthenticationFailedException)
        {
            if (++_loginFailures >= MaxLoginFailures)
            {
                await ReplyAsync(421, "Too many failed logins.").ConfigureAwait(false);
                _closing = true;
                return;
            }

            await ReplyAsync(530, "Login incorrect.").ConfigureAwait(false);
            return;
        }
        catch (LimitExceededException e)
        {
            await ReplyAsync(421, e.ErrorCode == TransferHost.BusyErrorCode ? "The server is busy; try again later." : "Too many sessions for this user.").ConfigureAwait(false);
            _closing = true;
            return;
        }

        // As when the server cuts it off: whatever the connection is doing stops.
        _ended = _session.Ended.UnsafeRegister(static state => ((CancellationTokenSource)state!).Cancel(), _cut);
        _waiting.CancelAfter(Timeout.InfiniteTimeSpan);
        await ReplyAsync(230, "Logged in.").ConfigureAwait(false);
    }

    private async Task AuthAsync(string mechanism)
    {
        if (_settings.Tls is null)
        {
            await ReplyAsync(502, "TLS is not available.").ConfigureAwait(false);
        }
        else if (_tls is not null)
        {
            await ReplyAsync(503, "TLS is already on.").ConfigureAwait(false);
        }
        else if (!mechanism.Equals("TLS", StringComparison.OrdinalIgnoreCase) && !mechanism.Equals("TLS-C", StringComparison.OrdinalIgnoreCase))
        {
            await ReplyAsync(504, "Only AUTH TLS is supported.").ConfigureAwait(false);
        }
        else
        {
            await ReplyAsync(234, "Start the TLS handshake.").ConfigureAwait(false);

            // RFC 4217 section 4: what was said before TLS does not carry over.
            _userName = null;
            _bufferSizeSet = false;
            _protected = false;
            _data?.Dispose();
            _data = null;
            _restart = 0;
            await SecureControlAsync(_waiting.Token).ConfigureAwait(false);
        }
    }

    private async Task PbszAsync(string size)
    {
        if (_tls is null)
        {
            await ReplyAsync(503, "Send AUTH TLS first.").ConfigureAwait(false);
        }
        else if (!uint.TryParse(size, NumberStyles.None, CultureInfo.InvariantCulture, out _))
        {
            await ReplyAsync(501, "Not a buffer size.").ConfigureAwait(false);
        }
        else
        {
            _bufferSizeSet = true;
            await ReplyAsync(200, "PBSZ=0").ConfigureAwait(false);
        }
    }

    private async Task ProtAsync(string level)
    {
        if (_tls is null || !_bufferSizeSet)
        {
            await ReplyAsync(503, "Send AUTH TLS and PBSZ first.").ConfigureAwait(false);
            return;
        }

        switch (level.ToUpperInvariant())
        {
            case "P":
                _protected = true;
                await ReplyAsync(200, "Data connections are protected.").ConfigureAwait(false);
                break;
            case "C" when _settings.AllowClearDataConnections:
                _protected = false;
                await ReplyAsync(200, "Data connections are clear.").ConfigureAwait(false);
                break;
            case "C":
                await ReplyAsync(534, "Clear data connections are not allowed.").ConfigureAwait(false);
                break;
            case "S" or "E":
                await ReplyAsync(536, "TLS offers PROT P and PROT C only.").ConfigureAwait(false);
                break;
            default:
                await ReplyAsync(504, "Unknown protection level.").ConfigureAwait(false);
                break;
        }
    }

    private ValueTask FeaturesAsync()
    {
        List<string> features = ["EPRT", "EPSV", "HOST", "MDTM", "MLST type*;size*;modify*;perm*;", "REST STREAM", "SIZE", "TVFS", "UTF8"];

        // Whether times can be set depends on the user's storage, which is known only after login.
        if (_session is { CanSetLastModified: true })
        {
            features.Insert(features.IndexOf("MDTM") + 1, "MFMT");
        }

        if (_settings.Tls is not null)
        {
            features.InsertRange(0, _settings.ImplicitTls ? ["PBSZ", "PROT"] : ["AUTH TLS", "PBSZ", "PROT"]);
        }

        return ReplyAsync(211, "Features:", features, "End");
    }

    private async Task OptionsAsync(string argument)
    {
        int space = argument.IndexOf(' ', StringComparison.Ordinal);
        string command = (space < 0 ? argument : argument[..space]).ToUpperInvariant();
        string value = space < 0 ? "" : argument[(space + 1)..];
        if (command is "UTF8" or "UTF-8" && (value.Length == 0 || value.Equals("ON", StringComparison.OrdinalIgnoreCase)))
        {
            await ReplyAsync(200, "UTF-8 is always on.").ConfigureAwait(false);
        }
        else if (command == "MLST")
        {
            // RFC 3659 section 7.9: unknown facts are ignored.
            var facts = MlsdFacts.None;
            var chosen = new StringBuilder();
            foreach (string name in value.Split(';', StringSplitOptions.RemoveEmptyEntries))
            {
                MlsdFacts fact = name.ToUpperInvariant() switch
                {
                    "TYPE" => MlsdFacts.Type,
                    "SIZE" => MlsdFacts.Size,
                    "MODIFY" => MlsdFacts.Modify,
                    "PERM" => MlsdFacts.Perm,
                    _ => MlsdFacts.None,
                };
                if (fact != MlsdFacts.None && !facts.HasFlag(fact))
                {
                    facts |= fact;
                    chosen.Append(CultureInfo.InvariantCulture, $"{name.ToUpperInvariant()};");
                }
            }

            _facts = facts;
            await ReplyAsync(200, $"MLST OPTS {chosen}").ConfigureAwait(false);
        }
        else
        {
            await ReplyAsync(501, "Unsupported option.").ConfigureAwait(false);
        }
    }

    // Fixed texts: an exception's own message may describe the storage behind the server.
    private static Reply ReplyFor(FileTransferException e) => e switch
    {
        PermissionDeniedException => new(550, "Permission denied."),
        PathNotFoundException => new(550, "No such file or directory."),
        PathConflictException => new(550, "The target exists, has the wrong kind or is not empty."),
        QuotaExceededException => new(552, "The storage quota would be exceeded."),
        LimitExceededException => new(552, "A server limit would be exceeded."),
        UploadRejectedException => new(550, "The upload was rejected."),
        TransferProtocolException => new(550, "The transfer could not be completed."),
        OperationNotSupportedException => new(504, "The storage does not support this."),
        AuthenticationFailedException => new(530, "Login incorrect."),
        _ => new(451, "The storage operation failed."),
    };
}
