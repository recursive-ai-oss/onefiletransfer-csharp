using System.Globalization;
using System.Collections.Concurrent;
using System.Linq;
using System.Net;
using System.Runtime.CompilerServices;
using RecursiveAI.OneFileTransfer.Auditing;
using RecursiveAI.OneFileTransfer.Events;
using RecursiveAI.OneFileTransfer.Limits;
using RecursiveAI.OneFileTransfer.Stores;
using RecursiveAI.OneFileTransfer.Users;

namespace RecursiveAI.OneFileTransfer.Sessions;

/// <summary>What a <see cref="TransferHost"/> is made of.</summary>
public sealed record TransferHostSettings
{
    /// <summary>Decides who may log in. There is no default: nothing is reachable without one.</summary>
    public required IUserAuthenticator Authenticator { get; init; }

    /// <summary>Looks up access keys. When null, <see cref="Authenticator"/> is used if it implements this.</summary>
    public IAccessKeyProvider? AccessKeys { get; init; }

    /// <summary>The limits.</summary>
    public TransferLimits Limits { get; init; } = new();

    /// <summary>
    /// Endings of the names under which clients upload a file before renaming it to its own name. A <c>?</c> stands for any
    /// one character, and the comparison is case-sensitive. The default is <c>.filepart</c> (WinSCP, files over 100 kB) and
    /// <c>.????????.partial</c> (rclone over SFTP and FTP). Committing a file under such a name raises no upload event, and
    /// the pre-commit hook is given the name without the ending; renaming it to a name without one runs the hook again and
    /// raises the upload event for the new name. A file that is never renamed is therefore never announced, though it is
    /// stored and readable. Not applied to S3 and AS2, which cannot rename, nor to users without
    /// <see cref="Permissions.Delete"/>, who cannot either. Empty turns this off.
    /// </summary>
    /// <exception cref="ArgumentException">The host is given an empty ending, or one with a <c>/</c>.</exception>
    public IReadOnlyList<string> TemporaryUploadSuffixes { get; init; } = [".filepart", ".????????.partial"];

    /// <summary>The application's hooks.</summary>
    public TransferEvents Events { get; init; } = new();

    /// <summary>Receives audit records, on the thread doing the work; it should return quickly.</summary>
    public Action<AuditEvent>? Audit { get; init; }

    /// <summary>The clock.</summary>
    public TimeProvider TimeProvider { get; init; } = TimeProvider.System;
}

/// <summary>
/// The part every protocol server shares: authentication with back-off, limits, events, audit and quota accounting. Protocol
/// front ends log peers in here and then work only through the <see cref="TransferSession"/> they get back. Safe to share
/// between servers and threads.
/// </summary>
public sealed class TransferHost
{
    private const int MaxAuditTextLength = 4096;

    // Two targets on one local directory, in this host or another, count its bytes once.
    private static readonly ConcurrentDictionary<(string Directory, VirtualPath Root), UsageLedger> LocalLedgers = new();

    private readonly TransferHostSettings _settings;
    private readonly IAccessKeyProvider? _accessKeys;
    private readonly LoginThrottle _throttle;
    private readonly Lock _lock = new();
    private readonly Dictionary<string, HashSet<TransferSession>> _sessions = new(StringComparer.Ordinal);

    // When each user whose sessions were ended was last ended, so that a login checked before that opens nothing.
    private readonly Dictionary<string, long> _endedAt = new(StringComparer.Ordinal);
    private long _ends;
    private readonly Dictionary<string, int> _addresses = new(StringComparer.Ordinal);
    private readonly ConditionalWeakTable<IFileStore, ConcurrentDictionary<VirtualPath, UsageLedger>> _ledgers = [];
    private int _connections;
    private readonly HashSet<string> _handshakePeers = new(StringComparer.Ordinal);
    private DateTimeOffset _handshakeWindow;
    private long _handshakesLeftOut;

    /// <summary>Creates a host.</summary>
    public TransferHost(TransferHostSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);
        ArgumentNullException.ThrowIfNull(settings.Authenticator);
        ArgumentNullException.ThrowIfNull(settings.Limits);
        ArgumentNullException.ThrowIfNull(settings.Events);
        _settings = settings;
        TemporaryNames = new TemporaryNames(settings.TemporaryUploadSuffixes);
        _accessKeys = settings.AccessKeys ?? settings.Authenticator as IAccessKeyProvider;
        _throttle = new LoginThrottle(settings.Limits, settings.TimeProvider);
    }

    /// <summary>The limits, for the protocol servers to apply their share of.</summary>
    public TransferLimits Limits => _settings.Limits;

    internal TransferEvents Events => _settings.Events;

    internal TemporaryNames TemporaryNames { get; }

    internal TimeProvider Time => _settings.TimeProvider;

    /// <summary>Counts a new connection against the limits. Dispose the result when it closes.</summary>
    /// <exception cref="LimitExceededException">Too many connections, overall or from this address.</exception>
    public IDisposable OpenConnection(TransferConnection connection)
    {
        ArgumentNullException.ThrowIfNull(connection);
        if (TryOpenConnection(connection) is { } lease)
        {
            return lease;
        }

        Audit(connection, AuditAction.Connect, AuditOutcome.Denied, null, detail: "too many connections");
        throw new LimitExceededException("Too many connections.");
    }

    // Null when a limit is reached, for a server that may be able to make room and try again.
    internal IDisposable? TryOpenConnection(TransferConnection connection)
    {
        string? address = connection.RemoteEndPoint is { } remote ? LoginThrottle.AddressKey(remote.Address) : null;
        bool admitted;
        lock (_lock)
        {
            int fromAddress = address is null ? 0 : _addresses.GetValueOrDefault(address);
            admitted = _connections < Limits.MaxConnections && fromAddress < Limits.MaxConnectionsPerAddress;
            if (admitted)
            {
                _connections++;
                if (address is not null)
                {
                    _addresses[address] = fromAddress + 1;
                }
            }
        }

        if (!admitted)
        {
            return null;
        }

        return new Lease(() =>
        {
            lock (_lock)
            {
                _connections--;
                if (address is not null)
                {
                    Decrement(_addresses, address);
                }
            }
        });
    }

    /// <summary>Authenticates a peer and opens its session.</summary>
    /// <exception cref="AuthenticationFailedException">Refused, or backing off (<see cref="AuthenticationFailedException.RetryAfter"/>).</exception>
    /// <exception cref="LimitExceededException">
    /// The user has too many sessions; or, with <see cref="FileTransferException.ErrorCode"/> <c>ServerBusy</c>, the address had
    /// <see cref="TransferLimits.MaxConcurrentLoginsPerAddress"/> logins in progress and no place came free within
    /// <see cref="TransferLimits.LoginTimeout"/>, which counts as no failure.
    /// </exception>
    public async ValueTask<TransferSession> LoginAsync(Credential credential, TransferConnection connection, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(credential);
        ArgumentNullException.ThrowIfNull(connection);
        (User? user, LoginThrottle.Attempt attempt, long mark) = await FindUserAsync(credential, connection, cancellationToken).ConfigureAwait(false);
        if (user is null)
        {
            throw Refuse(attempt, connection, credential.UserName);
        }

        attempt.Release();
        return await OpenSessionAsync(user, connection, mark).ConfigureAwait(false);
    }

    // LoginAsync for a peer whose proof was checked under a ticket from WaitForAttemptAsync, which it still holds. Taking a
    // second ticket here would refuse it whenever other attempts from its address filled the places, and waiting for one
    // while holding the first could leave every holder waiting. The ticket is given back or failed on every path.
    internal async ValueTask<TransferSession> LoginProvenAsync(
        LoginThrottle.Attempt attempt, Credential credential, TransferConnection connection, CancellationToken cancellationToken)
    {
        long mark = EndMark;
        User? user = await AskAuthenticatorAsync(attempt, credential, connection, cancellationToken).ConfigureAwait(false);
        if (user is null)
        {
            RefuseAttempt(attempt, connection, credential.UserName!, detail: null);
            throw new AuthenticationFailedException();
        }

        attempt.Release();
        return await OpenSessionAsync(user, connection, mark).ConfigureAwait(false);
    }

    /// <summary>
    /// Starts the logins of one connection, for a client that may offer several public keys before one fits. Dispose the
    /// result when the connection ends.
    /// </summary>
    public LoginExchange BeginLoginExchange(TransferConnection connection)
    {
        ArgumentNullException.ThrowIfNull(connection);
        return new LoginExchange(this, connection);
    }

    /// <summary>
    /// Whether a public key would be accepted, for SSH clients that ask before signing. It opens nothing, and returns false
    /// while the peer is backing off. It waits for a place among the logins in progress as <see cref="LoginAsync"/> does, and
    /// returns false if none comes free.
    /// </summary>
    public async ValueTask<bool> CanLoginAsync(PublicKeyCredential credential, TransferConnection connection, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(credential);
        ArgumentNullException.ThrowIfNull(connection);
        if (credential.UserName!.Length > Limits.MaxUserNameLength)
        {
            return false;
        }

        LoginThrottle.Admission admission = await AdmitAsync(
            connection, credential.UserName, LoginThrottle.Claim.AddressAndName, cancellationToken).ConfigureAwait(false);
        if (admission.Attempt is not { } attempt)
        {
            if (admission is { RetryAfter.Ticks: 0, Gone: false })
            {
                _ = Busy(connection, credential.UserName);
            }

            return false;
        }

        try
        {
            return await _settings.Authenticator.AuthenticateAsync(credential, connection, cancellationToken).ConfigureAwait(false) is not null;
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            Audit(connection, AuditAction.Login, AuditOutcome.Failed, credential.UserName, detail: e.GetType().Name);
            ReportHandlerError(e);
            return false;
        }
        finally
        {
            attempt.Release();
        }
    }

    /// <summary>
    /// Starts an access-key login. Verify the request's signature with the returned secret, then call
    /// <see cref="AccessKeyLogin.AcceptAsync"/> or <see cref="AccessKeyLogin.Reject"/>. Disposing without either counts as a
    /// failure.
    /// </summary>
    /// <exception cref="AuthenticationFailedException">The key is unknown, or the peer is backing off.</exception>
    /// <exception cref="LimitExceededException">No place among the logins in progress came free in time, as for <see cref="LoginAsync"/>.</exception>
    public async ValueTask<AccessKeyLogin> BeginAccessKeyLoginAsync(string accessKeyId, TransferConnection connection, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(accessKeyId);
        ArgumentNullException.ThrowIfNull(connection);
        LoginThrottle.Attempt attempt = await BeginAttemptAsync(connection, accessKeyId, cancellationToken).ConfigureAwait(false);
        long mark = EndMark;
        AccessKey? key = null;
        try
        {
            if (_accessKeys is not null && accessKeyId.Length > 0)
            {
                key = await _accessKeys.FindAccessKeyAsync(accessKeyId, cancellationToken).ConfigureAwait(false);
            }
        }
        catch (FileTransferException e) when (e is PermissionDeniedException or AuthenticationFailedException)
        {
            key = null;
        }
        catch (Exception e)
        {
            throw ProviderFailed(attempt, connection, accessKeyId, e);
        }

        return key is null ? throw Refuse(attempt, connection, accessKeyId) : new AccessKeyLogin(this, key, connection, attempt, mark);
    }

    /// <summary>
    /// Refuses a peer that is backing off after failed logins, for a protocol that has to look at a whole request before it can
    /// log anyone in. Also for a login answered from a cache. Unlike the login methods it does not wait: it also refuses a peer
    /// that has as many attempts in progress as it may.
    /// </summary>
    /// <param name="connection">The peer.</param>
    /// <param name="userName">The name it claims, or an empty string when that is not yet known.</param>
    /// <exception cref="AuthenticationFailedException">Backing off; <see cref="AuthenticationFailedException.RetryAfter"/> says how long.</exception>
    public void ThrowIfBackingOff(TransferConnection connection, string userName)
    {
        if (!_throttle.MayBegin(connection.RemoteEndPoint, userName, out TimeSpan retryAfter))
        {
            throw BackingOff(connection, userName, retryAfter);
        }
    }

    // ThrowIfBackingOff for a login answered from a cache: it waits while there is no room, as a login would, taking none.
    internal async ValueTask WaitUntilMayLoginAsync(TransferConnection connection, string userName, CancellationToken cancellationToken)
    {
        LoginThrottle.Admission admission = await AdmitAsync(
            connection, userName, LoginThrottle.Claim.Nothing, cancellationToken).ConfigureAwait(false);
        if (admission.Attempt is null)
        {
            throw admission.RetryAfter > TimeSpan.Zero
                ? BackingOff(connection, userName, admission.RetryAfter)
                : Busy(connection, userName, admission.Gone);
        }
    }

    // What is left of the time to log in, less a little for the answer to get out before the server gives the peer up.
    internal TimeSpan LoginPatience(TransferConnection connection)
    {
        TimeSpan whole = Limits.LoginTimeout;
        if (whole == Timeout.InfiniteTimeSpan || connection.Arrived is not { } arrived)
        {
            return whole;
        }

        TimeSpan margin = TimeSpan.FromTicks(Math.Min(whole.Ticks / 10, TimeSpan.TicksPerSecond * 2));
        TimeSpan left = whole - margin - Time.GetElapsedTime(arrived);
        return left > TimeSpan.Zero ? left : TimeSpan.Zero;
    }

    private ValueTask<LoginThrottle.Admission> AdmitAsync(
        TransferConnection connection, string? userName, LoginThrottle.Claim claim, CancellationToken cancellationToken) =>
        _throttle.AdmitAsync(
            connection.RemoteEndPoint, userName, claim, LoginPatience(connection), connection.IsGone, cancellationToken);

    // No place came free: not a failed login, and nothing counts against anyone. A peer that has gone is not recorded.
    internal LimitExceededException Busy(TransferConnection connection, string? userName, bool gone = false)
    {
        if (!gone)
        {
            Audit(connection, AuditAction.Login, AuditOutcome.Denied, userName, detail: "server busy: no place among the logins in progress");
        }

        return new LimitExceededException("The server is busy; try again later.") { ErrorCode = BusyErrorCode };
    }

    internal const string BusyErrorCode = "ServerBusy";

    internal const string SessionLimitErrorCode = "TooManySessions";

    internal const string PendingUploadLimitErrorCode = "TooManyPendingUploads";

    // Too many right now, as against too large: the same request can succeed later, and a client has to be told so.
    internal static bool IsTryLater(Exception error) =>
        error is LimitExceededException { ErrorCode: BusyErrorCode or SessionLimitErrorCode or PendingUploadLimitErrorCode };

    internal int LoginsWaiting => _throttle.Waiting;

    // For a protocol whose peers are judged only after the fact: refuses one that is serving a wait, and nobody else.
    internal void ThrowIfBlocked(TransferConnection connection, string userName)
    {
        if (_throttle.IsBlocked(connection.RemoteEndPoint, userName, out TimeSpan retryAfter))
        {
            throw BackingOff(connection, userName, retryAfter);
        }
    }

    // A place among the verifications in progress from this address, waited for. Null when none came free in time. End it
    // with Release, or with RefuseAttempt when the peer proved not to be who it says.
    internal async ValueTask<LoginThrottle.Attempt?> WaitForAttemptAsync(
        TransferConnection connection, string userName, CancellationToken cancellationToken)
    {
        LoginThrottle.Admission admission = await AdmitAsync(
            connection, userName, LoginThrottle.Claim.Address, cancellationToken).ConfigureAwait(false);
        if (admission.Attempt is null)
        {
            if (admission.RetryAfter > TimeSpan.Zero)
            {
                throw BackingOff(connection, userName, admission.RetryAfter);
            }

            _ = Busy(connection, userName, admission.Gone);
        }

        return admission.Attempt;
    }

    internal void RefuseAttempt(LoginThrottle.Attempt attempt, TransferConnection connection, string userName, string? detail)
    {
        attempt.Fail(userName);
        Audit(connection, AuditAction.Login, AuditOutcome.Denied, userName, detail: detail);
    }

    private AuthenticationFailedException BackingOff(TransferConnection connection, string? userName, TimeSpan retryAfter)
    {
        Audit(connection, AuditAction.Login, AuditOutcome.Denied, userName, detail: "backing off");
        return new AuthenticationFailedException("Too many failed logins; try again later.") { RetryAfter = retryAfter };
    }

    /// <summary>
    /// Ends every session a user has open on this host, whichever server and protocol opened it: after removing the user,
    /// or changing a password, permissions, quota or storage, call this so that nothing carries on under the old ones.
    /// Change the provider first; a session opened after this call gets what the provider says then. The library's own
    /// providers do not call this, not even when they read a changed file again.
    /// </summary>
    /// <remarks>
    /// Each session refuses further work, its <see cref="TransferSession.Ended"/> token is cancelled and the protocol
    /// servers drop its connection, so transfers in progress stop as they do when a connection is lost: nothing half-written
    /// is published, and a partial upload is kept or discarded as after a lost connection. A login checked before the call
    /// but not finished opens no session, and a remembered HTTP login is checked again. When this returns, the ended
    /// sessions change nothing more: nothing is published, deleted, renamed, copied or created. It waits for a change that
    /// the storage target is already making, and a recursive delete or copy stops where it is. Only sessions of this host are reached, not those of another host or process. Kept
    /// uploads, pending multipart uploads and WebDAV locks stay until they expire or are removed. Each ended session is
    /// audited as <see cref="AuditAction.EndSession"/>; one event is recorded when there was none.
    /// </remarks>
    /// <param name="userName">The <see cref="User.Name"/>, compared exactly.</param>
    /// <param name="cancellationToken">
    /// Stops waiting for changes a session was already storing. The sessions are ended all the same.
    /// </param>
    /// <returns>The number of sessions ended.</returns>
    public async ValueTask<int> EndSessionsAsync(string userName, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(userName);
        TransferSession[] open;
        lock (_lock)
        {
            _endedAt[userName] = Interlocked.Increment(ref _ends);
            open = _sessions.TryGetValue(userName, out HashSet<TransferSession>? sessions) ? [.. sessions] : [];
        }

        // All are stopped before any is waited for.
        Task[] ending = [.. open.Select(session => session.EndAsync())];
        foreach (TransferSession session in open)
        {
            Audit(session.Connection, AuditAction.EndSession, AuditOutcome.Succeeded, userName);
        }

        if (open.Length == 0)
        {
            Audit(new TransferConnection("host", null, isEncrypted: false), AuditAction.EndSession, AuditOutcome.Succeeded, userName, detail: "no open session");
        }

        await Task.WhenAll(ending).WaitAsync(cancellationToken).ConfigureAwait(false);
        return open.Length;
    }

    /// <summary>
    /// Records something a protocol server refused without reaching a session, such as a message that failed its checks: an
    /// audit event, and for a failure to authenticate a failed login that counts towards back-off.
    /// </summary>
    /// <param name="connection">The peer.</param>
    /// <param name="userName">The name it claimed, or null.</param>
    /// <param name="detail">A short explanation without secrets or content, for the audit event only.</param>
    /// <param name="isAuthenticationFailure">Whether the peer failed to prove who it is.</param>
    public void ReportRefusal(TransferConnection connection, string? userName, string detail, bool isAuthenticationFailure)
    {
        ArgumentNullException.ThrowIfNull(connection);
        ArgumentNullException.ThrowIfNull(detail);
        if (isAuthenticationFailure)
        {
            _throttle.TryBegin(connection.RemoteEndPoint, userName, out _)?.Fail();
        }

        Audit(connection, isAuthenticationFailure ? AuditAction.Login : AuditAction.Upload, AuditOutcome.Denied, userName, detail: detail);
    }

    /// <summary>
    /// Records something a protocol server refused that is not a login or an upload, such as a data connection to or from the
    /// wrong address: a <see cref="AuditOutcome.Denied"/> audit event. It does not count towards login back-off.
    /// </summary>
    /// <param name="connection">The peer that was refused.</param>
    /// <param name="action">What it attempted.</param>
    /// <param name="userName">The user it was logged in as, or null.</param>
    /// <param name="detail">A short explanation without secrets or content.</param>
    public void ReportRefusal(TransferConnection connection, AuditAction action, string? userName, string detail)
    {
        ArgumentNullException.ThrowIfNull(connection);
        ArgumentNullException.ThrowIfNull(detail);
        Audit(connection, action, AuditOutcome.Denied, userName, detail: detail);
    }

    /// <summary>
    /// Records a TLS handshake that a protocol server could not complete, as an <see cref="AuditAction.Handshake"/> audit event.
    /// Anyone who can connect can cause these, so only
    /// <see cref="TransferLimits.MaxHandshakeReportsPerMinute"/> a minute are recorded, one for an address; the rest are counted
    /// and the count is added to the next one recorded.
    /// </summary>
    /// <param name="connection">The peer.</param>
    /// <param name="error">
    /// What the handshake threw. An <see cref="OperationCanceledException"/> is recorded as running out of time, so do not call
    /// this for a handshake cut off because the server is stopping.
    /// </param>
    public void ReportHandshakeFailure(TransferConnection connection, Exception error)
    {
        ArgumentNullException.ThrowIfNull(connection);
        ArgumentNullException.ThrowIfNull(error);
        if (_settings.Audit is null || Limits.MaxHandshakeReportsPerMinute <= 0)
        {
            return;
        }

        string address = connection.RemoteEndPoint is { } remote ? LoginThrottle.AddressKey(remote.Address) : string.Empty;
        long leftOut;
        lock (_lock)
        {
            DateTimeOffset now = Time.GetUtcNow();
            if (now - _handshakeWindow >= TimeSpan.FromMinutes(1) || now < _handshakeWindow)
            {
                _handshakePeers.Clear();
                _handshakeWindow = now;
            }

            // The set never holds more than the limit, whatever arrives.
            if (_handshakePeers.Count >= Limits.MaxHandshakeReportsPerMinute || !_handshakePeers.Add(address))
            {
                _handshakesLeftOut++;
                return;
            }

            leftOut = _handshakesLeftOut;
            _handshakesLeftOut = 0;
        }

        string why = error.Message;
        if (error is OperationCanceledException)
        {
            why = "timed out";
        }
        else if (error.GetBaseException() is var cause && cause != error)
        {
            why = $"{why} {cause.Message}";
        }

        if (leftOut > 0)
        {
            why = $"{why} ({leftOut.ToString(CultureInfo.InvariantCulture)} other failed handshakes were not recorded)";
        }

        Audit(connection, AuditAction.Handshake, AuditOutcome.Failed, null, detail: Clean(why));
    }

    internal AuthenticationFailedException Refuse(LoginThrottle.Attempt attempt, TransferConnection connection, string? userName)
    {
        attempt.Fail();
        Audit(connection, AuditAction.Login, AuditOutcome.Denied, userName);
        return new AuthenticationFailedException();
    }

    // mark: EndMark from before the user was looked up.
    internal async ValueTask<TransferSession> OpenSessionAsync(User user, TransferConnection connection, long mark)
    {
        var session = new TransferSession(this, user, connection);
        bool admitted = false;
        bool ended;
        lock (_lock)
        {
            ended = IsEndedSince(user.Name, mark);
            if (!ended)
            {
                if (!_sessions.TryGetValue(user.Name, out HashSet<TransferSession>? open))
                {
                    _sessions[user.Name] = open = [];
                }

                admitted = open.Count < Limits.MaxSessionsPerUser;
                if (admitted)
                {
                    open.Add(session);
                }
            }
        }

        if (ended)
        {
            Audit(connection, AuditAction.Login, AuditOutcome.Denied, user.Name, detail: "sessions ended during the login");
            throw new AuthenticationFailedException();
        }

        if (!admitted)
        {
            Audit(connection, AuditAction.Login, AuditOutcome.Denied, user.Name, detail: "too many sessions");
            throw new LimitExceededException("Too many sessions for this user.") { ErrorCode = SessionLimitErrorCode };
        }

        session.CutOffWhenEnded();
        if (!connection.IsRequestScoped)
        {
            Audit(connection, AuditAction.Login, AuditOutcome.Succeeded, user.Name, detail: connection.Negotiated);
            await NotifyAsync(Events.OnLogin, new LoginEvent(user, connection)).ConfigureAwait(false);
        }

        return session;
    }

    internal void CloseSession(TransferSession session)
    {
        lock (_lock)
        {
            if (_sessions.TryGetValue(session.User.Name, out HashSet<TransferSession>? open)
                && open.Remove(session) && open.Count == 0)
            {
                _sessions.Remove(session.User.Name);
            }
        }
    }

    internal long EndMark => Interlocked.Read(ref _ends);

    internal bool EndedSince(string userName, long mark)
    {
        lock (_lock)
        {
            return IsEndedSince(userName, mark);
        }
    }

    private bool IsEndedSince(string userName, long mark) => _endedAt.TryGetValue(userName, out long at) && at > mark;

    internal UsageLedger LedgerFor(User user) =>
        user.Store is LocalFileStore local
            ? LocalLedgers.GetOrAdd(
                (OperatingSystem.IsWindows() ? local.RootDirectory.ToUpperInvariant() : local.RootDirectory, user.Root),
                static _ => new UsageLedger())
            : _ledgers.GetValue(user.Store, static _ => new ConcurrentDictionary<VirtualPath, UsageLedger>()).GetOrAdd(user.Root, static _ => new UsageLedger());

    internal async ValueTask NotifyAsync<T>(Func<T, CancellationToken, ValueTask>? handler, T notification)
        where T : TransferEvent
    {
        if (handler is null)
        {
            return;
        }

        try
        {
            // The action has happened, so a peer going away must not stop the application from hearing of it.
            await handler(notification, CancellationToken.None).ConfigureAwait(false);
        }
        catch (Exception e)
        {
            Audit(notification.Connection, AuditAction.Handler, AuditOutcome.Failed, notification.User.Name, detail: e.GetType().Name);
            ReportHandlerError(e);
        }
    }

    internal void Audit(
        TransferConnection connection,
        AuditAction action,
        AuditOutcome outcome,
        string? userName,
        string? path = null,
        string? targetPath = null,
        long bytes = 0,
        string? detail = null)
    {
        if (_settings.Audit is null)
        {
            return;
        }

        var record = new AuditEvent
        {
            Time = Time.GetUtcNow(),
            Action = action,
            Outcome = outcome,
            Protocol = connection.Protocol,
            RemoteEndPoint = connection.RemoteEndPoint,
            UserName = Clean(userName),
            Path = Clean(path),
            TargetPath = Clean(targetPath),
            Bytes = bytes,
            Detail = detail,
            ConnectionId = connection.ConnectionId,
        };
        try
        {
            _settings.Audit(record);
        }
        catch (Exception e)
        {
            ReportHandlerError(e);
        }
    }

    // Peer-supplied text must not be able to forge log lines.
    private static string? Clean(string? text)
    {
        if (text is null)
        {
            return null;
        }

        ReadOnlySpan<char> part = text.AsSpan(0, Math.Min(text.Length, MaxAuditTextLength));
        return string.Create(part.Length, part.ToString(), static (to, from) =>
        {
            for (int i = 0; i < to.Length; i++)
            {
                to[i] = char.IsControl(from[i]) || from[i] is '\u2028' or '\u2029' ? '?' : from[i];
            }
        });
    }

    private static void Decrement(Dictionary<string, int> counts, string key)
    {
        int left = counts.GetValueOrDefault(key) - 1;
        if (left <= 0)
        {
            counts.Remove(key);
        }
        else
        {
            counts[key] = left;
        }
    }

    internal void ReportHandlerError(Exception error)
    {
        try
        {
            (Events.OnHandlerError ?? ErrorReport.ToStandardError)(error);
        }
        catch (Exception)
        {
            // There is nowhere left to report to.
        }
    }

    // Asks the authenticator under the throttle. A null user is a refusal that the caller records; the caller ends the attempt.
    // mark: EndMark from after the wait for a place, before the user is looked up.
    internal async ValueTask<(User? User, LoginThrottle.Attempt Attempt, long Mark)> FindUserAsync(
        Credential credential, TransferConnection connection, CancellationToken cancellationToken)
    {
        LoginThrottle.Attempt attempt = await BeginAttemptAsync(connection, credential.UserName, cancellationToken).ConfigureAwait(false);
        long mark = EndMark;
        return (await AskAuthenticatorAsync(attempt, credential, connection, cancellationToken).ConfigureAwait(false), attempt, mark);
    }

    // Null when the provider refuses. A provider that fails gives the ticket back.
    private async ValueTask<User?> AskAuthenticatorAsync(
        LoginThrottle.Attempt attempt, Credential credential, TransferConnection connection, CancellationToken cancellationToken)
    {
        connection.Patience = LoginPatience(connection);
        try
        {
            return await _settings.Authenticator.AuthenticateAsync(credential, connection, cancellationToken).ConfigureAwait(false);
        }
        catch (LimitExceededException e) when (e.ErrorCode == BusyErrorCode)
        {
            // No turn to check the password came free: not a failed login.
            attempt.Release();
            throw Busy(connection, credential.UserName, connection.IsGone?.Invoke() == true);
        }
        catch (FileTransferException e) when (e is PermissionDeniedException or AuthenticationFailedException)
        {
            return null;
        }
        catch (Exception e)
        {
            throw ProviderFailed(attempt, connection, credential.UserName, e);
        }
    }

    // A failed login found out after the fact.
    internal void CountFailure(TransferConnection connection, string userName, string detail)
    {
        _throttle.Fail(connection.RemoteEndPoint, userName);
        Audit(connection, AuditAction.Login, AuditOutcome.Denied, userName, detail: detail);
    }

    private async ValueTask<LoginThrottle.Attempt> BeginAttemptAsync(
        TransferConnection connection, string? userName, CancellationToken cancellationToken)
    {
        if (userName?.Length > Limits.MaxUserNameLength)
        {
            // Counted against the address alone, so an oversized name is not stored anywhere.
            LoginThrottle.Attempt? oversized = _throttle.TryBegin(connection.RemoteEndPoint, null, out _);
            oversized?.Fail();
            Audit(connection, AuditAction.Login, AuditOutcome.Denied, null, detail: "user name too long");
            throw new AuthenticationFailedException();
        }

        LoginThrottle.Admission admission = await AdmitAsync(
            connection, userName, LoginThrottle.Claim.AddressAndName, cancellationToken).ConfigureAwait(false);
        return admission.Attempt ?? throw (admission.RetryAfter > TimeSpan.Zero
            ? BackingOff(connection, userName, admission.RetryAfter)
            : (FileTransferException)Busy(connection, userName, admission.Gone));
    }

    private Exception ProviderFailed(LoginThrottle.Attempt attempt, TransferConnection connection, string? userName, Exception error)
    {
        attempt.Release();
        Audit(connection, AuditAction.Login, AuditOutcome.Failed, userName, detail: error.GetType().Name);
        if (error is not OperationCanceledException)
        {
            ReportHandlerError(error);
        }

        return error is OperationCanceledException ? error : new AuthenticationFailedException("Authentication is not available.", error);
    }

    private sealed class Lease(Action release) : IDisposable
    {
        private Action? _release = release;

        public void Dispose() => Interlocked.Exchange(ref _release, null)?.Invoke();
    }
}

/// <summary>An access-key login waiting for the request's signature to be checked.</summary>
public sealed class AccessKeyLogin : IDisposable
{
    private readonly TransferHost _host;
    private readonly AccessKey _key;
    private readonly TransferConnection _connection;
    private LoginThrottle.Attempt? _attempt;

    private readonly long _mark;

    internal AccessKeyLogin(TransferHost host, AccessKey key, TransferConnection connection, LoginThrottle.Attempt attempt, long mark)
    {
        _mark = mark;
        _host = host;
        _key = key;
        _connection = connection;
        _attempt = attempt;
    }

    /// <summary>The secret to verify the signature with, in fixed time. Never log it.</summary>
    public string SecretAccessKey => _key.SecretAccessKey;

    /// <summary>The user the key signs for.</summary>
    public User User => _key.User;

    /// <summary>The signature was good: opens the session. Call once, and only after verifying.</summary>
    public ValueTask<TransferSession> AcceptAsync()
    {
        LoginThrottle.Attempt attempt = Interlocked.Exchange(ref _attempt, null) ?? throw new InvalidOperationException("The login has already ended.");
        attempt.Release();
        return _host.OpenSessionAsync(_key.User, _connection, _mark);
    }

    /// <summary>The signature was bad. Records the failure and returns the exception to throw.</summary>
    public AuthenticationFailedException Reject()
    {
        LoginThrottle.Attempt attempt = Interlocked.Exchange(ref _attempt, null) ?? throw new InvalidOperationException("The login has already ended.");
        return _host.Refuse(attempt, _connection, _key.AccessKeyId);
    }

    /// <inheritdoc/>
    public void Dispose()
    {
        if (_attempt is not null)
        {
            Reject();
        }
    }
}
