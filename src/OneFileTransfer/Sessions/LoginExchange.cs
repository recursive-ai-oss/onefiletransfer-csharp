using RecursiveAI.OneFileTransfer.Auditing;
using RecursiveAI.OneFileTransfer.Users;

namespace RecursiveAI.OneFileTransfer.Sessions;

/// <summary>
/// The logins tried over one connection, for protocols where a client offers several public keys in turn until one fits, as
/// SSH clients do. Passwords count against the peer's back-off one by one, as with <see cref="TransferHost.LoginAsync"/>.
/// Refused public keys count together as at most one failed login, and only if the connection ends without a successful one:
/// then <see cref="Dispose"/> counts it and writes one audit record giving the number of keys refused.
/// </summary>
/// <remarks>Dispose it when the connection ends. It is safe to use from several threads.</remarks>
public sealed class LoginExchange : IDisposable
{
    private readonly TransferHost _host;
    private readonly TransferConnection _connection;
    private readonly Lock _lock = new();
    private string? _refusedName;
    private int _refused;
    private bool _loggedIn;
    private bool _ended;
    private bool _counted;

    internal LoginExchange(TransferHost host, TransferConnection connection)
    {
        _host = host;
        _connection = connection;
    }

    /// <summary>
    /// Whether a public key would be accepted, for a client that asks before signing with it. It opens nothing. A refused key
    /// is remembered for <see cref="Dispose"/>. While the peer is backing off every key is refused, as is one the
    /// authenticator could not decide on; neither of those is remembered.
    /// </summary>
    public async ValueTask<bool> CheckPublicKeyAsync(PublicKeyCredential credential, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(credential);
        try
        {
            (User? user, LoginThrottle.Attempt attempt, _) = await _host.FindUserAsync(credential, _connection, cancellationToken).ConfigureAwait(false);
            attempt.Release();
            if (user is null)
            {
                Refused(credential.UserName!);
            }

            return user is not null;
        }
        catch (AuthenticationFailedException)
        {
            return false;
        }
    }

    /// <summary>
    /// Authenticates a peer and opens its session, like <see cref="TransferHost.LoginAsync"/>, except that a refused public
    /// key is remembered for <see cref="Dispose"/> and not counted at once.
    /// </summary>
    /// <exception cref="AuthenticationFailedException">Refused, or backing off (<see cref="AuthenticationFailedException.RetryAfter"/>).</exception>
    /// <exception cref="LimitExceededException">The user has too many sessions.</exception>
    public async ValueTask<TransferSession> LoginAsync(Credential credential, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(credential);
        (User? user, LoginThrottle.Attempt attempt, long mark) = await _host.FindUserAsync(credential, _connection, cancellationToken).ConfigureAwait(false);
        if (user is null)
        {
            if (credential is not PublicKeyCredential)
            {
                throw _host.Refuse(attempt, _connection, credential.UserName);
            }

            attempt.Release();
            Refused(credential.UserName!);
            throw new AuthenticationFailedException();
        }

        attempt.Release();
        lock (_lock)
        {
            // The credential was good, whether or not there is room for another session.
            _loggedIn = true;
        }

        return await _host.OpenSessionAsync(user, _connection, mark).ConfigureAwait(false);
    }

    // A key the protocol itself refuses, counted like one no user has.
    internal void RefusePublicKey(string userName) => Refused(userName);

    /// <summary>
    /// The connection has ended. If keys were refused and nothing logged in, one failed login is counted and audited. Further
    /// calls do nothing.
    /// </summary>
    public void Dispose()
    {
        lock (_lock)
        {
            _ended = true;
            Count();
        }
    }

    private void Refused(string userName)
    {
        lock (_lock)
        {
            _refusedName ??= userName;
            _refused++;

            // An answer that arrives after the connection has gone still counts.
            if (_ended)
            {
                Count();
            }
        }
    }

    private void Count()
    {
        if (_counted || _loggedIn || _refused == 0)
        {
            return;
        }

        _counted = true;
        _host.CountFailure(_connection, _refusedName!, _refused == 1 ? "1 public key refused" : $"{_refused} public keys refused");
    }
}
