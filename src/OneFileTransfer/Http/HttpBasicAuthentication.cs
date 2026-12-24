using System.Security.Cryptography;
using System.Linq;
using System.Text;
using System.Text.Unicode;
using RecursiveAI.OneFileTransfer.Sessions;
using RecursiveAI.OneFileTransfer.Users;

namespace RecursiveAI.OneFileTransfer.Http;

/// <summary>
/// Basic authentication (RFC 7617) through a <see cref="TransferHost"/>, for protocols whose clients send the password with
/// every request. An accepted login is remembered for <see cref="CredentialCacheLifetime"/>, so that the deliberately slow
/// password check runs once and not once per request. Only a keyed hash of the credentials is kept, under a random key that
/// never leaves this object; refusals are not remembered; and a remembered login is still refused while the address or name
/// is backing off. Safe to use from any thread; make one per server.
/// </summary>
public sealed class HttpBasicAuthentication
{
    private const int MaxCachedLogins = 10_000;

    private readonly TransferHost _host;
    private readonly byte[] _key = RandomNumberGenerator.GetBytes(32);
    private readonly Lock _lock = new();
    private readonly Dictionary<byte[], Accepted> _accepted = new(DigestComparer.Instance);
    private readonly Dictionary<byte[], Gate> _gates = new(DigestComparer.Instance);
    private long _generation;

    /// <summary>Authenticates against <paramref name="host"/>.</summary>
    public HttpBasicAuthentication(TransferHost host)
    {
        ArgumentNullException.ThrowIfNull(host);
        _host = host;
    }

    /// <summary>The realm named in the challenge; <c>files</c>.</summary>
    /// <exception cref="ArgumentException">The realm holds a quote, a backslash or a character outside printable ASCII.</exception>
    public string Realm
    {
        get => field;
        init
        {
            ArgumentNullException.ThrowIfNull(value);
            if (value.AsSpan().ContainsAnyExceptInRange(' ', '~') || value.AsSpan().ContainsAny('"', '\\'))
            {
                throw new ArgumentException("The realm must be printable ASCII without quotes or backslashes.", nameof(value));
            }

            field = value;
        }
    } = "files";

    /// <summary>
    /// Accepts Basic credentials on connections without TLS; false. Anyone on the network path can then read the passwords.
    /// Set it only behind a proxy that ends TLS on the same machine, or for testing.
    /// </summary>
    public bool AllowBasicOverPlaintext { get; init; }

    /// <summary>
    /// How long an accepted user name and password are taken without asking the provider again; 30 seconds. It is counted from
    /// the check, not from the last use, and is therefore the longest a changed password, a removed user or changed permissions
    /// go unnoticed, on top of the provider's own delay. Zero asks the provider on every request.
    /// </summary>
    public TimeSpan CredentialCacheLifetime { get; init; } = TimeSpan.FromSeconds(30);

    /// <summary>Forgets every remembered login, so that the next request of each asks the provider.</summary>
    public void ForgetCredentials()
    {
        lock (_lock)
        {
            _generation++;
            _accepted.Clear();
        }
    }

    /// <summary>
    /// Logs a request in. Returns the session, which the caller disposes, or null after setting the reply: 401 with a challenge
    /// when credentials are missing or wrong, 429 with <c>Retry-After</c> while backing off, 503 when the user has too many
    /// requests open, and 403 without a challenge on a connection where Basic is not allowed.
    /// </summary>
    /// <param name="exchange">The request.</param>
    /// <param name="protocol">A short protocol name for audit events.</param>
    /// <param name="cancellationToken">Cancels the login.</param>
    /// <exception cref="TransferProtocolException">The request has more than one <c>Authorization</c> field.</exception>
    public async ValueTask<TransferSession?> AuthenticateAsync(HttpExchange exchange, string protocol, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(exchange);
        ArgumentException.ThrowIfNullOrEmpty(protocol);
        if (!exchange.IsEncrypted && !AllowBasicOverPlaintext)
        {
            // The password, if one was sent, is not looked at.
            exchange.StatusCode = 403;
            return null;
        }

        IReadOnlyList<string> fields = exchange.RequestHeaders.GetValues("Authorization");
        if (fields.Count > 1)
        {
            throw new TransferProtocolException("More than one Authorization field.") { ReplyCode = 400 };
        }

        if (fields.Count == 0 || !TryDecode(fields[0], out string userName, out string password))
        {
            Challenge(exchange);
            return null;
        }

        TransferConnection connection = exchange.CreateTransferConnection(protocol);
        connection.Arrived = _host.Time.GetTimestamp();
        try
        {
            return await LoginAsync(userName, password, connection, cancellationToken).ConfigureAwait(false);
        }
        catch (AuthenticationFailedException e) when (e.RetryAfter is { } wait)
        {
            exchange.StatusCode = 429;
            exchange.ResponseHeaders["Retry-After"] = Math.Max(1, (long)Math.Ceiling(wait.TotalSeconds)).ToString(System.Globalization.CultureInfo.InvariantCulture);
            return null;
        }
        catch (AuthenticationFailedException)
        {
            Challenge(exchange);
            return null;
        }
        catch (LimitExceededException)
        {
            exchange.StatusCode = 503;
            exchange.ResponseHeaders["Retry-After"] = "1";
            return null;
        }
    }

    private void Challenge(HttpExchange exchange)
    {
        exchange.StatusCode = 401;
        exchange.ResponseHeaders["WWW-Authenticate"] = $"Basic realm=\"{Realm}\", charset=\"UTF-8\"";
    }

    private static readonly Encoding Windows1252 = CodePagesEncodingProvider.Instance.GetEncoding(1252)!;

    internal static bool TryDecode(string field, out string userName, out string password)
    {
        userName = password = string.Empty;
        if (!field.StartsWith("Basic ", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        ReadOnlySpan<char> token = field.AsSpan(6).Trim(' ');
        byte[] bytes = new byte[token.Length];
        try
        {
            if (!Convert.TryFromBase64Chars(token, bytes, out int length))
            {
                return false;
            }

            // The challenge asks for UTF-8 (RFC 7617 §2.1), but not every client obeys: the Windows WebDAV client sends the
            // system's ANSI code page (observed). Other bytes are read as the Western one, Windows-1252, which is Latin-1 with
            // the euro sign and other characters where Latin-1 has only controls.
            ReadOnlySpan<byte> decoded = bytes.AsSpan(0, length);
            string text = Utf8.IsValid(decoded) ? Encoding.UTF8.GetString(decoded) : Windows1252.GetString(decoded);
            int colon = text.IndexOf(':', StringComparison.Ordinal);

            // RFC 7617 §2: neither part may hold control characters.
            if (colon < 0 || text.Any(char.IsControl))
            {
                return false;
            }

            userName = text[..colon];
            password = text[(colon + 1)..];
            return true;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    private async ValueTask<TransferSession> LoginAsync(
        string userName, string password, TransferConnection connection, CancellationToken cancellationToken)
    {
        var credential = new PasswordCredential(userName, password);
        if (CredentialCacheLifetime <= TimeSpan.Zero)
        {
            return await _host.LoginAsync(credential, connection, cancellationToken).ConfigureAwait(false);
        }

        byte[] digest = Digest(userName, password, connection);
        if (await TryCachedAsync(digest, userName, connection, cancellationToken).ConfigureAwait(false) is { } cached)
        {
            return cached;
        }

        // Requests that arrive together with the same credentials wait for the first one's check instead of each paying for it.
        Gate gate;
        lock (_lock)
        {
            if (!_gates.TryGetValue(digest, out gate!))
            {
                _gates[digest] = gate = new Gate();
            }

            gate.Users++;
        }

        try
        {
            if (!await gate.Semaphore.WaitAsync(_host.LoginPatience(connection), cancellationToken).ConfigureAwait(false))
            {
                throw _host.Busy(connection, userName);
            }

            try
            {
                if (await TryCachedAsync(digest, userName, connection, cancellationToken).ConfigureAwait(false) is { } waited)
                {
                    return waited;
                }

                // Both read before the check, so that the lifetime covers it and a Forget during it wins.
                long started = _host.Time.GetTimestamp();
                long generation = Volatile.Read(ref _generation);
                long mark = _host.EndMark;
                TransferSession session = await _host.LoginAsync(credential, connection, cancellationToken).ConfigureAwait(false);
                Remember(digest, new Accepted(session.User, started, mark), generation);
                return session;
            }
            finally
            {
                gate.Semaphore.Release();
            }
        }
        finally
        {
            lock (_lock)
            {
                if (--gate.Users == 0)
                {
                    _gates.Remove(digest);
                    gate.Semaphore.Dispose();
                }
            }
        }
    }

    private async ValueTask<TransferSession?> TryCachedAsync(
        byte[] digest, string userName, TransferConnection connection, CancellationToken cancellationToken)
    {
        lock (_lock)
        {
            if (!_accepted.ContainsKey(digest))
            {
                return null;
            }
        }

        // Otherwise a blocked peer could test guesses against what is remembered.
        await _host.WaitUntilMayLoginAsync(connection, userName, cancellationToken).ConfigureAwait(false);

        // Looked up after the wait, during which it may have expired or been forgotten.
        User user;
        long mark;
        lock (_lock)
        {
            if (!_accepted.TryGetValue(digest, out Accepted entry))
            {
                return null;
            }

            if (IsExpired(entry) || _host.EndedSince(entry.User.Name, entry.Mark))
            {
                _accepted.Remove(digest);
                return null;
            }

            user = entry.User;
            mark = entry.Mark;
        }

        return await _host.OpenSessionAsync(user, connection, mark).ConfigureAwait(false);
    }

    private bool IsExpired(Accepted entry) => _host.Time.GetElapsedTime(entry.Checked) >= CredentialCacheLifetime;

    private void Remember(byte[] digest, Accepted entry, long generation)
    {
        lock (_lock)
        {
            if (generation != _generation)
            {
                return;
            }

            if (_accepted.Count >= MaxCachedLogins)
            {
                foreach ((byte[] key, Accepted old) in _accepted)
                {
                    if (IsExpired(old))
                    {
                        _accepted.Remove(key);
                    }
                }

                if (_accepted.Count >= MaxCachedLogins)
                {
                    _accepted.Clear();
                }
            }

            _accepted[digest] = entry;
        }
    }

    // Covers everything the provider was told, so that a login accepted on one connection does not answer for a different one.
    private byte[] Digest(string userName, string password, TransferConnection connection)
    {
        // None of the parts can hold a NUL.
        byte[] text = Encoding.UTF8.GetBytes(string.Join(
            '\0', connection.Protocol, connection.IsEncrypted ? "tls" : "plain", connection.RemoteEndPoint?.Address.ToString(), userName, password));
        byte[] digest = HMACSHA256.HashData(_key, text);
        CryptographicOperations.ZeroMemory(text);
        return digest;
    }

    // Mark: the host's TransferHost.EndMark from before the check.
    private readonly record struct Accepted(User User, long Checked, long Mark);

    private sealed class Gate
    {
        public SemaphoreSlim Semaphore { get; } = new(1, 1);

        public int Users { get; set; }
    }

    private sealed class DigestComparer : IEqualityComparer<byte[]>
    {
        public static readonly DigestComparer Instance = new();

        public bool Equals(byte[]? x, byte[]? y) => CryptographicOperations.FixedTimeEquals(x, y);

        public int GetHashCode(byte[] obj) => BitConverter.ToInt32(obj);
    }
}
