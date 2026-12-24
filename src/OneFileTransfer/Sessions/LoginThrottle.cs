using System.Net;
using System.Net.Sockets;
using System.Text;
using RecursiveAI.OneFileTransfer.Limits;

namespace RecursiveAI.OneFileTransfer.Sessions;

/// <summary>
/// Back-off after failed logins, per address and per user name. Attempts in progress count, so opening many connections at once
/// does not get more guesses than trying one after another once failures have started.
/// </summary>
internal sealed class LoginThrottle(TransferLimits limits, TimeProvider time)
{
    internal const int MaxEntries = 10_000;

    private readonly Lock _lock = new();
    private readonly Dictionary<string, State> _states = new(StringComparer.Ordinal);

    internal int Count
    {
        get
        {
            lock (_lock)
            {
                return _states.Count;
            }
        }
    }

    /// <summary>Returns a ticket for one attempt, or null and the time to wait.</summary>
    public Attempt? TryBegin(IPEndPoint? remote, string? userName, out TimeSpan retryAfter)
    {
        lock (_lock)
        {
            DateTimeOffset now = time.GetUtcNow();
            string? addressKey = remote is null ? null : "a:" + AddressKey(remote.Address);
            string? userKey = userName is null ? null : UserKey(userName);
            retryAfter = TimeSpan.Zero;

            State? address = addressKey is null ? null : Get(addressKey, now);
            if (address is not null && !MayTry(address, limits.MaxLoginFailuresPerAddress, limits.MaxConcurrentLoginsPerAddress, now, out retryAfter))
            {
                return null;
            }

            // Looked up only now, so that refused addresses cannot fill the table with user names.
            State? user = userKey is null ? null : Get(userKey, now);
            if (user is not null && !MayTry(user, limits.MaxLoginFailuresPerUser, int.MaxValue, now, out retryAfter))
            {
                if (address is { Failures: 0, InFlight: 0 })
                {
                    _states.Remove(address.Key);
                }

                return null;
            }

            if (address is not null)
            {
                address.InFlight++;
            }

            if (user is not null)
            {
                user.InFlight++;
            }

            return new Attempt(this, address, user);
        }
    }

    /// <summary>Whether this peer or name is serving a wait now. Attempts in progress do not count.</summary>
    public bool IsBlocked(IPEndPoint? remote, string userName, out TimeSpan retryAfter)
    {
        lock (_lock)
        {
            DateTimeOffset now = time.GetUtcNow();
            State? address = remote is null ? null : Find("a:" + AddressKey(remote.Address), now);
            DateTimeOffset until = address?.BlockedUntil ?? default;
            if (Find(UserKey(userName), now) is { } user && user.BlockedUntil > until)
            {
                until = user.BlockedUntil;
            }

            retryAfter = until > now ? until - now : TimeSpan.Zero;
            return until > now;
        }
    }

    /// <summary>
    /// A ticket like <see cref="TryBegin"/>'s, waiting for the address to have room for one instead of refusing. Only the
    /// address's attempts are counted while it is in progress, so that nobody waits because of what another address does; a
    /// failure still counts against the name, through <see cref="Attempt.Fail(string)"/>.
    /// </summary>
    /// <returns>
    /// The ticket; or null and the time to wait when the address or the name is backing off; or null and no time when no room
    /// was made within <paramref name="patience"/>.
    /// </returns>
    public async ValueTask<(Attempt? Attempt, TimeSpan RetryAfter)> WaitAsync(
        IPEndPoint? remote, string userName, TimeSpan patience, CancellationToken cancellationToken)
    {
        long started = time.GetTimestamp();
        while (true)
        {
            Task freed;
            lock (_lock)
            {
                if (IsBlocked(remote, userName, out TimeSpan retryAfter))
                {
                    return (null, retryAfter);
                }

                if (remote is null)
                {
                    return (new Attempt(this, null, null), default);
                }

                State address = Get("a:" + AddressKey(remote.Address), time.GetUtcNow());
                if (MayTry(address, limits.MaxLoginFailuresPerAddress, limits.MaxConcurrentLoginsPerAddress, time.GetUtcNow(), out _))
                {
                    address.InFlight++;
                    return (new Attempt(this, address, null), default);
                }

                freed = (address.Freed ??= new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously)).Task;
            }

            TimeSpan left = patience - time.GetElapsedTime(started);
            if (left <= TimeSpan.Zero)
            {
                return default;
            }

            try
            {
                await freed.WaitAsync(left, cancellationToken).ConfigureAwait(false);
            }
            catch (TimeoutException)
            {
                return default;
            }
        }
    }

    /// <summary>Records a failure with no attempt in progress, whether or not the peer is backing off.</summary>
    public void Fail(IPEndPoint? remote, string userName)
    {
        lock (_lock)
        {
            DateTimeOffset now = time.GetUtcNow();
            State? address = remote is null ? null : Get("a:" + AddressKey(remote.Address), now);
            State user = Get(UserKey(userName), now);
            if (address is not null)
            {
                address.InFlight++;
            }

            user.InFlight++;
            new Attempt(this, address, user).Fail();
        }
    }

    /// <summary>Whether <see cref="TryBegin"/> would give a ticket now, without taking one.</summary>
    public bool MayBegin(IPEndPoint? remote, string userName, out TimeSpan retryAfter)
    {
        lock (_lock)
        {
            DateTimeOffset now = time.GetUtcNow();
            retryAfter = TimeSpan.Zero;
            if (remote is not null && Find("a:" + AddressKey(remote.Address), now) is { } address
                && !MayTry(address, limits.MaxLoginFailuresPerAddress, limits.MaxConcurrentLoginsPerAddress, now, out retryAfter))
            {
                return false;
            }

            return Find(UserKey(userName), now) is not { } user
                || MayTry(user, limits.MaxLoginFailuresPerUser, int.MaxValue, now, out retryAfter);
        }
    }

    // Every spelling a user store may read as one name has one counter. ASP.NET Core Identity, for one, compares names after
    // Unicode normalization form C and without regard to letter case.
    private static string UserKey(string userName)
    {
        try
        {
            userName = userName.Normalize(NormalizationForm.FormC);
        }
        catch (ArgumentException)
        {
            // Not well-formed UTF-16, so there is nothing to normalize.
        }

        return "u:" + userName.ToUpperInvariant();
    }

    internal static string AddressKey(IPAddress address)
    {
        if (address.IsIPv4MappedToIPv6)
        {
            address = address.MapToIPv4();
        }

        // One host usually holds a whole IPv6 /64.
        return address.AddressFamily == AddressFamily.InterNetworkV6
            ? Convert.ToHexString(address.GetAddressBytes().AsSpan(0, 8))
            : address.ToString();
    }

    private bool MayTry(State state, int freeFailures, int concurrency, DateTimeOffset now, out TimeSpan retryAfter)
    {
        retryAfter = TimeSpan.Zero;
        if (now < state.BlockedUntil)
        {
            retryAfter = state.BlockedUntil - now;
            return false;
        }

        int allowed = state.Failures == 0 ? concurrency : Math.Max(1, freeFailures - state.Failures);
        if (state.InFlight >= allowed)
        {
            retryAfter = limits.LoginBackoff;
            return false;
        }

        return true;
    }

    private State? Find(string key, DateTimeOffset now)
    {
        if (_states.TryGetValue(key, out State? state)
            && state.Failures > 0 && now >= state.BlockedUntil && now - state.LastFailure > limits.LoginFailureMemory)
        {
            state.Failures = 0;
        }

        return state;
    }

    private State Get(string key, DateTimeOffset now)
    {
        if (Find(key, now) is { } state)
        {
            return state;
        }

        if (_states.Count >= MaxEntries)
        {
            Evict();
        }

        return _states[key] = new State(key);
    }

    // Drops a tenth of the table, oldest failures first, so a flood of new keys does not scan it every time.
    private void Evict()
    {
        List<State> idle = [];
        foreach (State state in _states.Values)
        {
            if (state.InFlight == 0)
            {
                idle.Add(state);
            }
        }

        idle.Sort(static (a, b) => a.LastFailure.CompareTo(b.LastFailure));
        for (int i = 0; i < Math.Min(idle.Count, MaxEntries / 10); i++)
        {
            _states.Remove(idle[i].Key);
        }
    }

    private void End(State? state, bool failed, int freeFailures, TimeSpan maxBackoff)
    {
        if (state is null)
        {
            return;
        }

        state.InFlight--;
        state.Freed?.TrySetResult();
        state.Freed = null;
        if (failed)
        {
            DateTimeOffset now = time.GetUtcNow();
            state.Failures++;
            state.LastFailure = now;
            if (state.Failures >= freeFailures)
            {
                double factor = Math.Pow(2, Math.Min(state.Failures - freeFailures, 30));
                state.BlockedUntil = now + TimeSpan.FromTicks((long)Math.Min(maxBackoff.Ticks, limits.LoginBackoff.Ticks * factor));
            }
        }
        else if (state.Failures == 0 && state.InFlight == 0)
        {
            _states.Remove(state.Key);
        }
    }

    internal sealed class State(string key)
    {
        public string Key { get; } = key;

        public int Failures { get; set; }

        public int InFlight { get; set; }

        public DateTimeOffset BlockedUntil { get; set; }

        public DateTimeOffset LastFailure { get; set; }

        /// <summary>Completed when an attempt ends, for those waiting for room.</summary>
        public TaskCompletionSource? Freed { get; set; }
    }

    /// <summary>
    /// One login attempt. End it with <see cref="Fail()"/> or <see cref="Release"/>; only the first ending counts, and
    /// disposing one that has not ended releases it.
    /// </summary>
    internal sealed class Attempt(LoginThrottle owner, State? address, State? user) : IDisposable
    {
        private bool _ended;

        public void Fail() => End(failed: true);

        public void Release() => End(failed: false);

        public void Dispose() => Release();

        /// <summary>Fails a ticket that was taken for the address alone, counting against the name too.</summary>
        public void Fail(string userName)
        {
            lock (owner._lock)
            {
                if (!_ended)
                {
                    user = owner.Get(UserKey(userName), owner.Time.GetUtcNow());
                    user.InFlight++;
                    End(failed: true);
                }
            }
        }

        private void End(bool failed)
        {
            lock (owner._lock)
            {
                if (_ended)
                {
                    return;
                }

                _ended = true;
                owner.End(address, failed, owner.Limits.MaxLoginFailuresPerAddress, owner.Limits.MaxLoginBackoff);
                owner.End(user, failed, owner.Limits.MaxLoginFailuresPerUser, owner.Limits.MaxUserLoginBackoff);
            }
        }
    }

    private TransferLimits Limits => limits;

    private TimeProvider Time => time;
}
