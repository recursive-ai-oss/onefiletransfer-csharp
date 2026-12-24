using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
using RecursiveAI.OneFileTransfer.Limits;

namespace RecursiveAI.OneFileTransfer.Sessions;

/// <summary>
/// Back-off after failed logins, per address and per user name. Attempts in progress count, so opening many connections at once
/// does not get more guesses than trying one after another once failures have started. An attempt that finds no room, and no
/// back-off, can wait for a place; waiters are served in the order they came, and a failure that starts a back-off turns
/// them away.
/// </summary>
internal sealed class LoginThrottle(TransferLimits limits, TimeProvider time)
{
    internal const int MaxEntries = 10_000;

    private readonly Lock _lock = new();
    private readonly Dictionary<string, State> _states = new(StringComparer.Ordinal);

    // In the order they came. None of them could be let in now: whatever ends an attempt lets in all that then can.
    private readonly LinkedList<Waiter> _waiting = [];

    // How long a wait goes between two looks at whether the peer is still there.
    private static readonly TimeSpan GoneCheckInterval = TimeSpan.FromMilliseconds(500);

    private static readonly TimeSpan LongestSlice = TimeSpan.FromDays(1);

    internal int Waiting
    {
        get
        {
            lock (_lock)
            {
                return _waiting.Count;
            }
        }
    }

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
            State? user = userKey is null ? null : Get(userKey, now, keep: address);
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
    /// A ticket like <see cref="TryBegin"/>'s, waiting for room for one instead of refusing. Only the address's attempts are
    /// counted while it is in progress, so that nobody waits because of what another address does; a failure still counts
    /// against the name, through <see cref="Attempt.Fail(string)"/>.
    /// </summary>
    /// <returns>
    /// The ticket; or null and the time to wait when the address or the name is backing off; or null and no time when no room
    /// was made within <paramref name="patience"/>.
    /// </returns>
    public async ValueTask<(Attempt? Attempt, TimeSpan RetryAfter)> WaitAsync(
        IPEndPoint? remote, string userName, TimeSpan patience, CancellationToken cancellationToken)
    {
        Admission admission = await AdmitAsync(remote, userName, Claim.Address, patience, null, cancellationToken).ConfigureAwait(false);
        return (admission.Attempt, admission.RetryAfter);
    }

    /// <summary>
    /// Lets an attempt in, waiting while the address or the name has no room for it. One that is backing off is refused at once.
    /// </summary>
    /// <param name="remote">The peer.</param>
    /// <param name="userName">The name it claims, or null when the credential has none.</param>
    /// <param name="claim">What the ticket counts against while it is held.</param>
    /// <param name="patience">How long to wait at most.</param>
    /// <param name="isGone">Asked now and then during a wait; true ends it.</param>
    /// <param name="cancellationToken">Ends the wait.</param>
    public async ValueTask<Admission> AdmitAsync(
        IPEndPoint? remote, string? userName, Claim claim, TimeSpan patience, Func<bool>? isGone, CancellationToken cancellationToken)
    {
        var waiter = new Waiter(remote is null ? null : "a:" + AddressKey(remote.Address), userName is null ? null : UserKey(userName), claim);
        LinkedListNode<Waiter> node;
        lock (_lock)
        {
            if (TryAdmit(waiter, out Admission now))
            {
                return now;
            }

            // Bounded however the requests arrive: a server that hosts us may not limit connections as our own do.
            if ((patience <= TimeSpan.Zero && patience != Timeout.InfiniteTimeSpan) || _waiting.Count >= limits.MaxConnections
                || _waiting.Count(other => other.AddressKey == waiter.AddressKey) >= limits.MaxConnectionsPerAddress)
            {
                return default;
            }

            node = _waiting.AddLast(waiter);
        }

        // However the wait ends, a thrown exception included, the waiter does not stay in the line with a place to come.
        try
        {
            return await WaitInLineAsync(waiter, node, patience, isGone, cancellationToken).ConfigureAwait(false);
        }
        catch
        {
            lock (_lock)
            {
                if (node.List is not null)
                {
                    _waiting.Remove(node);
                }
            }

            if (waiter.Task.IsCompletedSuccessfully)
            {
                (await waiter.Task.ConfigureAwait(false)).Attempt?.Release();
            }

            throw;
        }
    }

    private async Task<Admission> WaitInLineAsync(
        Waiter waiter, LinkedListNode<Waiter> node, TimeSpan patience, Func<bool>? isGone, CancellationToken cancellationToken)
    {
        long started = time.GetTimestamp();
        bool gone = false;
        while (!waiter.Task.IsCompleted && !cancellationToken.IsCancellationRequested)
        {
            TimeSpan left = patience == Timeout.InfiniteTimeSpan ? GoneCheckInterval : patience - time.GetElapsedTime(started);
            if (left <= TimeSpan.Zero || (gone = isGone?.Invoke() == true))
            {
                break;
            }

            // Cut short also where nothing is to be looked at: one timer cannot run for more than some weeks.
            TimeSpan longest = isGone is null ? LongestSlice : GoneCheckInterval;
            TimeSpan slice = left > longest ? longest : left;
            using var woken = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            await Task.WhenAny(waiter.Task, Task.Delay(slice, woken.Token)).ConfigureAwait(false);
            await woken.CancelAsync().ConfigureAwait(false);
        }

        lock (_lock)
        {
            if (!waiter.Task.IsCompleted)
            {
                _waiting.Remove(node);
                cancellationToken.ThrowIfCancellationRequested();
                return new Admission(null, default, gone);
            }
        }

        Admission admission = await waiter.Task.ConfigureAwait(false);
        if (cancellationToken.IsCancellationRequested)
        {
            admission.Attempt?.Release();
            cancellationToken.ThrowIfCancellationRequested();
        }

        return admission;
    }

    // False when there is neither room nor a back-off to report. Called under the lock.
    private bool TryAdmit(Waiter waiter, out Admission admission)
    {
        DateTimeOffset now = time.GetUtcNow();
        State? address = waiter.AddressKey is null ? null : Find(waiter.AddressKey, now);
        State? user = waiter.UserKey is null ? null : Find(waiter.UserKey, now);
        DateTimeOffset until = address?.BlockedUntil ?? default;
        if (user is not null && user.BlockedUntil > until)
        {
            until = user.BlockedUntil;
        }

        if (until > now)
        {
            admission = new Admission(null, until - now, false);
            return true;
        }

        admission = default;
        if (address is not null && !MayTry(address, limits.MaxLoginFailuresPerAddress, limits.MaxConcurrentLoginsPerAddress, now, out _))
        {
            return false;
        }

        // A ticket for the address alone does not wait for the name's places.
        if (waiter.Claim != Claim.Address && user is not null && !MayTry(user, limits.MaxLoginFailuresPerUser, int.MaxValue, now, out _))
        {
            return false;
        }

        address = waiter.Claim == Claim.Nothing || waiter.AddressKey is null ? null : Get(waiter.AddressKey, now);
        user = waiter.Claim == Claim.AddressAndName && waiter.UserKey is not null ? Get(waiter.UserKey, now, keep: address) : null;
        if (address is not null)
        {
            address.InFlight++;
        }

        if (user is not null)
        {
            user.InFlight++;
        }

        admission = new Admission(new Attempt(this, address, user), default, false);
        return true;
    }

    // Lets in, in their order, the waiters for whom there is now room, and turns away those now backing off. Under the lock.
    private void Admit()
    {
        for (LinkedListNode<Waiter>? node = _waiting.First, next; node is not null; node = next)
        {
            next = node.Next;
            if (TryAdmit(node.Value, out Admission admission))
            {
                _waiting.Remove(node);
                node.Value.SetResult(admission);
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
            State user = Get(UserKey(userName), now, keep: address);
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
        if (_states.TryGetValue(key, out State? state) && state.Failures > 0 && now >= state.BlockedUntil)
        {
            // The quiet that earns a fresh start begins when the wait is over: a wait as long as the memory would otherwise
            // end with everything forgotten.
            DateTimeOffset quietSince = state.BlockedUntil > state.LastFailure ? state.BlockedUntil : state.LastFailure;
            if (now - quietSince > limits.LoginFailureMemory)
            {
                state.Failures = 0;
            }
        }

        return state;
    }

    // keep: the address's entry of the same attempt, which may be new and so look like the best one to drop.
    private State Get(string key, DateTimeOffset now, State? keep = null)
    {
        if (Find(key, now) is { } state)
        {
            return state;
        }

        if (_states.Count >= MaxEntries)
        {
            Evict(keep);
        }

        return _states[key] = new State(key);
    }

    // Drops a tenth of the table, oldest failures first, so a flood of new keys does not scan it every time.
    private void Evict(State? keep)
    {
        List<State> idle = [];
        foreach (State state in _states.Values)
        {
            if (state.InFlight == 0 && state != keep)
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
    }

    /// <summary>What a ticket counts against while it is held.</summary>
    internal enum Claim
    {
        /// <summary>The address; the name is only looked at for a back-off.</summary>
        Address,

        /// <summary>The address and the name.</summary>
        AddressAndName,

        /// <summary>Nothing: the wait is only until there would be room.</summary>
        Nothing,
    }

    /// <summary>
    /// The outcome of a wait: a ticket; or the time left of a back-off; or neither, when no room was made in time or the peer
    /// went away.
    /// </summary>
    internal readonly record struct Admission(Attempt? Attempt, TimeSpan RetryAfter, bool Gone);

    private sealed class Waiter(string? addressKey, string? userKey, Claim claim)
        : TaskCompletionSource<Admission>(TaskCreationOptions.RunContinuationsAsynchronously)
    {
        public string? AddressKey => addressKey;

        public string? UserKey => userKey;

        public Claim Claim => claim;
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
                owner.Admit();
            }
        }
    }

    private TransferLimits Limits => limits;

    private TimeProvider Time => time;
}
