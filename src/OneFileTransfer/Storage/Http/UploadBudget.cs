using System.Linq;
using RecursiveAI.OneFileTransfer.Sessions;

namespace RecursiveAI.OneFileTransfer.Stores;

/// <summary>
/// The memory all uploads through one client may buffer. Room follows the bytes that have arrived: a part holds what is in it,
/// in steps, and the length it may grow to takes nothing from anyone, so a peer that only says how much it will send is in
/// nobody's way. One user's uploads get at most half. A wait that lasts too long ends as busy.
/// </summary>
/// <remarks>
/// Parts that fill side by side could use up the room with none of them whole, each waiting for another. So a part gets more only
/// if afterwards there is still an order in which every part that holds room can be filled to its end and sent. A part that
/// stands still is last in such an order, where it is in nobody's way.
/// </remarks>
internal sealed class UploadBudget(long capacity, TimeSpan patience, TimeProvider time)
{
    // The memory a buffer takes at a time.
    private const int Step = 128 * 1024;

    private readonly Lock _lock = new();
    private readonly LinkedList<Waiter> _waiting = new();
    private readonly HashSet<Share> _holders = [];
    private readonly Dictionary<string, long> _byOwner = new(StringComparer.Ordinal);
    private readonly TimeSpan _patience = patience;
    private readonly TimeProvider _time = time;
    private long _used;

    /// <summary>The bytes taken now.</summary>
    public long Used
    {
        get
        {
            lock (_lock)
            {
                return _used;
            }
        }
    }

    /// <summary>
    /// A share for a part of at most <paramref name="most"/> bytes, or of all there is if that is less. It holds nothing yet.
    /// </summary>
    public Share Open(long most, string? owner) => new(this, Math.Clamp(most, 0, capacity), owner);

    // Under the lock. Those that hold room already come first, in order of arrival: what they wait for lets them finish. While one
    // of them is short of room, nobody new starts, so that what comes free reaches it.
    private void Admit()
    {
        bool held = false;
        for (LinkedListNode<Waiter>? node = _waiting.First; node is not null;)
        {
            LinkedListNode<Waiter>? next = node.Next;
            if (node.Value.Share.Held > 0 && !TryGrant(node))
            {
                held |= node.Value.Target - node.Value.Share.Held > capacity - _used;
            }

            node = next;
        }

        if (held)
        {
            return;
        }

        for (LinkedListNode<Waiter>? node = _waiting.First; node is not null;)
        {
            LinkedListNode<Waiter>? next = node.Next;
            if (node.Value.Share.Held == 0)
            {
                TryGrant(node);
            }

            node = next;
        }
    }

    private bool TryGrant(LinkedListNode<Waiter> node)
    {
        Share share = node.Value.Share;
        long more = node.Value.Target - share.Held;
        if (more > capacity - _used || !WithinOwnShare(share, more) || !LeavesAWayToFinish(share, more))
        {
            return false;
        }

        Move(share, more);
        _waiting.Remove(node);
        node.Value.Granted.SetResult();
        return true;
    }

    // A part larger than half the room is let through only while its user holds nothing else.
    private bool WithinOwnShare(Share share, long more)
    {
        if (share.Owner is null)
        {
            return true;
        }

        long theirs = _byOwner.GetValueOrDefault(share.Owner);
        return theirs == share.Held || theirs + more <= capacity / 2;
    }

    private bool LeavesAWayToFinish(Share asking, long more)
    {
        long free = capacity - _used - more;

        // With room for the largest part, and as much within every user's half, each can be finished in any order.
        long largest = asking.Most;
        foreach (Share share in _holders)
        {
            largest = Math.Max(largest, share.Most);
        }

        if (free >= largest && (asking.Owner is null || (capacity / 2) - _byOwner.GetValueOrDefault(asking.Owner) - more >= largest))
        {
            return true;
        }

        // Otherwise find the order: whatever can be filled now is, and gives its room back.
        Dictionary<string, long> byOwner = new(_byOwner, StringComparer.Ordinal);
        if (asking.Owner is not null)
        {
            byOwner[asking.Owner] = byOwner.GetValueOrDefault(asking.Owner) + more;
        }

        List<(Share Share, long Held)> left = [.. _holders.Where(s => s != asking).Select(static s => (s, s.Held)), (asking, asking.Held + more)];
        left.Sort(static (a, b) => (a.Share.Most - a.Held).CompareTo(b.Share.Most - b.Held));
        int before;
        do
        {
            before = left.Count;
            left.RemoveAll(part =>
            {
                (Share share, long holds) = part;
                long theirs = share.Owner is null ? 0 : byOwner[share.Owner];
                if (share.Most - holds > free || (share.Owner is not null && theirs != holds && theirs - holds + share.Most > capacity / 2))
                {
                    return false;
                }

                free += holds;
                if (share.Owner is not null)
                {
                    byOwner[share.Owner] = theirs - holds;
                }

                return true;
            });
        }
        while (left.Count > 0 && left.Count < before);

        return left.Count == 0;
    }

    // Under the lock.
    private void Move(Share share, long bytes)
    {
        _used += bytes;
        share.Held += bytes;
        if (share.Owner is not null)
        {
            long theirs = _byOwner.GetValueOrDefault(share.Owner) + bytes;
            if (theirs == 0)
            {
                _byOwner.Remove(share.Owner);
            }
            else
            {
                _byOwner[share.Owner] = theirs;
            }
        }

        if (share.Held > 0)
        {
            _holders.Add(share);
        }
        else
        {
            _holders.Remove(share);
        }
    }

    private sealed class Waiter(Share share, long target)
    {
        public Share Share { get; } = share;

        public long Target { get; } = target;

        public TaskCompletionSource Granted { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
    }

    /// <summary>
    /// The room of one part. One caller at a time grows it. Disposing it, once or more often, gives the room back.
    /// </summary>
    internal sealed class Share(UploadBudget budget, long most, string? owner) : IDisposable
    {
        private bool _closed;

        /// <summary>The most this part may come to hold.</summary>
        public long Most { get; private set; } = most;

        /// <summary>The room taken.</summary>
        public long Held { get; internal set; }

        public string? Owner => owner;

        /// <summary>Takes room for a part that now holds <paramref name="bytes"/>, waiting for it in turn.</summary>
        /// <exception cref="LimitExceededException">No room came free in time.</exception>
        public ValueTask GrowAsync(long bytes, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            LinkedListNode<Waiter> node;
            lock (budget._lock)
            {
                long target = Math.Min(Most, (bytes + Step - 1) / Step * Step);
                if (_closed || target <= Held)
                {
                    return default;
                }

                node = budget._waiting.AddLast(new Waiter(this, target));
                budget.Admit();
                if (node.List is null)
                {
                    return default;
                }
            }

            return WaitAsync(node, cancellationToken);
        }

        /// <summary>Nothing more goes into this part: it is waiting to be sent, or on its way.</summary>
        public void Complete()
        {
            lock (budget._lock)
            {
                if (!_closed)
                {
                    Most = Held;
                    budget.Admit();
                }
            }
        }

        public void Dispose()
        {
            lock (budget._lock)
            {
                if (!_closed)
                {
                    _closed = true;
                    budget.Move(this, -Held);
                    budget.Admit();
                }
            }
        }

        private async ValueTask WaitAsync(LinkedListNode<Waiter> node, CancellationToken cancellationToken)
        {
            try
            {
                await node.Value.Granted.Task.WaitAsync(budget._patience, budget._time, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception e)
            {
                // What was granted in the same moment stays with the share, which its owner gives back.
                lock (budget._lock)
                {
                    if (node.List is not null)
                    {
                        budget._waiting.Remove(node);
                        budget.Admit();
                    }
                }

                if (e is TimeoutException)
                {
                    throw new LimitExceededException("The server is busy; try again later.") { ErrorCode = TransferHost.BusyErrorCode };
                }

                throw;
            }
        }
    }
}
