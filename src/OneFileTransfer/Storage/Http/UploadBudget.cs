using RecursiveAI.OneFileTransfer.Sessions;

namespace RecursiveAI.OneFileTransfer.Stores;

/// <summary>
/// The memory all uploads through one client may buffer. An upload takes the share of a part before it puts the first byte in
/// it, and gives it back when the part has been sent or the upload ends. So whoever waits holds nothing that only its own next
/// write could free: parts on their way are sent whether or not their writer goes on. An upload between writes keeps the share
/// of the part it is filling until it goes on or ends. One user's uploads get at most half, so
/// that a user whose uploads stand still does not stop everyone else. A wait that still lasts too long ends as busy.
/// </summary>
internal sealed class UploadBudget(long capacity, TimeSpan patience, TimeProvider time)
{
    private readonly Lock _lock = new();
    private readonly LinkedList<Waiter> _waiting = new();
    private readonly Dictionary<string, long> _byOwner = new(StringComparer.Ordinal);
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

    /// <summary>Takes a share of <paramref name="bytes"/>, or of all there is if that is less, waiting for it in turn.</summary>
    /// <exception cref="LimitExceededException">No room came free in time.</exception>
    public async ValueTask<Share> TakeAsync(long bytes, string? owner, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var waiter = new Waiter(new Share(this, Math.Min(bytes, capacity), owner));
        LinkedListNode<Waiter> node;
        lock (_lock)
        {
            node = _waiting.AddLast(waiter);
            Admit();
        }

        try
        {
            await waiter.Admitted.Task.WaitAsync(patience, time, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception e)
        {
            lock (_lock)
            {
                if (node.List is not null)
                {
                    _waiting.Remove(node);
                    Admit();
                }
                else
                {
                    waiter.Share.Dispose();
                }
            }

            if (e is TimeoutException)
            {
                throw new LimitExceededException("The server is busy; try again later.") { ErrorCode = TransferHost.BusyErrorCode };
            }

            throw;
        }

        return waiter.Share;
    }

    // Under the lock. In order of arrival, except that a user at its own share does not hold up the others.
    private void Admit()
    {
        for (LinkedListNode<Waiter>? node = _waiting.First; node is not null;)
        {
            LinkedListNode<Waiter>? next = node.Next;
            Share share = node.Value.Share;
            long held = share.Owner is null ? 0 : _byOwner.GetValueOrDefault(share.Owner);
            if (held == 0 || held + share.Bytes <= capacity / 2)
            {
                if (_used + share.Bytes > capacity)
                {
                    return;
                }

                _used += share.Bytes;
                if (share.Owner is not null)
                {
                    _byOwner[share.Owner] = held + share.Bytes;
                }

                _waiting.Remove(node);
                node.Value.Admitted.SetResult();
            }

            node = next;
        }
    }

    private void Return(string? owner, long bytes)
    {
        lock (_lock)
        {
            _used -= bytes;
            if (owner is not null && (_byOwner[owner] -= bytes) == 0)
            {
                _byOwner.Remove(owner);
            }

            Admit();
        }
    }

    private sealed class Waiter(Share share)
    {
        public Share Share { get; } = share;

        public TaskCompletionSource Admitted { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
    }

    /// <summary>A share taken. Disposing it, once or more often, gives it back.</summary>
    internal sealed class Share(UploadBudget budget, long bytes, string? owner) : IDisposable
    {
        private long _bytes = bytes;

        public long Bytes => _bytes;

        public string? Owner => owner;

        /// <summary>Gives back all but <paramref name="kept"/> bytes.</summary>
        public void Shrink(long kept)
        {
            long before = _bytes;
            if (kept < before && Interlocked.CompareExchange(ref _bytes, kept, before) == before)
            {
                budget.Return(owner, before - kept);
            }
        }

        public void Dispose()
        {
            long held = Interlocked.Exchange(ref _bytes, 0);
            if (held > 0)
            {
                budget.Return(owner, held);
            }
        }
    }
}
