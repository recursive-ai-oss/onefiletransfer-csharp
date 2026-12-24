using RecursiveAI.OneFileTransfer.Stores;

namespace RecursiveAI.OneFileTransfer.Sessions;

/// <summary>
/// Quota accounting and pending uploads for one user directory in one store. Usage is what the committed files occupy, counted
/// by listing them and then adjusted by each change made through a session. Unfinished uploads hold reservations on top.
/// </summary>
internal sealed class UsageLedger
{
    private readonly Lock _lock = new();
    private long _reserved;
    private DateTimeOffset? _countedAt;

    /// <summary>Held around every change to committed files, and around counting them.</summary>
    public SemaphoreSlim Gate { get; } = new(1, 1);

    /// <summary>Committed bytes. Read and written while holding <see cref="Gate"/>; reservation checks read it under the lock.</summary>
    public long Used { get; private set; }

    /// <summary>The quota reserved for each suspended upload. Guarded by <see cref="SyncRoot"/>.</summary>
    public Dictionary<(VirtualPath StorePath, string UserName), long> Suspended { get; } = [];

    /// <summary>Uploads that are still open, neither stored, suspended nor discarded. Guarded by <see cref="SyncRoot"/>.</summary>
    public HashSet<FileUpload> Live { get; } = [];

    /// <summary>Multipart uploads by id. Guarded by <see cref="SyncRoot"/>.</summary>
    public Dictionary<string, MultipartRecord> Multipart { get; } = new(StringComparer.Ordinal);

    public Lock SyncRoot => _lock;

    public long Reserved
    {
        get
        {
            lock (_lock)
            {
                return _reserved;
            }
        }
    }

    public bool TryReserve(long bytes, long limit)
    {
        lock (_lock)
        {
            if (bytes > limit - Used - _reserved)
            {
                return false;
            }

            _reserved += bytes;
            return true;
        }
    }

    public void Release(long bytes)
    {
        lock (_lock)
        {
            _reserved -= bytes;
        }
    }

    public void Set(long used)
    {
        lock (_lock)
        {
            Used = Math.Max(0, used);
        }
    }

    /// <summary>Forces a recount, after a change that failed part way. Call while holding <see cref="Gate"/>.</summary>
    public void Invalidate() => _countedAt = null;

    public int PendingUploads(string userName)
    {
        lock (_lock)
        {
            int count = 0;
            foreach ((_, string owner) in Suspended.Keys)
            {
                count += owner == userName ? 1 : 0;
            }

            foreach (MultipartRecord record in Multipart.Values)
            {
                count += record.UserName == userName ? 1 : 0;
            }

            return count;
        }
    }

    /// <summary>Counts the files if the figure is missing or old. Call while holding <see cref="Gate"/>.</summary>
    public async ValueTask EnsureCountedAsync(IFileStore store, VirtualPath root, TimeProvider time, TimeSpan maxAge, CancellationToken cancellationToken)
    {
        DateTimeOffset now = time.GetUtcNow();
        if (_countedAt is { } at && now - at <= maxAge)
        {
            return;
        }

        long total = 0;
        string? token = null;
        try
        {
            do
            {
                ListPage page = await store.ListAsync(root, new ListRequest { Recursive = true, ContinuationToken = token }, cancellationToken).ConfigureAwait(false);
                foreach (FileEntry entry in page.Entries)
                {
                    total += entry.Length;
                }

                token = page.ContinuationToken;
            }
            while (token is not null);
        }
        catch (PathNotFoundException)
        {
            // A user with no files yet need not have a directory.
        }

        Set(total);
        _countedAt = now;
    }
}

/// <summary>What the host knows about a pending multipart upload. Guarded by the ledger's lock.</summary>
internal sealed class MultipartRecord(string userName, VirtualPath storePath)
{
    public string UserName { get; } = userName;

    public VirtualPath StorePath { get; } = storePath;

    public Dictionary<int, long> Parts { get; } = [];

    /// <summary>Quota reserved for the parts.</summary>
    public long Charged { get; set; }

    public long Total
    {
        get
        {
            long total = 0;
            foreach (long length in Parts.Values)
            {
                total += length;
            }

            return total;
        }
    }
}
