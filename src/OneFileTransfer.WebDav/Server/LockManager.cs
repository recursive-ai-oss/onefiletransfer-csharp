using System.Linq;
using System.Xml.Linq;
using RecursiveAI.OneFileTransfer.Stores;

namespace RecursiveAI.OneFileTransfer.WebDav;

/// <summary>How a request touches a resource, which decides the locks it must answer to (RFC 4918 §7).</summary>
internal enum ChangeKind
{
    /// <summary>Its content or properties.</summary>
    Content,

    /// <summary>Its presence in the parent collection.</summary>
    Membership,

    /// <summary>It and everything below it.</summary>
    Tree,
}

/// <summary>A write lock. Paths are store paths, so that users who share files share their locks.</summary>
internal sealed class DavLock
{
    public required IFileStore Store { get; init; }

    public required VirtualPath Root { get; init; }

    public required string Token { get; init; }

    public required string Principal { get; init; }

    public required bool Exclusive { get; init; }

    public required bool Infinite { get; init; }

    /// <summary>The owner element as sent, kept as text so that its memory follows its length.</summary>
    public required string? Owner { get; init; }

    public TimeSpan Timeout { get; set; }

    public DateTimeOffset Expires { get; set; }

    /// <summary>Taken on a name with no file: the empty resource exists here until content is written to it.</summary>
    public bool Placeholder { get; set; }

    public bool Covers(VirtualPath path) => path == Root || (Infinite && path.IsWithin(Root));
}

/// <summary>
/// The locks, in memory. Changes in progress are recorded too, so that a lock cannot be granted over a change another user
/// has already been let through to make.
/// </summary>
internal sealed class LockManager(TimeProvider time, int maxPerUser, int maxPerResource, int maxTotal)
{
    private readonly Lock _lock = new();
    private readonly Dictionary<string, DavLock> _locks = new(StringComparer.Ordinal);

    // The same locks by where they are taken: a listing asks about every member, among what may be thousands of locks.
    private readonly Dictionary<IFileStore, Dictionary<VirtualPath, List<DavLock>>> _roots = new(ReferenceEqualityComparer.Instance);

    // No lock expires before this, so there is nothing to purge until then.
    private DateTimeOffset _nextExpiry = DateTimeOffset.MaxValue;
    private readonly HashSet<Change> _changes = [];

    /// <summary>
    /// Checks that the request may make these changes, given the tokens it submitted, and holds them until disposed.
    /// </summary>
    /// <exception cref="LockedException">A lock is in the way.</exception>
    public IDisposable Begin(
        IFileStore store, string principal, IReadOnlySet<string> tokens, VirtualPath requested, params (VirtualPath Path, ChangeKind Kind)[] needs)
    {
        lock (_lock)
        {
            Purge();
            Check(store, principal, tokens, requested, needs);
            var change = new Change(this, store, principal, needs);
            _changes.Add(change);
            return change;
        }
    }

    /// <summary>Grants a lock.</summary>
    /// <exception cref="LockedException">The parent is locked against a new member.</exception>
    /// <exception cref="DavException">It conflicts with a lock or a change in progress (423), or there are too many (507).</exception>
    public void Add(DavLock added, IReadOnlySet<string> tokens)
    {
        lock (_lock)
        {
            Purge();
            if (added.Placeholder)
            {
                Check(added.Store, added.Principal, tokens, added.Root, [(added.Root, ChangeKind.Membership)]);
            }

            int own = 0;
            foreach (DavLock other in _locks.Values)
            {
                if (other.Principal == added.Principal)
                {
                    own++;
                }

                if (ReferenceEquals(other.Store, added.Store) && (other.Covers(added.Root) || added.Covers(other.Root))
                    && (other.Exclusive || added.Exclusive))
                {
                    throw new DavException(423, new XElement(Dav.Ns + "no-conflicting-lock"));
                }
            }

            foreach (Change change in _changes)
            {
                if (ReferenceEquals(change.Store, added.Store) && change.Principal != added.Principal && change.Touches(added))
                {
                    throw new DavException(423);
                }
            }

            if (own >= maxPerUser || _locks.Count >= maxTotal || MostLocksWith(added) > maxPerResource)
            {
                throw new DavException(507);
            }

            Expire(added, added.Timeout);
            _locks.Add(added.Token, added);
            if (!_roots.TryGetValue(added.Store, out Dictionary<VirtualPath, List<DavLock>>? roots))
            {
                _roots[added.Store] = roots = [];
            }

            if (!roots.TryGetValue(added.Root, out List<DavLock>? there))
            {
                roots[added.Root] = there = [];
            }

            there.Add(added);
        }
    }

    // The most locks any resource the new one covers would then have. Below an infinite lock that is at a lock root,
    // or has no more than the root of the new lock.
    private int MostLocksWith(DavLock added)
    {
        int most = CoveringLocked(added.Store, added.Root).Count;
        if (added.Infinite && _roots.TryGetValue(added.Store, out Dictionary<VirtualPath, List<DavLock>>? roots))
        {
            foreach (VirtualPath root in roots.Keys)
            {
                if (root != added.Root && root.IsWithin(added.Root))
                {
                    most = Math.Max(most, CoveringLocked(added.Store, root).Count);
                }
            }
        }

        return most + 1;
    }

    /// <summary>Whether no lock is held on anything; one that has run out may still count.</summary>
    public bool IsEmpty
    {
        get
        {
            lock (_lock)
            {
                return _locks.Count == 0;
            }
        }
    }

    /// <summary>The locks in force on a resource.</summary>
    public List<DavLock> Covering(IFileStore store, VirtualPath path)
    {
        lock (_lock)
        {
            Purge();
            return CoveringLocked(store, path);
        }
    }

    /// <summary>The members of a collection that exist only as locks.</summary>
    public List<DavLock> PlaceholdersIn(IFileStore store, VirtualPath directory)
    {
        lock (_lock)
        {
            Purge();
            return [.. _locks.Values
                .Where(l => l.Placeholder && ReferenceEquals(l.Store, store) && !l.Root.IsRoot && l.Root.Parent == directory)
                .DistinctBy(l => l.Root)];
        }
    }

    public bool IsPlaceholder(IFileStore store, VirtualPath path)
    {
        lock (_lock)
        {
            Purge();
            return _roots.TryGetValue(store, out Dictionary<VirtualPath, List<DavLock>>? roots)
                && roots.TryGetValue(path, out List<DavLock>? there) && there.Exists(l => l.Placeholder);
        }
    }

    /// <summary>Whether the user sent the token of a lock of their own that covers the resource.</summary>
    public bool Holds(string principal, IReadOnlySet<string> tokens, IFileStore store, VirtualPath path) =>
        Covering(store, path).Exists(l => l.Principal == principal && tokens.Contains(l.Token));

    /// <summary>Content has been written, so the name no longer depends on its locks to exist.</summary>
    public void Written(IFileStore store, VirtualPath path)
    {
        lock (_lock)
        {
            foreach (DavLock held in _locks.Values)
            {
                if (held.Root == path && ReferenceEquals(held.Store, store))
                {
                    held.Placeholder = false;
                }
            }
        }
    }

    /// <summary>Restarts the timer of the user's lock named by one of the tokens (§9.10.2), or returns null.</summary>
    public DavLock? Refresh(IFileStore store, VirtualPath path, string principal, IReadOnlySet<string> tokens, TimeSpan timeout)
    {
        lock (_lock)
        {
            Purge();
            foreach (string token in tokens)
            {
                if (_locks.TryGetValue(token, out DavLock? held) && held.Principal == principal
                    && ReferenceEquals(held.Store, store) && held.Covers(path))
                {
                    held.Timeout = timeout;
                    Expire(held, timeout);
                    return held;
                }
            }

            return null;
        }
    }

    /// <summary>Releases a lock (§9.11).</summary>
    /// <exception cref="DavException">No such lock on this resource (409), or it is another user's (403).</exception>
    public void Unlock(IFileStore store, VirtualPath path, string principal, string token)
    {
        lock (_lock)
        {
            Purge();
            if (!_locks.TryGetValue(token, out DavLock? held) || !ReferenceEquals(held.Store, store) || !held.Covers(path))
            {
                throw new DavException(409, new XElement(Dav.Ns + "lock-token-matches-request-uri"));
            }

            if (held.Principal != principal)
            {
                throw new DavException(403);
            }

            Remove(held);
        }
    }

    /// <summary>Drops the locks on a resource that is gone, and on everything that was below it.</summary>
    public void RemoveTree(IFileStore store, VirtualPath path)
    {
        lock (_lock)
        {
            foreach (DavLock held in _locks.Values.Where(l => ReferenceEquals(l.Store, store) && l.Root.IsWithin(path)).ToArray())
            {
                Remove(held);
            }
        }
    }

    private List<DavLock> CoveringLocked(IFileStore store, VirtualPath path)
    {
        var covering = new List<DavLock>();
        if (!_roots.TryGetValue(store, out Dictionary<VirtualPath, List<DavLock>>? roots))
        {
            return covering;
        }

        for (VirtualPath at = path; ; at = at.Parent)
        {
            if (roots.TryGetValue(at, out List<DavLock>? there))
            {
                covering.AddRange(there.Where(l => l.Covers(path)));
            }

            if (at.IsRoot)
            {
                return covering;
            }
        }
    }

    private void Expire(DavLock held, TimeSpan timeout)
    {
        held.Expires = time.GetUtcNow() + timeout;
        if (held.Expires < _nextExpiry)
        {
            _nextExpiry = held.Expires;
        }
    }

    private void Remove(DavLock held)
    {
        _locks.Remove(held.Token);
        Dictionary<VirtualPath, List<DavLock>> roots = _roots[held.Store];
        List<DavLock> there = roots[held.Root];
        there.Remove(held);
        if (there.Count == 0)
        {
            roots.Remove(held.Root);
            if (roots.Count == 0)
            {
                _roots.Remove(held.Store);
            }
        }
    }

    private void Check(
        IFileStore store, string principal, IReadOnlySet<string> tokens, VirtualPath requested, (VirtualPath Path, ChangeKind Kind)[] needs)
    {
        if (!_roots.TryGetValue(store, out Dictionary<VirtualPath, List<DavLock>>? roots))
        {
            return;
        }

        HashSet<VirtualPath> resources = [];
        foreach ((VirtualPath path, ChangeKind kind) in needs)
        {
            if (kind == ChangeKind.Membership)
            {
                if (!path.IsRoot)
                {
                    resources.Add(path.Parent);
                }

                continue;
            }

            resources.Add(path);
            if (kind == ChangeKind.Tree)
            {
                resources.UnionWith(roots.Keys.Where(root => root.IsWithin(path)));
            }
        }

        List<VirtualPath> blocked = [];
        bool membersOnly = true;
        foreach (VirtualPath resource in resources)
        {
            // Any one of the shared locks on a resource is enough (§6.2).
            List<DavLock> covering = CoveringLocked(store, resource);
            if (covering.Count > 0 && !covering.Any(l => l.Principal == principal && tokens.Contains(l.Token)))
            {
                blocked.Add(covering[0].Root);
                membersOnly &= resource != requested && resource.IsWithin(requested);
            }
        }

        if (blocked.Count > 0)
        {
            throw new LockedException([.. blocked.Distinct()], membersOnly);
        }
    }

    private void Purge()
    {
        DateTimeOffset now = time.GetUtcNow();
        if (now < _nextExpiry)
        {
            return;
        }

        foreach (DavLock held in _locks.Values.Where(l => l.Expires <= now).ToArray())
        {
            Remove(held);
        }

        _nextExpiry = _locks.Count == 0 ? DateTimeOffset.MaxValue : _locks.Values.Min(l => l.Expires);
    }

    private sealed class Change(LockManager owner, IFileStore store, string principal, (VirtualPath Path, ChangeKind Kind)[] needs) : IDisposable
    {
        public IFileStore Store => store;

        public string Principal => principal;

        public bool Touches(DavLock added) => needs.Any(need => need.Kind switch
        {
            ChangeKind.Membership => !need.Path.IsRoot && added.Covers(need.Path.Parent),
            ChangeKind.Tree => added.Covers(need.Path) || added.Root.IsWithin(need.Path),
            _ => added.Covers(need.Path),
        });

        public void Dispose()
        {
            lock (owner._lock)
            {
                owner._changes.Remove(this);
            }
        }
    }
}
