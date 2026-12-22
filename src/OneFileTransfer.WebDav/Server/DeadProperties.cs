using System.Linq;
using System.Xml.Linq;
using RecursiveAI.OneFileTransfer.Stores;

namespace RecursiveAI.OneFileTransfer.WebDav;

/// <summary>
/// The properties clients set, kept in memory by store path and held to a byte budget, per user and in all. They follow
/// COPY, MOVE and DELETE made through WebDAV.
/// </summary>
/// <remarks>
/// A resource that holds only the Windows client's file times and attributes is that client's housekeeping: it sets them on
/// every file it copies, so when its user's budget is full the oldest such resource of that user is forgotten. Anything else
/// is never forgotten to make room; the request that does not fit is refused. No user's resources are dropped for another.
/// </remarks>
internal sealed class DeadProperties(long maxBytesPerUser, long maxBytes)
{
    public const int MaxPropertiesPerResource = 32;
    public const int MaxPropertyCharacters = 4096;

    // What the objects around the text cost, rounded up.
    private const int ResourceOverhead = 400;
    private const int PropertyOverhead = 200;

    private static readonly Dictionary<XName, XElement> Empty = [];

    private readonly Lock _lock = new();
    private readonly Dictionary<(IFileStore Store, VirtualPath Path), Resource> _resources = [];

    // The paths of each store in order, so that what lies below a collection is found without looking at the rest.
    private readonly Dictionary<IFileStore, SortedSet<string>> _paths = new(ReferenceEqualityComparer.Instance);
    private readonly Dictionary<string, Account> _accounts = new(StringComparer.Ordinal);
    private long _bytes;

    /// <summary>What is held for all users, as counted against the budget.</summary>
    public long Bytes
    {
        get
        {
            lock (_lock)
            {
                return _bytes;
            }
        }
    }

    public IReadOnlyDictionary<XName, XElement> Get(IFileStore store, VirtualPath path)
    {
        Property[] held;
        lock (_lock)
        {
            if (!_resources.TryGetValue((store, path), out Resource? resource))
            {
                return Empty;
            }

            held = resource.Values;
        }

        // Kept as text, which costs a fraction of a tree and can be counted.
        return held.ToDictionary(p => p.Name, p => XElement.Parse(p.Xml, LoadOptions.PreserveWhitespace));
    }

    /// <summary>
    /// Applies the changes of one request in order. False, changing nothing, when a resource would hold too many or the
    /// budget has no room.
    /// </summary>
    public bool TryUpdate(IFileStore store, VirtualPath path, string principal, IReadOnlyList<(XName Name, XElement? Value)> changes)
    {
        lock (_lock)
        {
            _resources.TryGetValue((store, path), out Resource? old);
            var values = old?.Values.ToDictionary(p => p.Name, p => p.Xml) ?? [];
            foreach ((XName name, XElement? value) in changes)
            {
                if (value is null)
                {
                    values.Remove(name);
                }
                else
                {
                    values[name] = value.ToString(SaveOptions.DisableFormatting);
                }
            }

            return values.Count <= MaxPropertiesPerResource
                && TryPut(store, path, principal, [.. values.Select(v => new Property(v.Key, v.Value))]);
        }
    }

    public void Remove(IFileStore store, VirtualPath path)
    {
        lock (_lock)
        {
            foreach (VirtualPath below in Below(store, path))
            {
                Drop(store, below);
            }
        }
    }

    /// <summary>
    /// Carries properties along with a COPY or MOVE. A copy counts against the user who made it; a moved resource stays with
    /// whoever held it. What no longer fits the budget is not carried.
    /// </summary>
    public void Copy(IFileStore store, VirtualPath source, VirtualPath destination, string principal, bool move)
    {
        lock (_lock)
        {
            foreach (VirtualPath path in Below(store, source))
            {
                if (!_resources.TryGetValue((store, path), out Resource? resource))
                {
                    continue;
                }

                if (move)
                {
                    Drop(store, path);
                }

                TryPut(store, destination.Combine(path.RelativeTo(source)), move ? resource.Principal : principal, resource.Values);
            }
        }
    }

    // The path itself and everything below it that has properties.
    private List<VirtualPath> Below(IFileStore store, VirtualPath path)
    {
        var found = new List<VirtualPath>();
        if (_paths.TryGetValue(store, out SortedSet<string>? paths))
        {
            string prefix = path.IsRoot ? path.Value : path.Value + "/";
            if (!path.IsRoot && paths.Contains(path.Value))
            {
                found.Add(path);
            }

            // '0' follows '/', so the range holds exactly the strings that begin with the prefix, and perhaps the bound.
            foreach (string below in paths.GetViewBetween(prefix, prefix[..^1] + "0"))
            {
                if (below.StartsWith(prefix, StringComparison.Ordinal))
                {
                    found.Add(VirtualPath.Parse(below));
                }
            }
        }

        return found;
    }

    private bool TryPut(IFileStore store, VirtualPath path, string principal, Property[] values)
    {
        _resources.TryGetValue((store, path), out Resource? old);
        if (values.Length == 0)
        {
            Drop(store, path);
            return true;
        }

        long cost = Cost(path, values);
        if (old is not null && cost <= old.Cost)
        {
            principal = old.Principal;
        }

        if (!_accounts.TryGetValue(principal, out Account? account))
        {
            account = new Account();
        }

        long replaced = old?.Cost ?? 0;
        long own = old?.Principal == principal ? replaced : 0;
        long userOver = account.Bytes - own + cost - maxBytesPerUser;
        long over = Math.Max(userOver, _bytes - replaced + cost - maxBytes);
        if (over > 0)
        {
            // Nothing is forgotten unless forgetting will make enough room.
            long spare = account.HousekeepingBytes - (old?.Principal == principal && old.Node is not null ? old.Cost : 0);
            if (over > spare)
            {
                return false;
            }

            for (LinkedListNode<(IFileStore Store, VirtualPath Path)>? node = account.Housekeeping.First; over > 0 && node is not null;)
            {
                (IFileStore Store, VirtualPath Path) key = node.Value;
                node = node.Next;
                if (ReferenceEquals(key.Store, store) && key.Path == path)
                {
                    continue;
                }

                over -= _resources[key].Cost;
                Drop(key.Store, key.Path);
            }
        }

        Drop(store, path);

        // Dropping may have emptied the account and removed it.
        _accounts[principal] = account;
        var resource = new Resource(principal, values, cost);
        if (values.All(v => v.Name.Namespace == Dav.Windows))
        {
            resource.Node = account.Housekeeping.AddLast((store, path));
            account.HousekeepingBytes += cost;
        }

        _resources[(store, path)] = resource;
        if (!_paths.TryGetValue(store, out SortedSet<string>? paths))
        {
            _paths[store] = paths = new SortedSet<string>(StringComparer.Ordinal);
        }

        paths.Add(path.Value);
        account.Bytes += cost;
        _bytes += cost;
        return true;
    }

    private void Drop(IFileStore store, VirtualPath path)
    {
        if (!_resources.Remove((store, path), out Resource? resource))
        {
            return;
        }

        SortedSet<string> paths = _paths[store];
        paths.Remove(path.Value);
        if (paths.Count == 0)
        {
            _paths.Remove(store);
        }

        Account account = _accounts[resource.Principal];
        if (resource.Node is not null)
        {
            account.Housekeeping.Remove(resource.Node);
            account.HousekeepingBytes -= resource.Cost;
        }

        account.Bytes -= resource.Cost;
        _bytes -= resource.Cost;
        if (account.Bytes == 0)
        {
            _accounts.Remove(resource.Principal);
        }
    }

    // Strings are UTF-16.
    private static long Cost(VirtualPath path, Property[] values) =>
        ResourceOverhead + (2L * path.Value.Length)
        + values.Sum(v => PropertyOverhead + (2L * (v.Name.LocalName.Length + v.Name.NamespaceName.Length + v.Xml.Length)));

    private readonly record struct Property(XName Name, string Xml);

    private sealed record Resource(string Principal, Property[] Values, long Cost)
    {
        public LinkedListNode<(IFileStore Store, VirtualPath Path)>? Node { get; set; }
    }

    private sealed class Account
    {
        public long Bytes { get; set; }

        public long HousekeepingBytes { get; set; }

        public LinkedList<(IFileStore Store, VirtualPath Path)> Housekeeping { get; } = new();
    }
}
