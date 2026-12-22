using System.Linq;
using System.Xml.Linq;
using RecursiveAI.OneFileTransfer.Stores;

namespace RecursiveAI.OneFileTransfer.WebDav;

/// <summary>
/// The properties clients set, kept in memory by store path. They follow COPY, MOVE and DELETE made through WebDAV. When a
/// user has set them on too many resources, the ones written longest ago are forgotten.
/// </summary>
internal sealed class DeadProperties(int maxResourcesPerUser, int maxResources)
{
    public const int MaxPropertiesPerResource = 32;
    public const int MaxPropertyCharacters = 4096;

    private readonly Lock _lock = new();
    private readonly Dictionary<(IFileStore Store, VirtualPath Path), Resource> _resources = [];
    private readonly Dictionary<string, int> _perUser = new(StringComparer.Ordinal);
    private long _sequence;

    public IReadOnlyDictionary<XName, XElement> Get(IFileStore store, VirtualPath path)
    {
        lock (_lock)
        {
            return _resources.TryGetValue((store, path), out Resource? resource) ? resource.Values : Empty;
        }
    }

    private static IReadOnlyDictionary<XName, XElement> Empty { get; } = new Dictionary<XName, XElement>();

    /// <summary>Applies the changes of one request in order. False, changing nothing, when a resource would hold too many.</summary>
    public bool TryUpdate(IFileStore store, VirtualPath path, string principal, IReadOnlyList<(XName Name, XElement? Value)> changes)
    {
        lock (_lock)
        {
            var values = new Dictionary<XName, XElement>(Get(store, path));
            foreach ((XName name, XElement? value) in changes)
            {
                if (value is null)
                {
                    values.Remove(name);
                }
                else
                {
                    values[name] = value;
                }
            }

            if (values.Count > MaxPropertiesPerResource)
            {
                return false;
            }

            Put((store, path), principal, values);
            return true;
        }
    }

    public void Remove(IFileStore store, VirtualPath path)
    {
        lock (_lock)
        {
            foreach (var key in Below(store, path))
            {
                Drop(key);
            }
        }
    }

    public void Copy(IFileStore store, VirtualPath source, VirtualPath destination, bool move)
    {
        lock (_lock)
        {
            var copied = Below(store, source).Select(key => (Key: key, Resource: _resources[key])).ToList();
            foreach (var (key, resource) in copied)
            {
                if (move)
                {
                    Drop(key);
                }

                Put((store, destination.Combine(key.Path.RelativeTo(source))), resource.Principal, resource.Values);
            }
        }
    }

    private List<(IFileStore Store, VirtualPath Path)> Below(IFileStore store, VirtualPath path) =>
        [.. _resources.Keys.Where(k => ReferenceEquals(k.Store, store) && k.Path.IsWithin(path))];

    // Values are replaced, never changed, so a reader may keep what Get returned.
    private void Put((IFileStore, VirtualPath) key, string principal, IReadOnlyDictionary<XName, XElement> values)
    {
        Drop(key);
        if (values.Count == 0)
        {
            return;
        }

        int held = _perUser.GetValueOrDefault(principal);
        if (held >= maxResourcesPerUser)
        {
            Drop(_resources.Where(r => r.Value.Principal == principal).MinBy(r => r.Value.Sequence).Key);
        }
        else if (_resources.Count >= maxResources)
        {
            Drop(_resources.MinBy(r => r.Value.Sequence).Key);
        }

        _resources[key] = new Resource(principal, values, ++_sequence);
        _perUser[principal] = _perUser.GetValueOrDefault(principal) + 1;
    }

    private void Drop((IFileStore, VirtualPath) key)
    {
        if (_resources.Remove(key, out Resource? resource) && --_perUser[resource.Principal] == 0)
        {
            _perUser.Remove(resource.Principal);
        }
    }

    private sealed record Resource(string Principal, IReadOnlyDictionary<XName, XElement> Values, long Sequence);
}
