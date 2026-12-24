using System.Linq;
using System.Globalization;
using System.Xml.Linq;
using RecursiveAI.OneFileTransfer.Http;
using RecursiveAI.OneFileTransfer.Sessions;
using RecursiveAI.OneFileTransfer.Stores;

namespace RecursiveAI.OneFileTransfer.WebDav;

// PROPFIND and PROPPATCH (§9.1, §9.2), with the quota properties of RFC 4331.
public sealed partial class WebDavHandler
{
    private static readonly XName ResourceType = Dav.Ns + "resourcetype";
    private static readonly XName DisplayName = Dav.Ns + "displayname";
    private static readonly XName GetLastModified = Dav.Ns + "getlastmodified";
    private static readonly XName GetETag = Dav.Ns + "getetag";
    private static readonly XName GetContentLength = Dav.Ns + "getcontentlength";
    private static readonly XName GetContentType = Dav.Ns + "getcontenttype";
    private static readonly XName SupportedLock = Dav.Ns + "supportedlock";
    private static readonly XName LockDiscovery = Dav.Ns + "lockdiscovery";
    private static readonly XName QuotaAvailable = Dav.Ns + "quota-available-bytes";
    private static readonly XName QuotaUsed = Dav.Ns + "quota-used-bytes";

    private static readonly XName[] AllProperties =
        [ResourceType, DisplayName, GetLastModified, GetETag, GetContentLength, GetContentType, SupportedLock, LockDiscovery];

    private async Task PropFindAsync(Request request)
    {
        HttpExchange exchange = request.Exchange;
        CancellationToken aborted = exchange.Aborted;
        int depth = exchange.RequestHeaders["Depth"]?.ToUpperInvariant() switch
        {
            "0" => 0,
            "1" or "1,NOROOT" => 1,
            null or "INFINITY" => int.MaxValue,
            _ => throw new DavException(400),
        };
        PropFind query = PropFind.Read(
            await ReadXmlAsync(request).ConfigureAwait(false), _settings.MaxRequestedPropertyNameCharacters);
        if (depth == int.MaxValue && !_settings.AllowInfiniteDepth)
        {
            throw new DavException(403, new XElement(Dav.Ns + "propfind-finite-depth"));
        }

        FileEntry entry = await FindAsync(request, request.Path).ConfigureAwait(false) ?? throw new DavException(404);
        if (request.Session.User.QuotaBytes is not null && entry.IsDirectory
            && (query.Names.Contains(QuotaAvailable) || query.Names.Contains(QuotaUsed) || query.NamesOnly))
        {
            query.Space = await request.Session.GetSpaceAsync(aborted).ConfigureAwait(false);
        }

        // Everything that can refuse the request is asked for before the reply starts, the whole listing included: one over
        // the limit gets a status and never a reply that stops short.
        List<FileEntry> members = [];
        if (entry.IsDirectory && depth > 0)
        {
            try
            {
                await foreach (FileEntry child in request.Session.EnumerateAsync(request.Path, recursive: depth > 1, aborted).ConfigureAwait(false))
                {
                    members.Add(child);
                }
            }
            catch (LimitExceededException)
            {
                throw new DavException(507);
            }
        }

        if (!query.NamesOnly && (query.All || query.Names.Contains(LockDiscovery)))
        {
            RefuseEndlessLocks(request, members.Prepend(entry));
        }

        using var writer = new DavWriter(exchange, 207, "multistatus");
        WriteResource(writer, request, entry, query);

        var placeholders = new Dictionary<VirtualPath, FileEntry>();
        if (entry.IsDirectory && depth > 0)
        {
            foreach (DavLock held in _locks.PlaceholdersIn(request.Store, StorePath(request, request.Path)))
            {
                VirtualPath path = held.Root.RelativeTo(request.Session.User.Root);
                placeholders[path] = new FileEntry(path, FileEntryKind.File, 0, null);
            }
        }

        foreach (FileEntry child in members)
        {
            placeholders.Remove(child.Path);
            WriteResource(writer, request, child, query);
            await writer.FlushIfLargeAsync().ConfigureAwait(false);
        }

        foreach (FileEntry child in placeholders.Values)
        {
            WriteResource(writer, request, child, query);
        }

        await writer.EndAsync().ConfigureAwait(false);
    }

    // A lock is written out again for every resource it covers, so a few long ones on a large folder multiply into a reply of
    // gigabytes. It is added up before the reply starts.
    private void RefuseEndlessLocks(Request request, IEnumerable<FileEntry> resources)
    {
        // What a lock takes besides its owner and the path of its root.
        const int Markup = 300;

        if (_locks.IsEmpty)
        {
            return;
        }

        long characters = 0;
        foreach (FileEntry resource in resources)
        {
            foreach (DavLock held in _locks.Covering(request.Store, StorePath(request, resource.Path)))
            {
                characters += Markup + (held.Owner?.Length ?? 0) + held.Root.Value.Length;
            }

            if (characters > _settings.MaxLockDiscoveryCharacters)
            {
                throw new DavException(507);
            }
        }
    }

    private async ValueTask<XElement?> ReadXmlAsync(Request request) =>
        Dav.Parse(await request.Exchange.ReadRequestDocumentAsync(
            _settings.Host.Limits.MaxRequestDocumentBytes, request.Exchange.Aborted).ConfigureAwait(false));

    private void WriteResource(DavWriter writer, Request request, FileEntry entry, PropFind query)
    {
        VirtualPath storePath = StorePath(request, entry.Path);
        IReadOnlyDictionary<XName, XElement> dead = _properties.Get(request.Store, storePath);
        List<XElement> found = [];
        List<XElement> missing = [];
        foreach (XName name in query.All || query.NamesOnly ? AllProperties.Concat(dead.Keys).Concat(query.Names) : query.Names)
        {
            XElement? value = Live(request, entry, storePath, name, query) ?? dead.GetValueOrDefault(name);
            if (value is not null)
            {
                found.Add(query.NamesOnly ? new XElement(name) : value);
            }
            else if (!query.All && !query.NamesOnly)
            {
                missing.Add(new XElement(name));
            }
        }

        if (query.NamesOnly && query.Space is not null && entry.IsDirectory)
        {
            found.Add(new XElement(QuotaAvailable));
            found.Add(new XElement(QuotaUsed));
        }

        writer.Element(new XElement(
            Dav.Ns + "response",
            new XElement(Dav.Ns + "href", Href(entry.Path, entry.IsDirectory)),
            found.Count > 0 || missing.Count == 0 ? PropStat(200, found) : null,
            missing.Count > 0 ? PropStat(404, missing) : null));
    }

    private static XElement PropStat(int status, IEnumerable<XElement> properties, XElement? error = null) => new(
        Dav.Ns + "propstat",
        new XElement(Dav.Ns + "prop", properties),
        new XElement(Dav.Ns + "status", Dav.Status(status)),
        error is null ? null : new XElement(Dav.Ns + "error", error));

    // The properties the server itself knows; null when this resource does not have the one asked for.
    private XElement? Live(Request request, FileEntry entry, VirtualPath storePath, XName name, PropFind query)
    {
        if (name.Namespace != Dav.Ns)
        {
            return null;
        }

        if (name == ResourceType)
        {
            return new XElement(name, entry.IsDirectory ? new XElement(Dav.Ns + "collection") : null);
        }

        if (name == DisplayName)
        {
            return new XElement(name, entry.Path.IsRoot ? "" : Dav.Text(entry.Path.Name));
        }

        if (name == GetLastModified)
        {
            return entry.LastModified is { } modified ? new XElement(name, HttpDate.Format(modified)) : null;
        }

        if (name == GetETag)
        {
            return EntityTag(entry) is { } tag ? new XElement(name, tag.ToString()) : null;
        }

        if (name == GetContentLength)
        {
            return entry.IsDirectory ? null : new XElement(name, entry.Length.ToString(CultureInfo.InvariantCulture));
        }

        if (name == GetContentType)
        {
            return entry.IsDirectory ? null : new XElement(name, Dav.Text(ContentType(entry)));
        }

        if (name == SupportedLock)
        {
            return new XElement(name, LockEntry("exclusive"), LockEntry("shared"));
        }

        if (name == LockDiscovery)
        {
            return new XElement(name, _locks.Covering(request.Store, storePath).Select(l => ActiveLock(request, l)));
        }

        if (entry.IsDirectory && query.Space is { QuotaBytes: { } quota } space)
        {
            if (name == QuotaAvailable)
            {
                return new XElement(name, Math.Max(0, quota - space.UsedBytes).ToString(CultureInfo.InvariantCulture));
            }

            if (name == QuotaUsed)
            {
                return new XElement(name, space.UsedBytes.ToString(CultureInfo.InvariantCulture));
            }
        }

        return null;

        static XElement LockEntry(string scope) => new(
            Dav.Ns + "lockentry",
            new XElement(Dav.Ns + "lockscope", new XElement(Dav.Ns + scope)),
            new XElement(Dav.Ns + "locktype", new XElement(Dav.Ns + "write")));
    }

    private async Task PropPatchAsync(Request request)
    {
        HttpExchange exchange = request.Exchange;
        request.Session.Demand(Permissions.Write, request.Path);
        XElement root = await ReadXmlAsync(request).ConfigureAwait(false) is { } element && element.Name == Dav.Ns + "propertyupdate"
            ? element
            : throw new DavException(400);
        List<(XName Name, XElement? Value)> changes = [];
        foreach (XElement instruction in root.Elements())
        {
            bool set = instruction.Name == Dav.Ns + "set";
            if (!set && instruction.Name != Dav.Ns + "remove")
            {
                continue;
            }

            foreach (XElement property in instruction.Elements(Dav.Ns + "prop").Elements())
            {
                changes.Add((property.Name, set ? new XElement(property) : null));
            }
        }

        if (changes.Count == 0)
        {
            throw new DavException(400);
        }

        FileEntry entry = await FindAsync(request, request.Path).ConfigureAwait(false) ?? throw new DavException(404);
        VirtualPath storePath = StorePath(request, request.Path);

        // All or nothing (§9.2): the server's own properties cannot be set, and what cannot be kept is not claimed.
        var refused = new Dictionary<XName, int>();
        foreach ((XName name, XElement? value) in changes)
        {
            if (name.Namespace == Dav.Ns)
            {
                refused[name] = 403;
            }
            else if (value?.ToString(SaveOptions.DisableFormatting).Length > DeadProperties.MaxPropertyCharacters)
            {
                refused[name] = 507;
            }
        }

        using (_locks.Begin(request.Store, request.Principal, request.Tokens, storePath, (storePath, ChangeKind.Content)))
        {
            if (refused.Count == 0 && !_properties.TryUpdate(request.Store, storePath, request.Principal, changes))
            {
                foreach ((XName name, _) in changes)
                {
                    refused[name] = 507;
                }
            }

            if (refused.Count == 0)
            {
                await SetModifiedAsync(request, entry, changes).ConfigureAwait(false);
            }
        }

        using var writer = new DavWriter(exchange, 207, "multistatus");
        var names = changes.Select(c => c.Name).Distinct().ToList();
        writer.Element(new XElement(
            Dav.Ns + "response",
            new XElement(Dav.Ns + "href", Href(request.Path, entry.IsDirectory)),
            refused.Count == 0
                ? PropStat(200, names.Select(n => new XElement(n)))
                : names.GroupBy(n => refused.GetValueOrDefault(n, 424)).Select(group => PropStat(
                    group.Key,
                    group.Select(n => new XElement(n)),
                    group.Key == 403 ? new XElement(Dav.Ns + "cannot-modify-protected-property") : null))));
        await writer.EndAsync().ConfigureAwait(false);
    }

    // The modification time the Windows client sets after copying a file in is also given to storage that can take it.
    private static async ValueTask SetModifiedAsync(Request request, FileEntry entry, List<(XName Name, XElement? Value)> changes)
    {
        XElement? value = changes.LastOrDefault(c => c.Name == Dav.Windows + "Win32LastModifiedTime").Value;
        if (entry.IsDirectory || entry.LastModified is null || !HttpDate.TryParse(value?.Value, out DateTimeOffset modified))
        {
            return;
        }

        try
        {
            await request.Session.SetLastModifiedAsync(request.Path, modified, request.Exchange.Aborted).ConfigureAwait(false);
        }
        catch (OperationNotSupportedException)
        {
            // The property is still kept as set.
        }
    }

    // What a PROPFIND body asks for; no body means all properties.
    private sealed class PropFind
    {
        public bool All { get; private init; }

        public bool NamesOnly { get; private init; }

        public List<XName> Names { get; private init; } = [];

        public SpaceUsage? Space { get; set; }

        public static PropFind Read(XElement? root, int maxNameCharacters)
        {
            if (root is null)
            {
                return new PropFind { All = true };
            }

            if (root.Name != Dav.Ns + "propfind")
            {
                throw new DavException(400);
            }

            if (root.Element(Dav.Ns + "propname") is not null)
            {
                return new PropFind { NamesOnly = true };
            }

            bool all = root.Element(Dav.Ns + "allprop") is not null;
            XElement? list = root.Element(Dav.Ns + (all ? "include" : "prop"));
            if (!all && list is null)
            {
                throw new DavException(400);
            }

            var names = list?.Elements().Select(e => e.Name).Distinct().ToList() ?? [];
            // Every name is written out again for every resource of the listing, with its namespace.
            if (names.Count > DeadProperties.MaxPropertiesPerResource * 2
                || names.Sum(n => (long)n.NamespaceName.Length + n.LocalName.Length) > maxNameCharacters)
            {
                throw new DavException(400);
            }

            return new PropFind { All = all, Names = all ? [.. names.Except(AllProperties)] : names };
        }
    }
}
