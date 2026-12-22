using System.Linq;
using System.Globalization;
using System.Xml.Linq;
using RecursiveAI.OneFileTransfer.Http;
using RecursiveAI.OneFileTransfer.Stores;

namespace RecursiveAI.OneFileTransfer.WebDav;

// LOCK and UNLOCK (§9.10, §9.11).
public sealed partial class WebDavHandler
{
    private async Task LockAsync(Request request)
    {
        HttpExchange exchange = request.Exchange;
        request.Session.Demand(Permissions.Write, request.Path);
        XElement? root = await ReadXmlAsync(request).ConfigureAwait(false);
        TimeSpan timeout = Timeout(exchange.RequestHeaders["Timeout"]);
        VirtualPath storePath = StorePath(request, request.Path);
        DavLock held;
        if (root is null)
        {
            held = _locks.Refresh(request.Store, storePath, request.Principal, request.Tokens, timeout)
                ?? throw new DavException(412, new XElement(Dav.Ns + "lock-token-matches-request-uri"));
        }
        else
        {
            bool infinite = exchange.RequestHeaders["Depth"]?.ToUpperInvariant() switch
            {
                null or "INFINITY" => true,
                "0" => false,
                _ => throw new DavException(400),
            };
            XElement? scope = root.Element(Dav.Ns + "lockscope")?.Elements().FirstOrDefault();
            XElement? owner = root.Element(Dav.Ns + "owner");
            if (root.Name != Dav.Ns + "lockinfo"
                || root.Element(Dav.Ns + "locktype")?.Element(Dav.Ns + "write") is null
                || (scope?.Name != Dav.Ns + "exclusive" && scope?.Name != Dav.Ns + "shared")
                || owner?.ToString(SaveOptions.DisableFormatting).Length > DeadProperties.MaxPropertyCharacters)
            {
                throw new DavException(400);
            }

            bool exists = await StatAsync(request, request.Path).ConfigureAwait(false) is not null;
            bool placeholder = !exists;
            if (placeholder && !await request.Session.DirectoryExistsAsync(request.Path.Parent, exchange.Aborted).ConfigureAwait(false))
            {
                throw new DavException(409);
            }

            // A name someone already holds as empty is taken as existing: another shared lock does not add a member.
            bool created = placeholder && !_locks.IsPlaceholder(request.Store, storePath);
            held = new DavLock
            {
                Store = request.Store,
                Root = storePath,
                Token = "urn:uuid:" + Guid.NewGuid().ToString("D", CultureInfo.InvariantCulture),
                Principal = request.Principal,
                Exclusive = scope.Name == Dav.Ns + "exclusive",
                Infinite = infinite,
                Owner = owner?.ToString(SaveOptions.DisableFormatting),
                Timeout = timeout,
                Placeholder = placeholder,
            };
            _locks.Add(held, request.Tokens);
            exchange.ResponseHeaders["Lock-Token"] = $"<{held.Token}>";
            exchange.StatusCode = created ? 201 : 200;
        }

        using var writer = new DavWriter(exchange, exchange.StatusCode, "prop");
        writer.Element(new XElement(LockDiscovery, _locks.Covering(request.Store, storePath).Select(l => ActiveLock(request, l))));
        await writer.EndAsync().ConfigureAwait(false);
    }

    private Task UnlockAsync(Request request)
    {
        string header = request.Exchange.RequestHeaders["Lock-Token"]?.Trim() ?? throw new DavException(400);
        if (header.Length < 3 || header[0] != '<' || header[^1] != '>')
        {
            throw new DavException(400);
        }

        _locks.Unlock(request.Store, StorePath(request, request.Path), request.Principal, header[1..^1]);
        request.Exchange.StatusCode = 204;
        return Task.CompletedTask;
    }

    // Second-n or Infinite, the first one understood (§10.7), and never longer than the server allows.
    private TimeSpan Timeout(string? header)
    {
        foreach (string choice in (header ?? "").Split(',', StringSplitOptions.TrimEntries))
        {
            if (choice.StartsWith("Second-", StringComparison.OrdinalIgnoreCase)
                && uint.TryParse(choice.AsSpan(7), NumberStyles.None, CultureInfo.InvariantCulture, out uint seconds) && seconds > 0)
            {
                return TimeSpan.FromTicks(Math.Min(seconds * TimeSpan.TicksPerSecond, _settings.MaxLockTimeout.Ticks));
            }

            if (choice.Equals("Infinite", StringComparison.OrdinalIgnoreCase))
            {
                break;
            }
        }

        return _settings.MaxLockTimeout;
    }

    private XElement ActiveLock(Request request, DavLock held)
    {
        VirtualPath root = request.Session.User.Root;
        VirtualPath path = held.Root.IsWithin(root) ? held.Root.RelativeTo(root) : VirtualPath.Root;
        long left = Math.Max(0, (long)Math.Ceiling((held.Expires - _settings.TimeProvider.GetUtcNow()).TotalSeconds));
        return new XElement(
            Dav.Ns + "activelock",
            new XElement(Dav.Ns + "locktype", new XElement(Dav.Ns + "write")),
            new XElement(Dav.Ns + "lockscope", new XElement(Dav.Ns + (held.Exclusive ? "exclusive" : "shared"))),
            new XElement(Dav.Ns + "depth", held.Infinite ? "infinity" : "0"),
            held.Owner is null ? null : XElement.Parse(held.Owner, LoadOptions.PreserveWhitespace),
            new XElement(Dav.Ns + "timeout", string.Create(CultureInfo.InvariantCulture, $"Second-{left}")),
            new XElement(Dav.Ns + "locktoken", new XElement(Dav.Ns + "href", held.Token)),
            new XElement(Dav.Ns + "lockroot", new XElement(Dav.Ns + "href", Href(path, collection: false))));
    }
}
