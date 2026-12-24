using System.Linq;
using System.Globalization;
using System.Text;
using System.Xml.Linq;
using RecursiveAI.OneFileTransfer.Http;
using RecursiveAI.OneFileTransfer.Sessions;
using RecursiveAI.OneFileTransfer.Stores;
using RecursiveAI.OneFileTransfer.Users;

namespace RecursiveAI.OneFileTransfer.WebDav;

/// <summary>
/// Serves WebDAV requests over any <see cref="HttpExchange"/>. One handler holds the locks and client-set properties of its
/// share, in memory: give every server of the same files the same handler.
/// </summary>
public sealed partial class WebDavHandler
{
    internal const string Protocol = "webdav";

    private const string Allow = "OPTIONS, GET, HEAD, PUT, DELETE, MKCOL, COPY, MOVE, PROPFIND, PROPPATCH, LOCK, UNLOCK";

    private readonly WebDavSettings _settings;
    private readonly string _pathBase;
    private readonly HttpBasicAuthentication _basic;
    private readonly LockManager _locks;
    private readonly DeadProperties _properties;

    /// <summary>Creates a handler.</summary>
    /// <exception cref="ArgumentException">A setting is out of range.</exception>
    public WebDavHandler(WebDavSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);
        ArgumentNullException.ThrowIfNull(settings.Host);
        ArgumentNullException.ThrowIfNull(settings.PathBase);
        ArgumentOutOfRangeException.ThrowIfLessThan(settings.MaxLockTimeout, TimeSpan.FromSeconds(1));
        _settings = settings;
        _pathBase = settings.PathBase.TrimEnd('/');
        if (_pathBase.Length > 0 && _pathBase[0] != '/')
        {
            throw new ArgumentException("PathBase starts with a slash.", nameof(settings));
        }

        _basic = new HttpBasicAuthentication(settings.Host)
        {
            Realm = settings.Realm,
            AllowBasicOverPlaintext = settings.AllowBasicOverPlaintext,
            CredentialCacheLifetime = settings.CredentialCacheLifetime,
        };
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(settings.MaxLocksPerResource);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(settings.MaxLockOwnerCharacters);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(settings.MaxLockDiscoveryCharacters);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(settings.MaxRequestedPropertyNameCharacters);
        _locks = new LockManager(settings.TimeProvider, settings.MaxLocksPerUser, settings.MaxLocksPerResource, settings.MaxLocks);
        ArgumentOutOfRangeException.ThrowIfNegative(settings.MaxPropertyBytesPerUser);
        ArgumentOutOfRangeException.ThrowIfNegative(settings.MaxPropertyBytes);
        _properties = new DeadProperties(settings.MaxPropertyBytesPerUser, settings.MaxPropertyBytes);
    }

    /// <summary>Forgets remembered passwords, so that the next request of each user asks the provider.</summary>
    public void ForgetCredentials() => _basic.ForgetCredentials();

    /// <summary>Serves one request: an <see cref="HttpHandler"/>.</summary>
    public async Task HandleAsync(HttpExchange exchange)
    {
        ArgumentNullException.ThrowIfNull(exchange);
        string path = exchange.Target.Path;
        if (path != "*" && !IsUnderBase(path))
        {
            exchange.StatusCode = 404;
            return;
        }

        TransferSession? session = await LoginAsync(exchange).ConfigureAwait(false);
        if (session is null)
        {
            return;
        }

        await using (session.ConfigureAwait(false))
        {
            var request = new Request(exchange, session);
            try
            {
                await DispatchAsync(request).ConfigureAwait(false);
            }
            catch (DavException e) when (!exchange.ResponseStarted)
            {
                exchange.StatusCode = e.Status;
                if (e.Error is not null)
                {
                    using var writer = new DavWriter(exchange, e.Status, "error");
                    writer.Element(e.Error);
                    await writer.EndAsync().ConfigureAwait(false);
                }
            }
            catch (LockedException e) when (!exchange.ResponseStarted)
            {
                await WriteLockedAsync(request, e).ConfigureAwait(false);
            }
        }
    }

    private async ValueTask<TransferSession?> LoginAsync(HttpExchange exchange)
    {
        if (exchange.ClientCertificate is { } certificate && exchange.RequestHeaders["Authorization"] is null)
        {
            try
            {
                return await _settings.Host.LoginAsync(
                    new ClientCertificateCredential(certificate), exchange.CreateTransferConnection(Protocol), exchange.Aborted).ConfigureAwait(false);
            }
            catch (AuthenticationFailedException)
            {
                // The certificate names nobody: ask for a password instead.
            }
            catch (LimitExceededException)
            {
                exchange.StatusCode = 503;
                exchange.ResponseHeaders["Retry-After"] = "1";
                return null;
            }
        }

        return await _basic.AuthenticateAsync(exchange, Protocol, exchange.Aborted).ConfigureAwait(false);
    }

    private async Task DispatchAsync(Request request)
    {
        HttpExchange exchange = request.Exchange;
        if (exchange.Method == "OPTIONS")
        {
            exchange.ResponseHeaders["DAV"] = "1, 2";
            exchange.ResponseHeaders["Allow"] = Allow;
            exchange.ResponseHeaders["Accept-Ranges"] = "bytes";

            // What the Windows and Office clients look for before they use WebDAV ([MS-WDVME] 3.2.5.1).
            exchange.ResponseHeaders["MS-Author-Via"] = "DAV";
            exchange.ResponseContentLength = 0;
            return;
        }

        // An absolute target names its own host, which has to be this one.
        if (exchange.Target.Authority is { } authority && !SameAuthority(authority, exchange.RequestHeaders["Host"]))
        {
            throw request.Session.RefusePath(exchange.Target.Raw, "the request names another host");
        }

        request.Path = Resolve(request.Session, exchange.Target);
        await EvaluateIfAsync(request).ConfigureAwait(false);
        await (exchange.Method switch
        {
            "GET" or "HEAD" => GetAsync(request),
            "PUT" => PutAsync(request),
            "DELETE" => DeleteAsync(request),
            "MKCOL" => MakeCollectionAsync(request),
            "COPY" => TransferAsync(request, move: false),
            "MOVE" => TransferAsync(request, move: true),
            "PROPFIND" => PropFindAsync(request),
            "PROPPATCH" => PropPatchAsync(request),
            "LOCK" => LockAsync(request),
            "UNLOCK" => UnlockAsync(request),
            _ => throw NotAllowed(exchange),
        }).ConfigureAwait(false);
    }

    private static DavException NotAllowed(HttpExchange exchange)
    {
        exchange.ResponseHeaders["Allow"] = Allow;
        return new DavException(405);
    }

    // Paths and hrefs.

    private bool IsUnderBase(string path) =>
        path.StartsWith(_pathBase, StringComparison.Ordinal) && (path.Length == _pathBase.Length || path[_pathBase.Length] == '/');

    // The user path a URL names. Nothing is normalised: a path that needs it is refused.
    private VirtualPath Resolve(TransferSession session, HttpRequestTarget target)
    {
        // A name cannot hold a slash, so an encoded one is an attempt to make one path read as another.
        if (target.RawPath.Contains("%2f", StringComparison.OrdinalIgnoreCase) || target.RawPath.Contains("%5c", StringComparison.OrdinalIgnoreCase))
        {
            throw session.RefusePath(target.RawPath, "encoded separator");
        }

        if (!IsUnderBase(target.Path))
        {
            throw session.RefusePath(target.RawPath, "outside the share");
        }

        string relative = target.Path[_pathBase.Length..];
        relative = relative.StartsWith('/') ? relative[1..] : relative;
        relative = relative.EndsWith('/') ? relative[..^1] : relative;
        return relative.Length == 0 ? VirtualPath.Root : session.ResolveName(relative);
    }

    private string Href(VirtualPath path, bool collection)
    {
        var href = new StringBuilder(_pathBase);
        if (!path.IsRoot)
        {
            foreach (string name in path.Value[1..].Split('/'))
            {
                href.Append('/').Append(Uri.EscapeDataString(name));
            }
        }

        if (collection || path.IsRoot)
        {
            href.Append('/');
        }

        return href.ToString();
    }

    private static bool SameAuthority(string first, string? second)
    {
        static string Normal(string value) =>
            value.EndsWith(":443", StringComparison.Ordinal) ? value[..^4] : value.EndsWith(":80", StringComparison.Ordinal) ? value[..^3] : value;

        return second is not null && string.Equals(Normal(first), Normal(second), StringComparison.OrdinalIgnoreCase);
    }

    private static VirtualPath StorePath(Request request, VirtualPath path) => request.Session.User.Root.Combine(path);

    // State of a resource.

    // Null also when the user may not look: a user who may only upload still can.
    private static async ValueTask<FileEntry?> StatAsync(Request request, VirtualPath path) =>
        (request.Session.User.Permissions & (Permissions.Read | Permissions.List)) == 0
            ? null
            : await request.Session.StatAsync(path, request.Exchange.Aborted).ConfigureAwait(false);

    // The entry, or the empty one a lock on an unused name stands for.
    private async ValueTask<FileEntry?> FindAsync(Request request, VirtualPath path)
    {
        FileEntry? entry = await request.Session.StatAsync(path, request.Exchange.Aborted).ConfigureAwait(false);
        return entry ?? (_locks.IsPlaceholder(request.Store, StorePath(request, path))
            ? new FileEntry(path, FileEntryKind.File, 0, null)
            : null);
    }

    private static HttpEntityTag? EntityTag(FileEntry? entry)
    {
        if (entry is null || entry.IsDirectory)
        {
            return null;
        }

        string? tag = entry.ETag?.Trim('"');
        if (tag is null || tag.AsSpan().ContainsAnyExceptInRange('!', '~') || tag.Contains('"', StringComparison.Ordinal))
        {
            if (entry.LastModified is not { } modified)
            {
                return null;
            }

            tag = string.Create(CultureInfo.InvariantCulture, $"{modified.UtcTicks:x}-{entry.Length:x}");
        }

        return new HttpEntityTag(tag);
    }

    // The If header: the tokens it submits, and 412 unless one of its lists holds (RFC 4918 §10.4).
    private async ValueTask EvaluateIfAsync(Request request)
    {
        if (request.Exchange.RequestHeaders["If"] is not { } header)
        {
            return;
        }

        IReadOnlyList<IfList> lists = IfHeader.Parse(header);
        foreach (IfList list in lists)
        {
            foreach (IfCondition condition in list.Conditions)
            {
                if (condition.StateToken is { } token)
                {
                    request.Tokens.Add(token);
                }
            }
        }

        foreach (IfList list in lists)
        {
            VirtualPath path = request.Path;
            if (list.ResourceTag is { } tag)
            {
                if (!HttpRequestTarget.TryParse(tag, out HttpRequestTarget? target))
                {
                    throw new DavException(400);
                }

                // A resource elsewhere has no state here, so its list cannot hold.
                if ((target.Authority is { } authority && !SameAuthority(authority, request.Exchange.Host)) || !IsUnderBase(target.Path))
                {
                    continue;
                }

                path = Resolve(request.Session, target);
            }

            if (await HoldsAsync(request, path, list.Conditions).ConfigureAwait(false))
            {
                return;
            }
        }

        throw new DavException(412);
    }

    private async ValueTask<bool> HoldsAsync(Request request, VirtualPath path, IReadOnlyList<IfCondition> conditions)
    {
        List<DavLock> locks = _locks.Covering(request.Store, StorePath(request, path));
        HttpEntityTag? current = null;
        bool looked = false;
        foreach (IfCondition condition in conditions)
        {
            bool matches;
            if (condition.StateToken is { } token)
            {
                matches = locks.Any(l => l.Token == token);
            }
            else
            {
                if (!looked)
                {
                    current = EntityTag(await StatAsync(request, path).ConfigureAwait(false));
                    looked = true;
                }

                matches = current is { } tag && tag.StrongEquals(condition.EntityTag!.Value);
            }

            if (matches == condition.Not)
            {
                return false;
            }
        }

        return true;
    }

    // RFC 9110 §13, for the methods that change or fetch a file.
    private static void CheckPreconditions(Request request, FileEntry? entry)
    {
        HttpExchange exchange = request.Exchange;
        PreconditionResult result = HttpPreconditions.Evaluate(
            exchange.Method, exchange.RequestHeaders, entry is not null, EntityTag(entry), entry?.LastModified);
        if (result != PreconditionResult.Proceed)
        {
            throw new DavException(result == PreconditionResult.NotModified ? 304 : 412);
        }
    }

    private async ValueTask WriteLockedAsync(Request request, LockedException locked)
    {
        // A lock rooted above the user's own root is reported as being on the root, which says nothing about what is above.
        VirtualPath root = request.Session.User.Root;
        IEnumerable<XElement> hrefs = locked.Blocked.Select(
            path => new XElement(Dav.Ns + "href", Href(path.IsWithin(root) ? path.RelativeTo(root) : VirtualPath.Root, collection: false)));
        if (!locked.MembersOnly)
        {
            using var error = new DavWriter(request.Exchange, 423, "error");
            error.Element(new XElement(Dav.Ns + "lock-token-submitted", hrefs));
            await error.EndAsync().ConfigureAwait(false);
            return;
        }

        using var writer = new DavWriter(request.Exchange, 207, "multistatus");
        foreach (XElement href in hrefs)
        {
            writer.Element(new XElement(Dav.Ns + "response", href, new XElement(Dav.Ns + "status", Dav.Status(423))));
        }

        await writer.EndAsync().ConfigureAwait(false);
    }

    // What one request carries through its handling.
    private sealed class Request(HttpExchange exchange, TransferSession session)
    {
        public HttpExchange Exchange => exchange;

        public TransferSession Session => session;

        public IFileStore Store => session.User.Store;

        public string Principal => session.User.Name;

        public VirtualPath Path { get; set; }

        public HashSet<string> Tokens { get; } = new(StringComparer.Ordinal);
    }
}
