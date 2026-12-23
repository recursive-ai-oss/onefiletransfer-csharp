using RecursiveAI.OneFileTransfer.Auditing;
using RecursiveAI.OneFileTransfer.Http;
using RecursiveAI.OneFileTransfer.Sessions;
using RecursiveAI.OneFileTransfer.Stores;

namespace RecursiveAI.OneFileTransfer.WebDav;

// The methods of HTTP and the ones that change the namespace.
public sealed partial class WebDavHandler
{
    private async Task GetAsync(Request request)
    {
        HttpExchange exchange = request.Exchange;
        CancellationToken aborted = exchange.Aborted;
        bool head = exchange.Method == "HEAD";
        FileEntry entry = await FindAsync(request, request.Path).ConfigureAwait(false) ?? throw new DavException(404);
        if (entry.IsDirectory)
        {
            throw NotAllowed(exchange);
        }

        HttpFields headers = exchange.ResponseHeaders;
        if (EntityTag(entry) is { } tag)
        {
            headers["ETag"] = tag.ToString();
        }

        if (entry.LastModified is { } modified)
        {
            headers["Last-Modified"] = HttpDate.Format(modified);
        }

        CheckPreconditions(request, entry);
        headers["Content-Type"] = ContentType(entry);
        headers["Accept-Ranges"] = "bytes";

        // Uploaded pages must not run as this server's own in a browser that has the user's password.
        headers["Content-Security-Policy"] = "sandbox";
        headers["X-Content-Type-Options"] = "nosniff";

        var range = new HttpRange(0, entry.Length);
        if (!head && HttpPreconditions.IfRangeAllows(exchange.RequestHeaders, EntityTag(entry), entry.LastModified))
        {
            switch (HttpRange.Evaluate(exchange.RequestHeaders["Range"], entry.Length, out HttpRange asked))
            {
                case RangeOutcome.Partial:
                    range = asked;
                    exchange.StatusCode = 206;
                    headers["Content-Range"] = range.ToContentRange(entry.Length);
                    break;
                case RangeOutcome.Unsatisfiable:
                    headers["Content-Range"] = $"bytes */{entry.Length}";
                    throw new DavException(416);
            }
        }

        exchange.ResponseContentLength = range.Length;
        if (head || _locks.IsPlaceholder(request.Store, StorePath(request, request.Path)) && entry.LastModified is null)
        {
            return;
        }

        FileDownload download = await request.Session.OpenDownloadAsync(request.Path, aborted).ConfigureAwait(false);
        await using (download.ConfigureAwait(false))
        {
            Stream content = await download.OpenReadAsync(
                range.Length == entry.Length ? ByteRange.All : new ByteRange(range.Offset, range.Length), aborted).ConfigureAwait(false);
            await using (content.ConfigureAwait(false))
            {
                await content.CopyToAsync(exchange.ResponseBody, CopyBufferBytes, aborted).ConfigureAwait(false);
            }

            await download.CompleteAsync().ConfigureAwait(false);
        }
    }

    private const int CopyBufferBytes = 64 * 1024;

    private static string ContentType(FileEntry entry) => entry.ContentType ?? "application/octet-stream";

    private async Task PutAsync(Request request)
    {
        HttpExchange exchange = request.Exchange;
        CancellationToken aborted = exchange.Aborted;
        if (exchange.RequestHeaders["Content-Range"] is not null)
        {
            // RFC 9110 §14.5: a partial PUT that is not supported is refused, not taken for the whole.
            throw new DavException(400);
        }

        FileEntry? existing = await StatAsync(request, request.Path).ConfigureAwait(false);
        if (request.Path.IsRoot || existing is { IsDirectory: true })
        {
            throw NotAllowed(exchange);
        }

        CheckPreconditions(request, existing);

        // The macOS client sends chunked and says how much is coming in a field of its own; a different amount is not the file.
        long? expected = exchange.RequestContentLength;
        if (expected is null && exchange.RequestHeaders["X-Expected-Entity-Length"] is { } text)
        {
            expected = long.TryParse(text, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out long length)
                ? length
                : throw new DavException(400);
        }

        VirtualPath storePath = StorePath(request, request.Path);
        FileEntry written;
        using (IDisposable change = _locks.Begin(
            request.Store,
            request.Principal,
            request.Tokens,
            storePath,
            existing is null && !_locks.IsPlaceholder(request.Store, storePath)
                ? [(storePath, ChangeKind.Content), (storePath, ChangeKind.Membership)]
                : [(storePath, ChangeKind.Content)]))
        {
            var options = new UploadOptions
            {
                ExpectedLength = expected,
                ContentType = exchange.RequestHeaders["Content-Type"],

                // Some desktop clients make a file empty, lock it and then send the content; observed black-box.
                ReplaceEmpty = _locks.Holds(request.Principal, request.Tokens, request.Store, storePath),
            };
            FileUpload upload;
            try
            {
                upload = await request.Session.OpenUploadAsync(request.Path, options, aborted).ConfigureAwait(false);
            }
            catch (PathNotFoundException)
            {
                // RFC 4918 §9.7.1: the parent collection is missing.
                throw new DavException(409);
            }

            await using (upload.ConfigureAwait(false))
            {
                await upload.CopyFromAsync(exchange.RequestBody, aborted).ConfigureAwait(false);
                written = await upload.CompleteAsync(aborted).ConfigureAwait(false);
            }
        }

        if (existing is null)
        {
            // Whatever a client set on an earlier file of this name is not this file's.
            if (!_locks.IsPlaceholder(request.Store, storePath))
            {
                _properties.Remove(request.Store, storePath);
            }
        }

        _locks.Written(request.Store, storePath);
        if (EntityTag(written) is { } tag)
        {
            exchange.ResponseHeaders["ETag"] = tag.ToString();
        }

        exchange.StatusCode = existing is null ? 201 : 204;
    }

    private async Task DeleteAsync(Request request)
    {
        HttpExchange exchange = request.Exchange;
        request.Session.Demand(Permissions.Delete, request.Path, AuditAction.Delete);
        if (request.Path.IsRoot)
        {
            throw new DavException(403);
        }

        if (exchange.RequestHeaders["Depth"] is { } depth && !depth.Equals("infinity", StringComparison.OrdinalIgnoreCase))
        {
            throw new DavException(400);
        }

        FileEntry? entry = await StatAsync(request, request.Path).ConfigureAwait(false);
        VirtualPath storePath = StorePath(request, request.Path);
        bool placeholder = _locks.IsPlaceholder(request.Store, storePath);
        CheckPreconditions(request, entry);
        using (_locks.Begin(
            request.Store, request.Principal, request.Tokens, storePath, (storePath, ChangeKind.Tree), (storePath, ChangeKind.Membership)))
        {
            if (entry is { IsDirectory: true })
            {
                await request.Session.DeleteDirectoryAsync(request.Path, recursive: true, exchange.Aborted).ConfigureAwait(false);
            }
            else
            {
                try
                {
                    // A user who may not look cannot tell a name that only a lock holds from a file the lock was taken on.
                    if (entry is not null || !placeholder || (request.Session.User.Permissions & (Permissions.Read | Permissions.List)) == 0)
                    {
                        await request.Session.DeleteFileAsync(request.Path, exchange.Aborted).ConfigureAwait(false);
                    }
                }
                catch (PathNotFoundException) when (placeholder)
                {
                    // There was only the lock.
                }
            }

            _locks.RemoveTree(request.Store, storePath);
            _properties.Remove(request.Store, storePath);
        }

        exchange.StatusCode = 204;
    }

    private async Task MakeCollectionAsync(Request request)
    {
        HttpExchange exchange = request.Exchange;
        request.Session.Demand(Permissions.CreateDirectory, request.Path, AuditAction.CreateDirectory);

        // RFC 4918 §9.3: a body means an extended MKCOL, which is not supported.
        if (exchange.RequestContentLength != 0
            && (await exchange.ReadRequestDocumentAsync(_settings.Host.Limits.MaxRequestDocumentBytes, exchange.Aborted).ConfigureAwait(false)).Length > 0)
        {
            throw new DavException(415);
        }

        VirtualPath storePath = StorePath(request, request.Path);
        if (request.Path.IsRoot || await StatAsync(request, request.Path).ConfigureAwait(false) is not null
            || _locks.IsPlaceholder(request.Store, storePath))
        {
            throw NotAllowed(exchange);
        }

        using (_locks.Begin(
            request.Store, request.Principal, request.Tokens, storePath, (storePath, ChangeKind.Content), (storePath, ChangeKind.Membership)))
        {
            try
            {
                await request.Session.CreateDirectoryAsync(request.Path, exchange.Aborted).ConfigureAwait(false);
            }
            catch (PathNotFoundException)
            {
                throw new DavException(409);
            }

            _properties.Remove(request.Store, storePath);
        }

        exchange.StatusCode = 201;
    }

    // COPY and MOVE (§9.8, §9.9).
    private async Task TransferAsync(Request request, bool move)
    {
        HttpExchange exchange = request.Exchange;
        TransferSession session = request.Session;
        CancellationToken aborted = exchange.Aborted;
        VirtualPath source = request.Path;
        session.Demand(
            move ? Permissions.Write | Permissions.Delete : Permissions.Read | Permissions.Write, source, move ? AuditAction.Rename : AuditAction.Copy);
        VirtualPath destination = Destination(request);
        bool overwrite = exchange.RequestHeaders["Overwrite"] switch
        {
            null or "T" or "t" => true,
            "F" or "f" => false,
            _ => throw new DavException(400),
        };
        string depth = exchange.RequestHeaders["Depth"] ?? "infinity";
        bool shallow = !move && depth == "0";
        if (!shallow && !depth.Equals("infinity", StringComparison.OrdinalIgnoreCase))
        {
            throw new DavException(400);
        }

        // The root cannot be moved or replaced, and nothing can go onto itself (RFC 4918 section 9.8.5).
        if (source.IsRoot || destination.IsRoot || source == destination)
        {
            throw session.RefusePath((source.IsRoot ? source : destination).Value, "the root, or the source itself, as destination");
        }

        FileEntry from = await StatAsync(request, source).ConfigureAwait(false) ?? throw new DavException(404);

        // Replacing a collection that holds the source would delete the source first.
        if (destination.IsWithin(source) || source.IsWithin(destination))
        {
            throw new DavException(409);
        }

        if (!await session.DirectoryExistsAsync(destination.Parent, aborted).ConfigureAwait(false))
        {
            throw new DavException(409);
        }

        FileEntry? to = await StatAsync(request, destination).ConfigureAwait(false);
        if (to is not null && !overwrite)
        {
            throw new DavException(412);
        }

        // Said before anything is removed: a destination that is replaced loses what it held.
        if (to is not null)
        {
            session.Demand(Permissions.Overwrite, destination, move ? AuditAction.Rename : AuditAction.Copy);
        }

        bool replaceTree = to is not null && (to.IsDirectory || from.IsDirectory);
        if (replaceTree)
        {
            session.Demand(Permissions.Delete, destination);
        }

        if (from.IsDirectory && !move)
        {
            session.Demand(Permissions.CreateDirectory, destination);
        }

        VirtualPath storeSource = StorePath(request, source);
        VirtualPath storeDestination = StorePath(request, destination);
        List<(VirtualPath, ChangeKind)> needs = [(storeDestination, replaceTree ? ChangeKind.Tree : ChangeKind.Content)];
        if (to is null || replaceTree)
        {
            needs.Add((storeDestination, ChangeKind.Membership));
        }

        if (move)
        {
            needs.Add((storeSource, ChangeKind.Tree));
            needs.Add((storeSource, ChangeKind.Membership));
        }

        using (_locks.Begin(request.Store, request.Principal, request.Tokens, storeSource, [.. needs]))
        {
            // §9.8.4: an overwritten collection is deleted first, so that nothing of it remains. Whatever can refuse what
            // follows is asked before that.
            FileEntry? checkedSource = null;
            if (replaceTree)
            {
                if (move)
                {
                    checkedSource = await session.CheckBeforeReplacingAsync(source, destination, aborted).ConfigureAwait(false);
                }
                else if (!shallow || !from.IsDirectory)
                {
                    await session.CheckCopyOverAsync(from, to!, aborted).ConfigureAwait(false);
                }

                if (to!.IsDirectory)
                {
                    await session.DeleteDirectoryAsync(destination, recursive: true, aborted).ConfigureAwait(false);
                }
                else
                {
                    await session.DeleteFileAsync(destination, aborted).ConfigureAwait(false);
                }
            }

            if (to is not null)
            {
                _properties.Remove(request.Store, storeDestination);
            }

            if (move)
            {
                await session.RenameAsync(source, destination, overwrite: to is not null && !replaceTree, checkedSource, aborted).ConfigureAwait(false);
                _locks.RemoveTree(request.Store, storeSource);
            }
            else if (shallow && from.IsDirectory)
            {
                await session.CreateDirectoryAsync(destination, aborted).ConfigureAwait(false);
            }
            else
            {
                await session.CopyAsync(source, destination, overwrite: to is not null && !replaceTree, aborted).ConfigureAwait(false);
            }

            _properties.Copy(request.Store, storeSource, storeDestination, request.Principal, move);
            _locks.Written(request.Store, storeDestination);
        }

        exchange.StatusCode = to is null ? 201 : 204;
    }

    // The Destination field (§10.3): an absolute URL on this server, or a path.
    private VirtualPath Destination(Request request)
    {
        HttpExchange exchange = request.Exchange;
        string value = exchange.RequestHeaders["Destination"] ?? throw new DavException(400);
        if (!HttpRequestTarget.TryParse(value, out HttpRequestTarget? target) || target.Path == "*")
        {
            throw new DavException(400);
        }

        if (target.Authority is { } authority && !SameAuthority(authority, exchange.Host))
        {
            request.Session.RefusePath(value, "the destination is on another host");
            throw new DavException(502);
        }

        return Resolve(request.Session, target);
    }
}
