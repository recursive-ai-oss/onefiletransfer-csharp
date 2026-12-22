using System.Globalization;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Xml.Linq;
using RecursiveAI.OneFileTransfer.WebDav.Client;

namespace RecursiveAI.OneFileTransfer.WebDav;

// Write locks (RFC 4918 sections 6, 7, 9.10 and 9.11). The client remembers what it holds and sends the tokens with every
// change they cover (section 10.4).
public sealed partial class WebDavClient
{
    private readonly Lock _lock = new();
    private readonly Dictionary<string, Held> _held = new(StringComparer.Ordinal);

    /// <summary>
    /// Takes a write lock on a file, or on a directory and everything below it. Locking a path with nothing at it makes an
    /// empty file there on a server that follows RFC 4918. Changes made through this client while it holds the lock carry its
    /// token.
    /// </summary>
    /// <param name="path">What to lock.</param>
    /// <param name="timeout">How long the lock should live without a refresh; the server's choice when null.</param>
    /// <param name="shared">Take a shared lock instead of an exclusive one.</param>
    /// <param name="cancellationToken">Cancels.</param>
    /// <exception cref="PathConflictException">Someone else holds a lock (reply code 423).</exception>
    public async Task<WebDavLock> LockAsync(string path, TimeSpan? timeout = null, bool shared = false, CancellationToken cancellationToken = default)
    {
        string[] names = Below(path);
        string body = "<?xml version=\"1.0\" encoding=\"utf-8\"?><D:lockinfo xmlns:D=\"DAV:\"><D:lockscope><D:"
            + (shared ? "shared" : "exclusive") + "/></D:lockscope><D:locktype><D:write/></D:locktype></D:lockinfo>";
        using HttpResponseMessage response = await SendAsync(
            "LOCK",
            UrlOf(names, collection: false),
            r =>
            {
                r.Headers.Add("Depth", "infinity");
                AddTimeout(r, timeout);
                AddLockTokens(r, names);
            },
            () => Xml(body),
            cancellationToken).ConfigureAwait(false);
        await ExpectLockedAsync(response, cancellationToken).ConfigureAwait(false);
        XElement root = await ReadXmlAsync(response, cancellationToken).ConfigureAwait(false);

        // RFC 4918 section 10.5: a new lock's token is in the header.
        string? token = response.Headers.TryGetValues("Lock-Token", out IEnumerable<string>? values)
            ? values.First().Trim().TrimStart('<').TrimEnd('>')
            : root.Descendants(DavReplies.D + "locktoken").Elements(DavReplies.D + "href").FirstOrDefault()?.Value.Trim();
        if (string.IsNullOrEmpty(token) || token.Length > 1024 || token.Any(c => c is <= ' ' or >= '\u007f' or '<' or '>' or '(' or ')'))
        {
            throw new TransferProtocolException("The server granted a lock without a usable token.");
        }

        var granted = new WebDavLock(path, token, TimeoutOf(root, token), shared);
        Remember(granted, names);
        return granted;
    }

    /// <summary>Asks the server to keep a lock longer. Returns the lock with the new timeout.</summary>
    /// <exception cref="PathConflictException">The lock is no longer held (reply code 412).</exception>
    public async Task<WebDavLock> RefreshLockAsync(WebDavLock held, TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(held);
        string[] names = Below(held.Path);
        using HttpResponseMessage response = await SendAsync(
            "LOCK",
            UrlOf(names, collection: false),
            r =>
            {
                r.Headers.TryAddWithoutValidation("If", $"(<{held.Token}>)");
                AddTimeout(r, timeout);
            },
            null,
            cancellationToken).ConfigureAwait(false);
        await ExpectLockedAsync(response, cancellationToken).ConfigureAwait(false);
        XElement root = await ReadXmlAsync(response, cancellationToken).ConfigureAwait(false);
        WebDavLock refreshed = held with { Timeout = TimeoutOf(root, held.Token) };
        Remember(refreshed, names);
        return refreshed;
    }

    /// <summary>Gives a lock up.</summary>
    /// <exception cref="PathConflictException">The server does not hold it (reply code 409).</exception>
    public async Task UnlockAsync(WebDavLock held, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(held);
        string[] names = Below(held.Path);
        using HttpResponseMessage response = await SendAsync(
            "UNLOCK",
            UrlOf(names, collection: false),
            r => r.Headers.TryAddWithoutValidation("Lock-Token", $"<{held.Token}>"),
            null,
            cancellationToken).ConfigureAwait(false);
        Expect(response, "UNLOCK", HttpStatusCode.NoContent, HttpStatusCode.OK);
        lock (_lock)
        {
            _held.Remove(held.Token);
        }
    }

    private async Task ExpectLockedAsync(HttpResponseMessage response, CancellationToken cancellationToken)
    {
        if (response.StatusCode == HttpStatusCode.MultiStatus)
        {
            await ExpectWholeAsync(response, "LOCK", cancellationToken).ConfigureAwait(false);
        }

        Expect(response, "LOCK", HttpStatusCode.OK, HttpStatusCode.Created);
    }

    private static void AddTimeout(HttpRequestMessage request, TimeSpan? timeout)
    {
        if (timeout is { } wanted)
        {
            ArgumentOutOfRangeException.ThrowIfLessThan(wanted, TimeSpan.FromSeconds(1), nameof(timeout));
            request.Headers.Add("Timeout", "Second-" + ((long)Math.Min(wanted.TotalSeconds, uint.MaxValue)).ToString(CultureInfo.InvariantCulture));
        }
    }

    private static TimeSpan? TimeoutOf(XElement root, string token)
    {
        XElement? mine = root.Descendants(DavReplies.D + "activelock")
            .FirstOrDefault(a => a.Element(DavReplies.D + "locktoken")?.Element(DavReplies.D + "href")?.Value.Trim() == token);
        string? said = mine?.Element(DavReplies.D + "timeout")?.Value.Trim();
        return said is not null && said.StartsWith("Second-", StringComparison.OrdinalIgnoreCase)
            && uint.TryParse(said.AsSpan(7), NumberStyles.None, CultureInfo.InvariantCulture, out uint seconds)
                ? TimeSpan.FromSeconds(seconds)
                : null;
    }

    private void Remember(WebDavLock granted, string[] names)
    {
        lock (_lock)
        {
            _held[granted.Token] = new Held(names, granted.Timeout is { } life ? Environment.TickCount64 + (long)life.TotalMilliseconds : long.MaxValue);
        }
    }

    // Names the tokens of every held lock that lies on the way to, at, or below one of the changed paths: a lock on a parent
    // covers adding and removing its members, and deleting or moving a tree needs the locks inside it.
    private void AddLockTokens(HttpRequestMessage request, params string[][] changed)
    {
        StringBuilder? header = null;
        lock (_lock)
        {
            foreach ((string token, Held held) in _held)
            {
                if (held.Expires > Environment.TickCount64 && changed.Any(path => Covers(held.Names, path) || Covers(path, held.Names)))
                {
                    header ??= new StringBuilder();
                    header.Append('<').Append(UrlOf(held.Names, collection: false).AbsoluteUri).Append("> (<").Append(token).Append(">) ");
                }
            }
        }

        if (header is not null)
        {
            request.Headers.TryAddWithoutValidation("If", header.ToString().TrimEnd());
        }
    }

    private void ForgetLocks(string[] removed)
    {
        lock (_lock)
        {
            foreach (string token in _held.Where(h => Covers(removed, h.Value.Names)).Select(h => h.Key).ToArray())
            {
                _held.Remove(token);
            }
        }
    }

    private static bool Covers(string[] outer, string[] inner) =>
        outer.Length <= inner.Length && inner.AsSpan(0, outer.Length).SequenceEqual(outer);

    private sealed record Held(string[] Names, long Expires);
}
