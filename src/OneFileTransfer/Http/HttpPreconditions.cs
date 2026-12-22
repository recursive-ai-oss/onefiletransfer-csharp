namespace RecursiveAI.OneFileTransfer.Http;

/// <summary>What the preconditions of a request allow.</summary>
public enum PreconditionResult
{
    /// <summary>Carry out the request.</summary>
    Proceed,

    /// <summary>Reply 304: the client's copy is current.</summary>
    NotModified,

    /// <summary>Reply 412 and change nothing.</summary>
    PreconditionFailed,
}

/// <summary>Conditional requests (RFC 9110 §13).</summary>
public static class HttpPreconditions
{
    /// <summary>
    /// Evaluates <c>If-Match</c>, <c>If-Unmodified-Since</c>, <c>If-None-Match</c> and <c>If-Modified-Since</c> in the order of
    /// §13.2.2. A tag list that cannot be read counts against the request, except that it never stops a GET or HEAD through
    /// <c>If-None-Match</c>. The answer and the change it guards are not atomic: a concurrent write can fall between them.
    /// </summary>
    /// <param name="method">The request method.</param>
    /// <param name="headers">The request fields.</param>
    /// <param name="exists">Whether the target has a current representation.</param>
    /// <param name="entityTag">Its entity tag, if it has one.</param>
    /// <param name="lastModified">When it last changed, if known.</param>
    public static PreconditionResult Evaluate(
        string method, HttpFields headers, bool exists, HttpEntityTag? entityTag, DateTimeOffset? lastModified)
    {
        ArgumentNullException.ThrowIfNull(method);
        ArgumentNullException.ThrowIfNull(headers);
        bool read = method is "GET" or "HEAD";
        DateTimeOffset? modified = exists && lastModified is { } time ? WholeSeconds(time) : null;

        if (headers["If-Match"] is { } match)
        {
            bool holds = match == "*"
                ? exists
                : exists && entityTag is { } tag && HttpEntityTag.TryParseList(match, out var tags) && Any(tags, tag, strong: true);
            if (!holds)
            {
                return PreconditionResult.PreconditionFailed;
            }
        }
        else if (HttpDate.TryParse(headers["If-Unmodified-Since"], out DateTimeOffset since) && modified > since)
        {
            return PreconditionResult.PreconditionFailed;
        }

        if (headers["If-None-Match"] is { } noneMatch)
        {
            bool matched;
            if (noneMatch == "*")
            {
                matched = exists;
            }
            else if (HttpEntityTag.TryParseList(noneMatch, out var tags))
            {
                matched = exists && entityTag is { } tag && Any(tags, tag, strong: false);
            }
            else
            {
                matched = !read;
            }

            if (matched)
            {
                return read ? PreconditionResult.NotModified : PreconditionResult.PreconditionFailed;
            }
        }
        else if (read && HttpDate.TryParse(headers["If-Modified-Since"], out DateTimeOffset after) && modified <= after)
        {
            return PreconditionResult.NotModified;
        }

        return PreconditionResult.Proceed;
    }

    /// <summary>
    /// Whether <c>Range</c> may be honoured (§13.1.5): true when there is no <c>If-Range</c>, or it names the current strong
    /// entity tag or exactly the current modification date.
    /// </summary>
    public static bool IfRangeAllows(HttpFields headers, HttpEntityTag? entityTag, DateTimeOffset? lastModified)
    {
        ArgumentNullException.ThrowIfNull(headers);
        if (headers["If-Range"] is not { } condition)
        {
            return true;
        }

        if (HttpDate.TryParse(condition, out DateTimeOffset date))
        {
            return lastModified is { } modified && WholeSeconds(modified) == date;
        }

        return entityTag is { } tag && HttpEntityTag.TryParseList(condition, out var tags) && tags.Count == 1 && tag.StrongEquals(tags[0]);
    }

    private static bool Any(IReadOnlyList<HttpEntityTag> tags, HttpEntityTag current, bool strong)
    {
        foreach (HttpEntityTag tag in tags)
        {
            if (strong ? current.StrongEquals(tag) : current.WeakEquals(tag))
            {
                return true;
            }
        }

        return false;
    }

    private static DateTimeOffset WholeSeconds(DateTimeOffset value) => value.AddTicks(-(value.UtcTicks % TimeSpan.TicksPerSecond));
}
