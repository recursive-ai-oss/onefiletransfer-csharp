namespace RecursiveAI.OneFileTransfer.Http;

/// <summary>An entity tag (RFC 9110 §8.8.3).</summary>
public readonly record struct HttpEntityTag
{
    /// <summary>Makes a tag.</summary>
    /// <param name="opaqueTag">The text between the quotes.</param>
    /// <param name="isWeak">True for a weak validator.</param>
    /// <exception cref="ArgumentException">The text holds a space, a quote or a control character.</exception>
    public HttpEntityTag(string opaqueTag, bool isWeak = false)
    {
        ArgumentNullException.ThrowIfNull(opaqueTag);
        if (!IsOpaque(opaqueTag))
        {
            throw new ArgumentException("Not an entity tag.", nameof(opaqueTag));
        }

        OpaqueTag = opaqueTag;
        IsWeak = isWeak;
    }

    /// <summary>The text between the quotes.</summary>
    public string OpaqueTag { get; }

    /// <summary>True for a weak validator.</summary>
    public bool IsWeak { get; }

    /// <summary>Strong comparison (§8.8.3.2): the same tag, and neither weak.</summary>
    public bool StrongEquals(HttpEntityTag other) => !IsWeak && !other.IsWeak && WeakEquals(other);

    /// <summary>Weak comparison: the same tag.</summary>
    public bool WeakEquals(HttpEntityTag other) => string.Equals(OpaqueTag, other.OpaqueTag, StringComparison.Ordinal);

    /// <summary>The field form, quoted, with <c>W/</c> when weak.</summary>
    public override string ToString() => (IsWeak ? "W/\"" : "\"") + OpaqueTag + "\"";

    /// <summary>Reads a comma-separated list of tags, as in <c>If-Match</c>. <c>*</c> is not a tag.</summary>
    public static bool TryParseList(string? text, out IReadOnlyList<HttpEntityTag> tags)
    {
        List<HttpEntityTag> found = [];
        tags = found;
        if (text is null)
        {
            return false;
        }

        int i = 0;
        while (true)
        {
            while (i < text.Length && text[i] is ' ' or '\t' or ',')
            {
                i++;
            }

            if (i == text.Length)
            {
                return found.Count > 0;
            }

            bool weak = string.CompareOrdinal(text, i, "W/", 0, 2) == 0;
            i += weak ? 2 : 0;
            if (i >= text.Length || text[i] != '"')
            {
                return false;
            }

            int close = text.IndexOf('"', i + 1);
            if (close < 0 || !IsOpaque(text.AsSpan(i + 1, close - i - 1)))
            {
                return false;
            }

            found.Add(new HttpEntityTag(text[(i + 1)..close], weak));
            i = close + 1;
            while (i < text.Length && text[i] is ' ' or '\t')
            {
                i++;
            }

            if (i < text.Length && text[i] != ',')
            {
                return false;
            }
        }
    }

    // RFC 9110 section 8.8.3: no controls, spaces or quotes, and nothing beyond a single byte.
    private static bool IsOpaque(ReadOnlySpan<char> tag)
    {
        foreach (char c in tag)
        {
            if (c is <= ' ' or '"' or '\u007f' or > '\u00ff')
            {
                return false;
            }
        }

        return true;
    }
}
