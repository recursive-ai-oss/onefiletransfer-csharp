using RecursiveAI.OneFileTransfer.Http;

namespace RecursiveAI.OneFileTransfer.WebDav;

/// <summary>One condition of an <c>If</c> list: a state token or an entity tag, possibly negated.</summary>
internal readonly record struct IfCondition(bool Not, string? StateToken, HttpEntityTag? EntityTag);

/// <summary>A list of conditions that must all hold, for the request's resource or a tagged one.</summary>
internal sealed record IfList(string? ResourceTag, IReadOnlyList<IfCondition> Conditions);

/// <summary>The <c>If</c> request header (RFC 4918 §10.4). It is true when any one of its lists is.</summary>
internal static class IfHeader
{
    private const int MaxConditions = 64;

    /// <summary>Parses the header. Anything outside the grammar, or more than 64 conditions, is refused with 400.</summary>
    public static IReadOnlyList<IfList> Parse(string value)
    {
        List<IfList> lists = [];
        string? tag = null;
        bool tagged = false;
        bool tagUsed = true;
        int conditions = 0;
        int i = 0;
        while (true)
        {
            Skip(value, ref i);
            if (i == value.Length)
            {
                break;
            }

            if (value[i] == '<')
            {
                // A resource tag; the untagged and tagged forms may not be mixed.
                if (!tagUsed || (!tagged && lists.Count > 0))
                {
                    throw Malformed();
                }

                tag = Bracketed(value, ref i, '>');
                tagged = true;
                tagUsed = false;
                continue;
            }

            if (value[i++] != '(')
            {
                throw Malformed();
            }

            List<IfCondition> list = [];
            while (true)
            {
                Skip(value, ref i);
                if (i == value.Length)
                {
                    throw Malformed();
                }

                if (value[i] == ')')
                {
                    i++;
                    break;
                }

                bool not = string.Compare(value, i, "Not", 0, 3, StringComparison.OrdinalIgnoreCase) == 0;
                if (not)
                {
                    i += 3;
                    Skip(value, ref i);
                }

                if (i == value.Length || ++conditions > MaxConditions)
                {
                    throw Malformed();
                }

                if (value[i] == '<')
                {
                    list.Add(new IfCondition(not, Bracketed(value, ref i, '>'), null));
                }
                else if (value[i] == '[')
                {
                    string text = Bracketed(value, ref i, ']');
                    if (!HttpEntityTag.TryParseList(text, out IReadOnlyList<HttpEntityTag> tags) || tags.Count != 1)
                    {
                        throw Malformed();
                    }

                    list.Add(new IfCondition(not, null, tags[0]));
                }
                else
                {
                    throw Malformed();
                }
            }

            if (list.Count == 0)
            {
                throw Malformed();
            }

            lists.Add(new IfList(tag, list));
            tagUsed = true;
        }

        return lists.Count > 0 && tagUsed ? lists : throw Malformed();
    }

    private static void Skip(string value, ref int i)
    {
        while (i < value.Length && value[i] is ' ' or '\t')
        {
            i++;
        }
    }

    private static string Bracketed(string value, ref int i, char close)
    {
        int end = value.IndexOf(close, i + 1);
        if (end < 0)
        {
            throw Malformed();
        }

        string inner = value[(i + 1)..end];
        i = end + 1;
        return inner;
    }

    private static DavException Malformed() => new(400);
}
