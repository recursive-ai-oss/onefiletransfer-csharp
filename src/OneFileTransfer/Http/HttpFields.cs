using System.Buffers;
using System.Collections;

namespace RecursiveAI.OneFileTransfer.Http;

/// <summary>
/// The fields of a header or trailer section (RFC 9110 §5): names compared without regard to case, order and repeats kept.
/// Values are the bytes on the wire read as Latin-1. Adding rejects anything that could start another line, so a value taken
/// from a peer or from storage cannot inject fields. Not safe for concurrent writes.
/// </summary>
public sealed class HttpFields : IEnumerable<KeyValuePair<string, string>>
{
    private static readonly SearchValues<char> TokenCharacters =
        SearchValues.Create("!#$%&'*+-.^_`|~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz");

    private readonly List<KeyValuePair<string, string>> _fields = [];

    internal bool IsReadOnly { get; set; }

    /// <summary>The number of field lines.</summary>
    public int Count => _fields.Count;

    /// <summary>
    /// The value of a field, repeats joined with a comma as RFC 9110 §5.3 allows; null when absent. Setting replaces every line
    /// of that name, and setting null removes them.
    /// </summary>
    /// <exception cref="ArgumentException">The name is not a token, or the value holds a control character or one above U+00FF.</exception>
    /// <exception cref="InvalidOperationException">The section has already been sent.</exception>
    public string? this[string name]
    {
        get
        {
            ArgumentNullException.ThrowIfNull(name);
            string? first = null;
            List<string>? all = null;
            foreach (KeyValuePair<string, string> field in _fields)
            {
                if (!string.Equals(field.Key, name, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                if (first is null)
                {
                    first = field.Value;
                }
                else
                {
                    (all ??= [first]).Add(field.Value);
                }
            }

            return all is null ? first : string.Join(", ", all);
        }

        set
        {
            if (value is not null)
            {
                Validate(name, value);
            }

            Remove(name);
            if (value is not null)
            {
                _fields.Add(new(name, value));
            }
        }
    }

    /// <summary>Adds a field line.</summary>
    /// <exception cref="ArgumentException">The name is not a token, or the value holds a control character or one above U+00FF.</exception>
    /// <exception cref="InvalidOperationException">The section has already been sent.</exception>
    public void Add(string name, string value)
    {
        Validate(name, value);
        ThrowIfReadOnly();
        _fields.Add(new(name, value));
    }

    /// <summary>Removes every line of a name.</summary>
    /// <exception cref="InvalidOperationException">The section has already been sent.</exception>
    public void Remove(string name)
    {
        ArgumentNullException.ThrowIfNull(name);
        ThrowIfReadOnly();
        _fields.RemoveAll(field => string.Equals(field.Key, name, StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>The value of each line of a name, in order.</summary>
    public IReadOnlyList<string> GetValues(string name)
    {
        ArgumentNullException.ThrowIfNull(name);
        List<string> values = [];
        foreach (KeyValuePair<string, string> field in _fields)
        {
            if (string.Equals(field.Key, name, StringComparison.OrdinalIgnoreCase))
            {
                values.Add(field.Value);
            }
        }

        return values;
    }

    /// <summary>True when a comma-separated field has this member, compared without regard to case.</summary>
    public bool HasToken(string name, string token)
    {
        ArgumentNullException.ThrowIfNull(token);
        foreach (string value in GetValues(name))
        {
            foreach (string member in value.Split(',', StringSplitOptions.TrimEntries))
            {
                if (string.Equals(member, token, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
        }

        return false;
    }

    /// <inheritdoc/>
    public IEnumerator<KeyValuePair<string, string>> GetEnumerator() => _fields.GetEnumerator();

    IEnumerator IEnumerable.GetEnumerator() => GetEnumerator();

    internal static bool IsToken(ReadOnlySpan<char> text) => !text.IsEmpty && !text.ContainsAnyExcept(TokenCharacters);

    // RFC 9110 §5.5: horizontal tab, visible characters, space and obs-text; no other control character.
    internal static bool IsFieldValue(ReadOnlySpan<char> text)
    {
        foreach (char c in text)
        {
            if (c is not '\t' && (c < ' ' || c == '\u007f' || c > '\u00ff'))
            {
                return false;
            }
        }

        return true;
    }

    // For the parser, which has already checked both.
    internal void Append(string name, string value) => _fields.Add(new(name, value));

    internal void Clear() => _fields.Clear();

    private static void Validate(string name, string value)
    {
        ArgumentNullException.ThrowIfNull(name);
        ArgumentNullException.ThrowIfNull(value);
        if (!IsToken(name))
        {
            throw new ArgumentException("A field name must be a token.", nameof(name));
        }

        if (!IsFieldValue(value))
        {
            throw new ArgumentException("A field value may not hold control characters or characters above U+00FF.", nameof(value));
        }
    }

    private void ThrowIfReadOnly()
    {
        if (IsReadOnly)
        {
            throw new InvalidOperationException("The fields have already been sent.");
        }
    }
}
