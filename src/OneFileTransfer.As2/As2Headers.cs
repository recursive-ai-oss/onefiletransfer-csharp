using System.Collections;
using System.Text;

namespace RecursiveAI.OneFileTransfer.As2;

/// <summary>
/// An ordered list of header fields, looked up without regard to case. It carries the HTTP headers of a message or a receipt and
/// the MIME headers of the parts inside one. Values are single unfolded lines.
/// </summary>
public sealed class As2Headers : IEnumerable<KeyValuePair<string, string>>
{
    private readonly List<KeyValuePair<string, string>> _fields = [];

    /// <summary>The first value of a field, or null when it is absent. Setting replaces every field of the name; null removes it.</summary>
    /// <param name="name">The field name.</param>
    /// <exception cref="ArgumentException">The name or value is not a legal header.</exception>
    public string? this[string name]
    {
        get
        {
            foreach (KeyValuePair<string, string> f in _fields)
            {
                if (f.Key.Equals(name, StringComparison.OrdinalIgnoreCase))
                {
                    return f.Value;
                }
            }

            return null;
        }

        set
        {
            _fields.RemoveAll(f => f.Key.Equals(name, StringComparison.OrdinalIgnoreCase));
            if (value is not null)
            {
                Add(name, value);
            }
        }
    }

    /// <summary>The number of fields.</summary>
    public int Count => _fields.Count;

    /// <summary>Appends a field.</summary>
    /// <param name="name">A field name: printable ASCII without spaces or colons.</param>
    /// <param name="value">The value. Line breaks and other control characters are refused, so a value cannot add headers.</param>
    /// <exception cref="ArgumentException">The name or value is not a legal header.</exception>
    public void Add(string name, string value)
    {
        ArgumentException.ThrowIfNullOrEmpty(name);
        ArgumentNullException.ThrowIfNull(value);
        foreach (char c in name)
        {
            if (c is <= ' ' or >= (char)127 or ':')
            {
                throw new ArgumentException("A header name holds an illegal character.", nameof(name));
            }
        }

        foreach (char c in value)
        {
            if (char.IsControl(c) && c != '\t')
            {
                throw new ArgumentException("A header value holds a control character.", nameof(value));
            }
        }

        _fields.Add(new(name, value));
    }

    /// <inheritdoc/>
    public IEnumerator<KeyValuePair<string, string>> GetEnumerator() => _fields.GetEnumerator();

    IEnumerator IEnumerable.GetEnumerator() => GetEnumerator();

    internal byte[] ToMimeBytes()
    {
        var b = new StringBuilder();
        foreach ((string name, string value) in _fields)
        {
            b.Append(name).Append(": ").Append(value).Append("\r\n");
        }

        b.Append("\r\n");
        return Encoding.UTF8.GetBytes(b.ToString());
    }
}
