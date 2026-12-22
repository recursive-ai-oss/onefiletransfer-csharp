using System.Text;

namespace RecursiveAI.OneFileTransfer.As2;

/// <summary>The AS2-From and AS2-To names of RFC 4130 §6.2: 1 to 128 printable ASCII characters, case-sensitive.</summary>
public static class As2Name
{
    /// <summary>Whether <paramref name="name"/> can be an AS2 name.</summary>
    /// <param name="name">The name itself, without quotes.</param>
    public static bool IsValid(string? name)
    {
        if (name is null || name.Length is 0 or > 128)
        {
            return false;
        }

        foreach (char c in name)
        {
            if (c is < ' ' or > '~')
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>The header value for a name: as it is when it is an atomic name, else quoted with <c>"</c> and <c>\</c> escaped.</summary>
    /// <param name="name">The name itself.</param>
    /// <exception cref="ArgumentException">The name is not a legal AS2 name.</exception>
    public static string Format(string name)
    {
        if (!IsValid(name))
        {
            throw new ArgumentException("An AS2 name is 1 to 128 printable ASCII characters.", nameof(name));
        }

        if (name.AsSpan().IndexOfAny(' ', '"', '\\') < 0)
        {
            return name;
        }

        var b = new StringBuilder("\"");
        foreach (char c in name)
        {
            if (c is '"' or '\\')
            {
                b.Append('\\');
            }

            b.Append(c);
        }

        return b.Append('"').ToString();
    }

    /// <summary>Reads a header value back into a name.</summary>
    /// <param name="value">The header value, quoted or not. Surrounding white space is ignored.</param>
    /// <param name="name">The name, or empty when the value is not one.</param>
    public static bool TryParse(string? value, out string name)
    {
        name = string.Empty;
        if (value is null)
        {
            return false;
        }

        string v = value.Trim();
        if (v.Length >= 2 && v[0] == '"' && v[^1] == '"')
        {
            var b = new StringBuilder();
            for (int i = 1; i < v.Length - 1; i++)
            {
                if (v[i] == '"')
                {
                    return false;
                }

                if (v[i] == '\\')
                {
                    if (++i >= v.Length - 1 || v[i] is not ('"' or '\\'))
                    {
                        return false;
                    }
                }

                b.Append(v[i]);
            }

            v = b.ToString();
        }

        // An unquoted name with a space or quote breaks the grammar; older products send them, and the value is still unambiguous.
        if (!IsValid(v))
        {
            return false;
        }

        name = v;
        return true;
    }
}
