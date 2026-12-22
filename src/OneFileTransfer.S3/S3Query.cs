using System.Text;

namespace RecursiveAI.OneFileTransfer.S3;

// The query string, percent-decoded once as strict UTF-8.
internal sealed class S3Query
{
    private const int MaxParameters = 100;

    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    private readonly List<KeyValuePair<string, string>> _parameters;

    private S3Query(List<KeyValuePair<string, string>> parameters) => _parameters = parameters;

    public IReadOnlyList<KeyValuePair<string, string>> All => _parameters;

    public bool Has(string name) => Get(name) is not null;

    public string? Get(string name)
    {
        foreach ((string key, string value) in _parameters)
        {
            if (key == name)
            {
                return value;
            }
        }

        return null;
    }

    public static S3Query Parse(string? raw)
    {
        List<KeyValuePair<string, string>> parameters = [];
        if (raw is not null)
        {
            foreach (string pair in raw.Split('&', StringSplitOptions.RemoveEmptyEntries))
            {
                if (parameters.Count == MaxParameters)
                {
                    throw S3Error.InvalidArgument("There are too many query parameters.");
                }

                int equals = pair.IndexOf('=', StringComparison.Ordinal);
                string name = Decode(equals < 0 ? pair : pair[..equals]);
                string value = equals < 0 ? "" : Decode(pair[(equals + 1)..]);

                // Two values for one parameter would let a signature cover one and the server act on the other.
                if (parameters.Exists(p => p.Key == name))
                {
                    throw S3Error.InvalidArgument("A query parameter is repeated.");
                }

                parameters.Add(new(name, value));
            }
        }

        return new S3Query(parameters);
    }

    // RFC 3986 percent decoding; the input is visible ASCII.
    public static string Decode(string text)
    {
        if (!text.Contains('%', StringComparison.Ordinal))
        {
            return text;
        }

        byte[] bytes = new byte[Encoding.UTF8.GetByteCount(text)];
        byte[] source = Encoding.UTF8.GetBytes(text);
        int length = 0;
        for (int i = 0; i < source.Length; i++)
        {
            byte value = source[i];
            if (value == '%')
            {
                if (i + 2 >= source.Length || !char.IsAsciiHexDigit((char)source[i + 1]) || !char.IsAsciiHexDigit((char)source[i + 2]))
                {
                    throw S3Error.InvalidArgument("A percent escape is malformed.");
                }

                value = Convert.FromHexString([(char)source[i + 1], (char)source[i + 2]])[0];
                i += 2;
            }

            bytes[length++] = value;
        }

        try
        {
            return StrictUtf8.GetString(bytes, 0, length);
        }
        catch (DecoderFallbackException)
        {
            throw S3Error.InvalidArgument("A name is not valid UTF-8.");
        }
    }
}
