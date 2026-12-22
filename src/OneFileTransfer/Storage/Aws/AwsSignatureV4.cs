using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace RecursiveAI.OneFileTransfer.Stores;

/// <summary>
/// A request in the canonical form AWS Signature Version 4 signs. A signer builds it from the request it is about to send; a
/// verifier builds it from the request it received, taking only the headers named in <c>SignedHeaders</c>.
/// </summary>
public sealed class CanonicalRequest
{
    /// <summary>The payload hash of a request whose body is not part of the signature.</summary>
    public const string UnsignedPayload = "UNSIGNED-PAYLOAD";

    /// <summary>The SHA-256 of an empty body.</summary>
    public const string EmptyPayloadHash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    /// <param name="method">The HTTP method, upper case.</param>
    /// <param name="path">
    /// The path, <em>not</em> percent-encoded, starting with <c>/</c>. It is encoded once and never normalised, as S3 requires.
    /// </param>
    /// <param name="query">Query parameters, not percent-encoded; a parameter without a value has an empty one.</param>
    /// <param name="headers">The headers to sign, which must include <c>host</c>. Repeated names are joined with commas.</param>
    /// <param name="payloadHash">The lower-case hex SHA-256 of the body, or <see cref="UnsignedPayload"/>.</param>
    public CanonicalRequest(
        string method,
        string path,
        IEnumerable<KeyValuePair<string, string>> query,
        IEnumerable<KeyValuePair<string, string>> headers,
        string payloadHash)
    {
        ArgumentException.ThrowIfNullOrEmpty(method);
        ArgumentNullException.ThrowIfNull(path);
        ArgumentNullException.ThrowIfNull(query);
        ArgumentNullException.ThrowIfNull(headers);
        ArgumentException.ThrowIfNullOrEmpty(payloadHash);

        Method = method;
        CanonicalUri = path.Length == 0 ? "/" : AwsSignatureV4.UriEncode(path, encodeSlash: false);
        CanonicalQueryString = AwsSignatureV4.CanonicalQuery(query);
        PayloadHash = payloadHash;

        SortedDictionary<string, string> canonical = new(StringComparer.Ordinal);
        foreach ((string name, string value) in headers)
        {
#pragma warning disable CA1308 // SigV4 header names are lower case.
            string lower = name.ToLowerInvariant();
#pragma warning restore CA1308
            string trimmed = Collapse(value);
            canonical[lower] = canonical.TryGetValue(lower, out string? earlier) ? $"{earlier},{trimmed}" : trimmed;
        }

        StringBuilder lines = new();
        foreach ((string name, string value) in canonical)
        {
            lines.Append(name).Append(':').Append(value).Append('\n');
        }

        CanonicalHeaders = lines.ToString();
        SignedHeaders = string.Join(';', canonical.Keys);
    }

    /// <summary>The HTTP method.</summary>
    public string Method { get; }

    /// <summary>The encoded path.</summary>
    public string CanonicalUri { get; }

    /// <summary>The encoded parameters, sorted by encoded name and then value.</summary>
    public string CanonicalQueryString { get; }

    /// <summary>One <c>name:value</c> line per signed header.</summary>
    public string CanonicalHeaders { get; }

    /// <summary>The signed header names, sorted and joined with <c>;</c>.</summary>
    public string SignedHeaders { get; }

    /// <summary>The body hash line.</summary>
    public string PayloadHash { get; }

    /// <summary>The canonical request text. It can contain a session token, so never log it.</summary>
    public override string ToString() =>
        $"{Method}\n{CanonicalUri}\n{CanonicalQueryString}\n{CanonicalHeaders}\n{SignedHeaders}\n{PayloadHash}";

    // Trim, and fold runs of spaces to one.
    private static string Collapse(string value)
    {
        string trimmed = value.Trim();
        if (!trimmed.Contains("  ", StringComparison.Ordinal))
        {
            return trimmed;
        }

        StringBuilder result = new(trimmed.Length);
        foreach (char c in trimmed)
        {
            if (c != ' ' || result[^1] != ' ')
            {
                result.Append(c);
            }
        }

        return result.ToString();
    }
}

/// <summary>Where and when a signature is valid.</summary>
/// <param name="Time">The signing time.</param>
/// <param name="Region">The region, such as <c>us-east-1</c>.</param>
/// <param name="Service">The service, <c>s3</c> by default.</param>
public readonly record struct CredentialScope(DateTimeOffset Time, string Region, string Service = "s3")
{
    /// <summary>The <c>x-amz-date</c> form of the time.</summary>
    public string AmzDate => Time.UtcDateTime.ToString("yyyyMMdd'T'HHmmss'Z'", CultureInfo.InvariantCulture);

    /// <summary>The day, as the scope names it.</summary>
    public string Date => Time.UtcDateTime.ToString("yyyyMMdd", CultureInfo.InvariantCulture);

    /// <summary><c>date/region/service/aws4_request</c>.</summary>
    public override string ToString() => $"{Date}/{Region}/{Service}/aws4_request";
}

/// <summary>
/// AWS Signature Version 4 as the Amazon S3 documentation describes it ("Authenticating Requests"), in the <c>Authorization</c>
/// header or in query parameters. A verifier computes the same <see cref="Signature"/> and compares it with
/// <see cref="CryptographicOperations.FixedTimeEquals"/>.
/// </summary>
public static class AwsSignatureV4
{
    /// <summary>The algorithm name.</summary>
    public const string Algorithm = "AWS4-HMAC-SHA256";

    /// <summary>The longest a presigned URL may be valid: seven days.</summary>
    public static TimeSpan MaxPresignedLifetime { get; } = TimeSpan.FromDays(7);

    /// <summary>
    /// Percent-encodes every UTF-8 byte except <c>A-Z a-z 0-9 - . _ ~</c>, with upper-case hex digits, keeping <c>/</c> when
    /// <paramref name="encodeSlash"/> is false.
    /// </summary>
    public static string UriEncode(string value, bool encodeSlash = true)
    {
        ArgumentNullException.ThrowIfNull(value);
        StringBuilder result = new(value.Length);
        foreach (byte b in Encoding.UTF8.GetBytes(value))
        {
            if (char.IsAsciiLetterOrDigit((char)b) || b is (byte)'-' or (byte)'.' or (byte)'_' or (byte)'~' || (b == '/' && !encodeSlash))
            {
                result.Append((char)b);
            }
            else
            {
                result.Append('%').Append(b.ToString("X2", CultureInfo.InvariantCulture));
            }
        }

        return result.ToString();
    }

    /// <summary>The canonical query string: names and values encoded, then sorted by encoded name and value.</summary>
    public static string CanonicalQuery(IEnumerable<KeyValuePair<string, string>> query)
    {
        ArgumentNullException.ThrowIfNull(query);
        List<(string Name, string Value)> encoded = [];
        foreach ((string name, string value) in query)
        {
            encoded.Add((UriEncode(name), UriEncode(value)));
        }

        encoded.Sort(static (a, b) =>
        {
            int byName = string.CompareOrdinal(a.Name, b.Name);
            return byName != 0 ? byName : string.CompareOrdinal(a.Value, b.Value);
        });
        return string.Join('&', encoded.ConvertAll(static p => $"{p.Name}={p.Value}"));
    }

    /// <summary>The text that is signed.</summary>
    public static string StringToSign(CredentialScope scope, CanonicalRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        return $"{Algorithm}\n{scope.AmzDate}\n{scope}\n{Hash(Encoding.UTF8.GetBytes(request.ToString()))}";
    }

    /// <summary>The lower-case hex signature of a request.</summary>
    public static string Signature(string secretAccessKey, CredentialScope scope, CanonicalRequest request)
    {
        byte[] key = SigningKey(secretAccessKey, scope);
        byte[] result = HMACSHA256.HashData(key, Encoding.UTF8.GetBytes(StringToSign(scope, request)));
        CryptographicOperations.ZeroMemory(key);
        return Convert.ToHexStringLower(result);
    }

    /// <summary>
    /// The key derived from a secret for one day, region and service. It signs the request and, for chunked uploads, every chunk
    /// after it. Treat it as a secret and clear it after use.
    /// </summary>
    public static byte[] SigningKey(string secretAccessKey, CredentialScope scope)
    {
        ArgumentException.ThrowIfNullOrEmpty(secretAccessKey);
        byte[] secret = Encoding.UTF8.GetBytes("AWS4" + secretAccessKey);
        byte[] key = HMACSHA256.HashData(secret, Encoding.UTF8.GetBytes(scope.Date));
        CryptographicOperations.ZeroMemory(secret);
        key = HMACSHA256.HashData(key, Encoding.UTF8.GetBytes(scope.Region));
        key = HMACSHA256.HashData(key, Encoding.UTF8.GetBytes(scope.Service));
        return HMACSHA256.HashData(key, "aws4_request"u8);
    }

    /// <summary>The value of the <c>Authorization</c> header for a signed request.</summary>
    public static string AuthorizationHeader(AwsCredentials credentials, CredentialScope scope, CanonicalRequest request)
    {
        ArgumentNullException.ThrowIfNull(credentials);
        ArgumentNullException.ThrowIfNull(request);
        return $"{Algorithm} Credential={credentials.AccessKeyId}/{scope},SignedHeaders={request.SignedHeaders},Signature={Signature(credentials.SecretAccessKey, scope, request)}";
    }

    /// <summary>
    /// The query string, without <c>?</c>, of a presigned URL: <paramref name="query"/> plus the authentication parameters. The
    /// body is unsigned. Whoever holds the URL can use it until it expires, so treat it as a credential and never log it.
    /// </summary>
    /// <param name="credentials">The signing credentials. A session token goes into the query.</param>
    /// <param name="scope">The signing time, region and service.</param>
    /// <param name="method">The method the URL is for.</param>
    /// <param name="path">The path, not percent-encoded.</param>
    /// <param name="query">The operation's own parameters, not encoded.</param>
    /// <param name="headers">Headers the user of the URL must send with exactly these values, <c>host</c> included.</param>
    /// <param name="expires">How long the URL is valid, in whole seconds from 1 second to <see cref="MaxPresignedLifetime"/>.</param>
    public static string PresignedQuery(
        AwsCredentials credentials,
        CredentialScope scope,
        string method,
        string path,
        IEnumerable<KeyValuePair<string, string>> query,
        IReadOnlyList<KeyValuePair<string, string>> headers,
        TimeSpan expires)
    {
        ArgumentNullException.ThrowIfNull(credentials);
        ArgumentNullException.ThrowIfNull(query);
        ArgumentNullException.ThrowIfNull(headers);
        ArgumentOutOfRangeException.ThrowIfLessThan(expires, TimeSpan.FromSeconds(1));
        ArgumentOutOfRangeException.ThrowIfGreaterThan(expires, MaxPresignedLifetime);

        // The signed header list is itself a signed parameter, so it is needed before the request can be built.
        string signed = new CanonicalRequest(method, path, [], headers, CanonicalRequest.UnsignedPayload).SignedHeaders;
        List<KeyValuePair<string, string>> parameters =
        [
            .. query,
            new("X-Amz-Algorithm", Algorithm),
            new("X-Amz-Credential", $"{credentials.AccessKeyId}/{scope}"),
            new("X-Amz-Date", scope.AmzDate),
            new("X-Amz-Expires", ((long)expires.TotalSeconds).ToString(CultureInfo.InvariantCulture)),
            new("X-Amz-SignedHeaders", signed),
        ];
        if (credentials.SessionToken is { } token)
        {
            parameters.Add(new("X-Amz-Security-Token", token));
        }

        var request = new CanonicalRequest(method, path, parameters, headers, CanonicalRequest.UnsignedPayload);
        return $"{request.CanonicalQueryString}&X-Amz-Signature={Signature(credentials.SecretAccessKey, scope, request)}";
    }

    internal static string Hash(ReadOnlySpan<byte> data) => Convert.ToHexStringLower(SHA256.HashData(data));
}
