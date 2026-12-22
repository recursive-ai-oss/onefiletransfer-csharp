using System.Linq;
using System.Globalization;
using System.Text;
using RecursiveAI.OneFileTransfer.Http;
using RecursiveAI.OneFileTransfer.Stores;

namespace RecursiveAI.OneFileTransfer.S3;

// What a request says about its own signature (Amazon S3 API reference, "Authenticating requests": the Authorization header and
// query parameters). Parsing checks everything that can be checked without the secret.
internal sealed class SigV4Request
{
    private const string AmzDateFormat = "yyyyMMdd'T'HHmmss'Z'";

    private SigV4Request(
        string accessKeyId, CredentialScope scope, string signature, CanonicalRequest canonical, bool presigned)
    {
        AccessKeyId = accessKeyId;
        Scope = scope;
        Signature = signature;
        Canonical = canonical;
        IsPresigned = presigned;
    }

    public string AccessKeyId { get; }

    // The scope as the client gave it, with the request's own time.
    public CredentialScope Scope { get; }

    public string Signature { get; }

    public CanonicalRequest Canonical { get; }

    public bool IsPresigned { get; }

    public static SigV4Request Parse(HttpExchange exchange, S3Query query, DateTimeOffset now, TimeSpan skew)
    {
        HttpFields headers = exchange.RequestHeaders;
        string? authorization = headers["Authorization"];
        bool presigned = query.Has("X-Amz-Signature") || query.Has("X-Amz-Algorithm");
        if (authorization is null && !presigned)
        {
            throw S3Error.AccessDenied("Anonymous requests are not accepted.");
        }

        if (authorization is not null && presigned)
        {
            throw S3Error.InvalidArgument("Only one authentication method is allowed.");
        }

        if (headers["x-amz-security-token"] is not null || query.Has("X-Amz-Security-Token"))
        {
            throw S3Error.Of("InvalidToken", 400, "Session tokens are not issued by this server.");
        }

        string? credential;
        string? signedHeaders;
        string? signature;
        string? date;
        TimeSpan expires = default;
        if (presigned)
        {
            if (query.Get("X-Amz-Algorithm") != AwsSignatureV4.Algorithm)
            {
                throw QueryError("X-Amz-Algorithm must be " + AwsSignatureV4.Algorithm + ".");
            }

            credential = query.Get("X-Amz-Credential");
            signedHeaders = query.Get("X-Amz-SignedHeaders");
            signature = query.Get("X-Amz-Signature");
            date = query.Get("X-Amz-Date");
            if (!long.TryParse(query.Get("X-Amz-Expires"), NumberStyles.None, CultureInfo.InvariantCulture, out long seconds)
                || seconds < 1 || seconds > (long)AwsSignatureV4.MaxPresignedLifetime.TotalSeconds)
            {
                throw QueryError("X-Amz-Expires must be from 1 to 604800 seconds.");
            }

            expires = TimeSpan.FromSeconds(seconds);
        }
        else
        {
            const string Prefix = AwsSignatureV4.Algorithm + " ";
            if (!authorization!.StartsWith(Prefix, StringComparison.Ordinal))
            {
                throw S3Error.InvalidRequest("Only " + AwsSignatureV4.Algorithm + " authorization is supported.");
            }

            credential = signedHeaders = signature = null;
            foreach (string part in authorization[Prefix.Length..].Split(',', StringSplitOptions.TrimEntries))
            {
                if (part.StartsWith("Credential=", StringComparison.Ordinal) && credential is null)
                {
                    credential = part["Credential=".Length..];
                }
                else if (part.StartsWith("SignedHeaders=", StringComparison.Ordinal) && signedHeaders is null)
                {
                    signedHeaders = part["SignedHeaders=".Length..];
                }
                else if (part.StartsWith("Signature=", StringComparison.Ordinal) && signature is null)
                {
                    signature = part["Signature=".Length..];
                }
                else
                {
                    throw HeaderError();
                }
            }

            date = headers["x-amz-date"];
        }

        if (credential is null || signedHeaders is null || signature is null)
        {
            throw presigned ? QueryError("A query authentication parameter is missing.") : HeaderError();
        }

        DateTimeOffset time;
        if (date is not null)
        {
            if (!DateTimeOffset.TryParseExact(
                date, AmzDateFormat, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out time))
            {
                throw S3Error.AccessDenied("The request time is not in the form yyyyMMddTHHmmssZ.");
            }
        }
        else if (presigned || !HttpDate.TryParse(headers["Date"], out time))
        {
            throw S3Error.AccessDenied("The request has no valid date.");
        }

        // access-key/date/region/service/aws4_request
        string[] scope = credential.Split('/');
        if (scope.Length != 5 || scope[0].Length == 0 || scope[2].Length == 0 || scope[3] != "s3" || scope[4] != "aws4_request"
            || scope[1] != time.UtcDateTime.ToString("yyyyMMdd", CultureInfo.InvariantCulture))
        {
            throw presigned ? QueryError("The credential scope is not valid.") : HeaderError();
        }

        if (presigned)
        {
            if (time - now > skew)
            {
                throw S3Error.AccessDenied("The request is not yet valid.");
            }

            if (now - time > expires)
            {
                throw S3Error.AccessDenied("Request has expired.");
            }
        }
        else if ((now - time).Duration() > skew)
        {
            throw S3Error.Of("RequestTimeTooSkewed", 403, "The difference between the request time and the current time is too large.");
        }

        string[] names = signedHeaders.Split(';');
        if (!names.Contains("host", StringComparer.Ordinal))
        {
            throw presigned ? QueryError("The host header must be signed.") : HeaderError();
        }

        // Every header that changes what an x-amz request does has to be covered by the signature.
        foreach ((string name, _) in headers)
        {
            if (name.StartsWith("x-amz-", StringComparison.OrdinalIgnoreCase)
                && !names.Contains(name, StringComparer.OrdinalIgnoreCase)
                && !(presigned && name.Equals("x-amz-content-sha256", StringComparison.OrdinalIgnoreCase)))
            {
                throw S3Error.AccessDenied("There were headers present in the request which were not signed.");
            }
        }

        // A presigned URL signs no body unless its signature also covers the header that says otherwise.
        string? payloadHash = presigned && !names.Contains("x-amz-content-sha256", StringComparer.Ordinal) ? null : headers["x-amz-content-sha256"];
        if (payloadHash is null)
        {
            payloadHash = presigned
                ? CanonicalRequest.UnsignedPayload
                : throw S3Error.InvalidRequest("Missing required header for this request: x-amz-content-sha256.");
        }

        List<KeyValuePair<string, string>> signed = [];
        foreach (string name in names)
        {
            if (name == "host")
            {
                signed.Add(new(name, exchange.Host ?? ""));
                continue;
            }

            foreach (string value in headers.GetValues(name))
            {
                // Field values are read as Latin-1; a client signs the UTF-8 bytes it sent.
                signed.Add(new(name, Encoding.UTF8.GetString(Encoding.Latin1.GetBytes(value))));
            }
        }

        var canonical = new CanonicalRequest(
            exchange.Method,
            exchange.Target.Path,
            query.All.Where(static p => p.Key != "X-Amz-Signature"),
            signed,
            payloadHash);

        // A list that is not the sorted, lower-case form is not what was signed.
        if (canonical.SignedHeaders != signedHeaders)
        {
            throw S3Error.SignatureDoesNotMatch();
        }

        return new SigV4Request(scope[0], new CredentialScope(time, scope[2]), signature, canonical, presigned);

        static TransferProtocolException HeaderError() =>
            S3Error.Of("AuthorizationHeaderMalformed", 400, "The authorization header is malformed.");

        static TransferProtocolException QueryError(string message) => S3Error.Of("AuthorizationQueryParametersError", 400, message);
    }

    // True when the secret signed this request.
    public bool Verify(string secretAccessKey) =>
        SecretComparer.FixedTimeEquals(Signature, AwsSignatureV4.Signature(secretAccessKey, Scope, Canonical));
}
