using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Text.RegularExpressions;
using System.Xml;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Stores;
using RecursiveAI.OneFileTransfer.S3;

namespace OneFileTransfer.Fuzz;

internal static class S3Targets
{
    public static IEnumerable<FuzzTarget> All =>
    [
        new("s3-server", Server, ServerSeeds),
        new("s3-parsers", Parsers, ParserSeeds),
    ];

    private const string Complete = "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>{etag}</ETag></Part></CompleteMultipartUpload>";

    private static IEnumerable<byte[]> ServerSeeds() => ((string[][])[
        ((string[])[ "GET /\n\n", "PUT /new\n\n<CreateBucketConfiguration><LocationConstraint>us-east-1</LocationConstraint></CreateBucketConfiguration>", "HEAD /bkt\n\n", "GET /bkt?location\n\n", "GET /bkt?list-type=2&prefix=&delimiter=%2F&max-keys=1&encoding-type=url\n\n", "GET /bkt?marker=a&prefix=o\n\n", "DELETE /new\n\n" ]),
        ((string[])[ "PUT /bkt/a/b\ncontent-md5: XUFAKrxLKna5cZ2REBfFkg==\nx-amz-meta-note: n\nif-none-match: *\n\nhello", "GET /bkt/a/b\nrange: bytes=1-3\nif-match: {etag}\n\n", "PUT /bkt/c\nx-amz-copy-source: /bkt/a/b\n\n", "PUT /bkt/c\nx-amz-copy-source: bkt%2F..%2F..%2Fsecret\n\n", "DELETE /bkt/a/b\n\n" ]),
        ((string[])[ "POST /bkt/m?uploads\nx-amz-checksum-algorithm: CRC32\n\n", "PUT /bkt/m?partNumber=1&uploadId={upload}\nx-amz-checksum-crc32: NhCmhg==\n\nhello", "GET /bkt/m?uploadId={upload}\n\n", "GET /bkt?uploads\n\n", "PUT /bkt/m?partNumber=2&uploadId={upload}\nx-amz-copy-source: /bkt/o\nx-amz-copy-source-range: bytes=0-3\n\n", "POST /bkt/m?uploadId={upload}\n\n" + Complete, "DELETE /bkt/m?uploadId={upload}\n\n" ]),
        ((string[])[ "POST /bkt?delete\n\n<Delete><Object><Key>o</Key></Object><Object><Key>../../secret</Key></Object><Quiet>false</Quiet></Delete>", "GET /bkt/o{presign}\n\n", "PUT /bkt/p{presign}\n\ndata" ]),
        ((string[])[
            "PUT /bkt/s\nx-amz-content-sha256: STREAMING-AWS4-HMAC-SHA256-PAYLOAD\ncontent-encoding: aws-chunked\nx-amz-decoded-content-length: 5\n\n5;chunk-signature=$S\r\nhello\r\n0;chunk-signature=$S\r\n\r\n",
            "PUT /bkt/t\nx-amz-content-sha256: STREAMING-UNSIGNED-PAYLOAD-TRAILER\nx-amz-decoded-content-length: 5\nx-amz-trailer: x-amz-checksum-crc32\n\n5\r\nhello\r\n0\r\nx-amz-checksum-crc32:NhCmhg==\r\n\r\n",
            "GET /o\nhost: bkt.s3.test\n\n",
            "GET /bkt/o anon\nauthorization: AWS4-HMAC-SHA256 Credential=FUZZKEY/20200101/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-date, Signature=00\nx-amz-date: 20200101T000000Z\nhost: s3.test\n\n",
            "GET /bkt/o?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=FUZZKEY%2F20200101%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Date=20200101T000000Z&X-Amz-Expires=60&X-Amz-SignedHeaders=host&X-Amz-Signature=00 anon\n\n",
        ]),
        ((string[])[ "PUT /bkt/a/1\n\nx", "PUT /bkt/b\n\ny", "GET /bkt?list-type=2&max-keys=1\n\n", "GET /bkt?list-type=2&max-keys=1&continuation-token={token}\n\n", "GET /bkt?list-type=2&delimiter=%2F&max-keys=1\n\n", "GET /bkt?list-type=2&delimiter=%2F&max-keys=1&continuation-token={token}\n\n" ]),
    ]).Select(requests => Fuzzing.Bytes(string.Join("\n~\n", requests)));

    // Requests against the handler. They are signed here, so that what is behind the signature is reached; one that brings
    // its own authorization, or whose first line ends in " anon", goes as it is.
    private static void Server(byte[] data)
    {
        var sandbox = new Sandbox();
        var handler = new S3RequestHandler(new S3ServerSettings
        {
            Host = sandbox.Host,
            EndPoint = new IPEndPoint(IPAddress.Loopback, 0),
            BaseHostName = "s3.test",
            OnError = sandbox.Report,
        });
        var remembered = new Dictionary<string, string>(StringComparer.Ordinal) { ["{upload}"] = "none", ["{etag}"] = "\"none\"", ["{token}"] = "none" };
        foreach (byte[] record in Fuzzing.Split(data, "\n~\n", 16))
        {
            if (ScriptedRequest.Read(record, remembered) is not { } request)
            {
                continue;
            }

            Sign(request);
            if (request.ToExchange() is not { } exchange)
            {
                continue;
            }

            Fuzzing.Wait(handler.HandleAsync(exchange));
            string body = Fuzzing.Text(exchange.Response);
            Fuzzing.Require(!body.Contains(Sandbox.Outside, StringComparison.Ordinal) || request.Body.Length > 0, "another's file in a reply");
            if (exchange.ResponseHeaders["ETag"] is { } tag)
            {
                remembered["{etag}"] = tag;
            }

            if (Regex.Match(body, "<UploadId>([^<]+)</UploadId>", RegexOptions.NonBacktracking) is { Success: true } upload)
            {
                remembered["{upload}"] = upload.Groups[1].Value;
            }

            if (Regex.Match(body, "<NextContinuationToken>([^<]+)</NextContinuationToken>", RegexOptions.NonBacktracking) is { Success: true } token)
            {
                remembered["{token}"] = token.Groups[1].Value;
            }

            // What the server writes is well formed.
            if (body.StartsWith("<?xml", StringComparison.Ordinal))
            {
                // A listing repeats the prefix or delimiter asked for, and one with a control character can only be written as a
                // character reference that XML 1.0 does not allow: the service's own way, for which it offers encoding-type=url.
                using var reader = XmlReader.Create(new MemoryStream(exchange.Response), new XmlReaderSettings { CheckCharacters = false });
                try
                {
                    while (reader.Read())
                    {
                    }
                }
                catch (XmlException e)
                {
                    throw new FindingException("a reply that is not well formed", e);
                }
            }
        }

        sandbox.Check();
    }

    private static void Sign(ScriptedRequest request)
    {
        bool presign = request.Target.Contains("{presign}", StringComparison.Ordinal);
        request.Target = request.Target.Replace("{presign}", string.Empty, StringComparison.Ordinal);
        bool anonymous = request.Target.EndsWith(" anon", StringComparison.Ordinal);
        if (anonymous)
        {
            request.Target = request.Target[..^5];
        }

        if (request.Header("host") is null)
        {
            request.Headers.Add(("host", "s3.test"));
        }

        if (anonymous || request.Header("authorization") is not null || !HttpRequestTargetOf(request, out var target))
        {
            return;
        }

        var scope = new CredentialScope(DateTimeOffset.UtcNow, "us-east-1");
        var credentials = new AwsCredentials(Sandbox.AccessKeyId, Sandbox.SecretKey);
        List<KeyValuePair<string, string>> query;
        try
        {
            query = [.. S3Query.Parse(target.RawQuery).All];
        }
        catch (Exception e) when (e is FileTransferException)
        {
            return;
        }

        try
        {
            if (presign)
            {
                string signed = AwsSignatureV4.PresignedQuery(
                    credentials, scope, request.Method, target.Path, query, [new("host", request.Header("host")!)], TimeSpan.FromMinutes(1));
                request.Target = target.RawPath + "?" + signed;
                return;
            }

            if (request.Header("x-amz-content-sha256") is null)
            {
                request.Headers.Add(("x-amz-content-sha256", Convert.ToHexStringLower(SHA256.HashData(request.Body))));
            }

            request.Headers.Add(("x-amz-date", scope.AmzDate));
            var canonical = new CanonicalRequest(
                request.Method, target.Path, query,
                request.Headers.Select(h => new KeyValuePair<string, string>(h.Name.ToLowerInvariant(), h.Value)),
                request.Header("x-amz-content-sha256")!);
            request.Headers.Add(("authorization", AwsSignatureV4.AuthorizationHeader(credentials, scope, canonical)));
            SignChunks(request, scope, AwsSignatureV4.Signature(Sandbox.SecretKey, scope, canonical));
        }
        catch (ArgumentException)
        {
            // Not something that can be signed: it goes unsigned.
        }
    }

    private static bool HttpRequestTargetOf(ScriptedRequest request, out RecursiveAI.OneFileTransfer.Http.HttpRequestTarget target) =>
        RecursiveAI.OneFileTransfer.Http.HttpRequestTarget.TryParse(request.Target, out target!);

    // Each "$S" in a chunked body becomes the signature of the chunk that follows its line.
    private static void SignChunks(ScriptedRequest request, CredentialScope scope, string previous)
    {
        string body = Encoding.Latin1.GetString(request.Body);
        byte[] key = AwsSignatureV4.SigningKey(Sandbox.SecretKey, scope);
        for (int i = 0; i < 8 && body.IndexOf("$S", StringComparison.Ordinal) is var at and >= 0; i++)
        {
            int line = body.LastIndexOf('\n', at) + 1;
            int semicolon = body.IndexOf(';', line);
            int end = body.IndexOf("\r\n", at, StringComparison.Ordinal);
            int size = 0;
            if (semicolon < 0 || semicolon > at || end < 0
                || !int.TryParse(body.AsSpan(line, semicolon - line), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out size)
                || size < 0 || size > body.Length - end - 2)
            {
                size = 0;
            }

            byte[] chunk = end < 0 ? [] : Encoding.Latin1.GetBytes(body.Substring(end + 2, size));
            string toSign = string.Join(
                '\n', "AWS4-HMAC-SHA256-PAYLOAD", scope.AmzDate, scope.ToString(), previous,
                Convert.ToHexStringLower(SHA256.HashData([])), Convert.ToHexStringLower(SHA256.HashData(chunk)));
            previous = Convert.ToHexStringLower(HMACSHA256.HashData(key, Fuzzing.Bytes(toSign)));
            body = string.Concat(body.AsSpan(0, at), previous, body.AsSpan(at + 2));
        }

        request.Body = Encoding.Latin1.GetBytes(body);
    }

    private static IEnumerable<byte[]> ParserSeeds() => ((string[])[
        "list-type=2&prefix=a%2Fb&delimiter=%2F&continuation-token=YQ", "uploadId=x&partNumber=1", "X-Amz-Signature=00&versions",
        "<Delete><Object><Key>a</Key></Object></Delete>", "<CompleteMultipartUpload xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Part><PartNumber>1</PartNumber><ETag>\"a\"</ETag></Part></CompleteMultipartUpload>",
    ]).Select(Fuzzing.Bytes);

    private static void Parsers(byte[] data)
    {
        string text = Fuzzing.Text(data);
        try
        {
            S3Query query = S3Query.Parse(text);
            S3Query again = S3Query.Parse(AwsSignatureV4.CanonicalQuery(query.All));
            Fuzzing.Require(
                again.All.OrderBy(p => p.Key, StringComparer.Ordinal).SequenceEqual(query.All.OrderBy(p => p.Key, StringComparer.Ordinal)),
                "a query does not read back");
        }
        catch (Exception e) when (e is FileTransferException)
        {
        }

        foreach (string root in ((string[])[ "Delete", "CompleteMultipartUpload", "CreateBucketConfiguration" ]))
        {
            try
            {
                S3Xml.Read(data, root, maxElements: 100_000);
            }
            catch (Exception e) when (e is FileTransferException)
            {
            }
        }
    }
}
