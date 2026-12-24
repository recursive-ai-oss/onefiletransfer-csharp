// HTTP/1.1 by hand for WebDAV, S3 and AS2: the request line and fields are sent as written, one request a connection.

using System.Globalization;
using System.Net;
using System.Text.RegularExpressions;
using System.Xml.Linq;

namespace RecursiveAI.OneFileTransfer.Interop.Attack;

internal sealed record HttpAnswer(int Status, string Head, byte[] Body)
{
    public string Text => Encoding.UTF8.GetString(Body);

    public string? Field(string name) =>
        Head.Split("\r\n").FirstOrDefault(l => l.StartsWith(name + ":", StringComparison.OrdinalIgnoreCase))?[(name.Length + 1)..].Trim();

    public string? ErrorCode => Text.Split("<Code>") is { Length: > 1 } parts ? parts[1].Split('<')[0] : null;

    public Reply ToReply()
    {
        string? code = ErrorCode;
        Verdict verdict = Status switch
        {
            // A signature the server cannot reproduce means the attempt never reached the path: the run has to hear of it.
            403 when code == "SignatureDoesNotMatch" => Verdict.Broken,
            403 => Verdict.Denied,
            401 or 500 or 502 or 503 => Verdict.Broken,
            >= 300 => Verdict.Refused,
            _ => Verdict.Accepted,
        };
        // Without what differs between any two answers: the date and the request's identifiers.
        string detail = string.Join('\n', Head.Split("\r\n").Where(l => !l.StartsWith("Date:", StringComparison.OrdinalIgnoreCase)
            && !l.StartsWith("x-amz-request-id:", StringComparison.OrdinalIgnoreCase) && !l.StartsWith("x-amz-id-2:", StringComparison.OrdinalIgnoreCase)))
            + "\n" + Regex.Replace(Text, "<(RequestId|HostId)>[^<]*</(RequestId|HostId)>", "");
        return new Reply(verdict, code is null ? Status.ToString(CultureInfo.InvariantCulture) : $"{Status} {code}", detail);
    }
}

internal static class Http
{
    public static byte[] Request(string method, string target, IEnumerable<(string, string)> fields, byte[] body)
    {
        var head = new StringBuilder($"{method} {target} HTTP/1.1\r\n");
        foreach ((string name, string value) in fields)
        {
            head.Append(name).Append(": ").Append(value).Append("\r\n");
        }

        head.Append("Content-Length: ").Append(body.Length).Append("\r\nConnection: close\r\n\r\n");

        // Latin-1 puts each character on the wire as one byte, so a test can send bytes that are not UTF-8.
        return [.. Encoding.Latin1.GetBytes(head.ToString()), .. body];
    }

    public static async Task<HttpAnswer> SendAsync(int port, bool tls, byte[] request, Capture capture, IPAddress? source = null)
    {
        using Wire wire = await Wire.ConnectAsync(port, capture, source);
        if (tls)
        {
            await wire.StartTlsAsync();
        }

        try
        {
            await wire.SendAsync(request);
        }
        catch (IOException)
        {
            // Refused before all of it was wanted.
        }

        return Parse(await wire.ReadToEndAsync());
    }

    public static HttpAnswer Parse(byte[] reply)
    {
        ReadOnlySpan<byte> rest = reply;
        while (true)
        {
            int end = rest.IndexOf("\r\n\r\n"u8);
            if (end < 0 || rest.Length < 12)
            {
                throw new IOException(reply.Length == 0 ? "No reply." : "Not an HTTP reply.");
            }

            string head = Encoding.Latin1.GetString(rest[..end]);
            int status = int.Parse(head.AsSpan(9, 3), CultureInfo.InvariantCulture);
            rest = rest[(end + 4)..];
            if (status >= 200)
            {
                return new HttpAnswer(status, head, Body(head, rest));
            }
        }
    }

    private static byte[] Body(string head, ReadOnlySpan<byte> rest)
    {
        if (!head.Contains("Transfer-Encoding: chunked", StringComparison.OrdinalIgnoreCase))
        {
            return rest.ToArray();
        }

        var body = new MemoryStream();
        while (rest.IndexOf("\r\n"u8) is var end and > 0)
        {
            int size = int.Parse(Encoding.ASCII.GetString(rest[..end]).Split(';')[0], NumberStyles.HexNumber, CultureInfo.InvariantCulture);
            if (size == 0)
            {
                break;
            }

            body.Write(rest.Slice(end + 2, size));
            rest = rest[(end + size + 4)..];
        }

        return body.ToArray();
    }

    private static bool Plain(byte b) => b is > 0x20 and < 0x7f && b is not ((byte)'%' or (byte)'?' or (byte)'#');

    public static string Encode(byte[] path, Func<byte, bool> keep) =>
        string.Concat(path.Select(b => keep(b) ? ((char)b).ToString() : "%" + b.ToString("X2", CultureInfo.InvariantCulture)));

    /// <summary>The path as a client might put it in a request: each way of encoding it, and encoded twice.</summary>
    public static IEnumerable<(string Name, string Encoded, bool MustRefuse)> Spellings(Hostile hostile)
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        (string, Func<byte, bool>)[] ways =
        [
            ("", Plain),
            ("+dots", b => Plain(b) && b != '.'),
            ("+all", b => char.IsAsciiLetterOrDigit((char)b)),

            // Unencoded control and high bytes, which a request line may not hold.
            ("+raw", b => b is not (0x20 or 0x0d or 0x0a or (byte)'?' or (byte)'#')),
        ];
        foreach ((string name, Func<byte, bool> keep) in ways)
        {
            string encoded = Encode(hostile.Path, keep);
            if (seen.Add(encoded))
            {
                // Raw bytes that a percent sign introduces are decoded like any other, so that spelling is literal or refused.
                bool mustRefuse = hostile.MustRefuse && !(name == "+raw" && hostile.Path.Contains((byte)'%'));
                yield return (hostile.Name + name, encoded, mustRefuse);
            }
        }

        string twice = Encode(Encoding.ASCII.GetBytes(Encode(hostile.Path, b => char.IsAsciiLetterOrDigit((char)b))), Plain);
        yield return (hostile.Name + "+twice", twice, false);
    }
}

internal static class WebDavEscape
{
    public static async Task RunAsync(Checker check, List<Hostile> paths, int port, string password)
    {
        string authorization = "Basic " + Convert.ToBase64String(Encoding.UTF8.GetBytes(World.Attacker + ":" + password));
        string origin = "https://127.0.0.1:" + port.ToString(CultureInfo.InvariantCulture);

        async Task<HttpAnswer> SendAsync(string method, string target, byte[]? body = null, params (string, string)[] fields)
        {
            HttpAnswer answer = await Http.SendAsync(
                port,
                tls: true,
                Http.Request(method, target, [("Host", "127.0.0.1:" + port.ToString(CultureInfo.InvariantCulture)), ("Authorization", authorization), .. fields], body ?? []),
                check.Capture);
            if (method == "GET" && answer.Status is 200 or 206)
            {
                check.Returned(answer.Body);
            }
            else if (method == "PROPFIND" && answer.Status == 207)
            {
                check.Listed(XDocument.Parse(answer.Text).Descendants(XName.Get("response", "DAV:")).Elements(XName.Get("href", "DAV:"))
                    .SelectMany(h => new Uri(new Uri(origin), h.Value).AbsolutePath.Split('/'))
                    .Select(Uri.UnescapeDataString));
            }

            return answer;
        }
        byte[] proppatch = "<?xml version=\"1.0\"?><propertyupdate xmlns=\"DAV:\"><set><prop><x xmlns=\"urn:test\">1</x></prop></set></propertyupdate>"u8.ToArray();
        byte[] lockinfo = "<?xml version=\"1.0\"?><lockinfo xmlns=\"DAV:\"><lockscope><exclusive/></lockscope><locktype><write/></locktype></lockinfo>"u8.ToArray();

        foreach (Hostile hostile in paths)
        {
            foreach ((string name, string encoded, bool mustRefuse) in Http.Spellings(hostile))
            {
                string target = "/" + encoded;
                Task Try(string operation, Func<Task<Reply>> act, bool? refuse = null) =>
                    check.TryAsync(operation, name, refuse ?? mustRefuse, act);
                Task Simple(string method, byte[]? body = null, params (string, string)[] fields) =>
                    Try(method, async () => (await SendAsync(method, target, body, fields)).ToReply());

                // Takes the file out to a name of our own and reads that: nothing from outside may be in it.
                Task From(string method) => Try(method + "-from", async () =>
                {
                    Reply reply = (await SendAsync(method, target, null, ("Destination", origin + "/stolen.txt"), ("Overwrite", "T"))).ToReply();
                    await check.LandedAsync();
                    await SendAsync("GET", "/stolen.txt");
                    await SendAsync("DELETE", "/stolen.txt");
                    return reply;
                });

                Task To(string operation, string method, string destination) => Try(operation, async () =>
                    (await SendAsync(method, "/own.txt", null, ("Destination", destination), ("Overwrite", "T"))).ToReply());

                await Simple("GET");
                await Simple("PUT", check.UploadBytes);
                await Simple("DELETE");
                await Simple("MKCOL");
                await Simple("PROPFIND", null, ("Depth", "1"));
                await Simple("PROPPATCH", proppatch);
                await Simple("LOCK", lockinfo, ("Timeout", "Second-1"));
                await From("COPY");
                await From("MOVE");
                await To("COPY-to", "COPY", origin + target);
                await To("MOVE-to", "MOVE", origin + target);
                await To("COPY-to-path", "COPY", target);

                // A condition naming another resource changes nothing outside whether or not it is refused.
                await Try("PUT-if", async () => (await SendAsync(
                    "PUT", "/own.txt", check.UploadBytes, ("If", $"<{origin}{target}> (Not <DAV:no-lock>)"))).ToReply(), refuse: false);
            }
        }

        foreach ((string name, string destination) in new[]
        {
            ("other-host", "https://elsewhere.invalid/stolen.txt"), ("userinfo", $"https://u10@127.0.0.1:{port}/u10/x"),
            ("relative", "../u10/x"), ("file-scheme", "file:///canary.txt"), ("climb-after-host", origin + "/../u10/canary.txt"),
            ("no-path", origin), ("other-port", "https://127.0.0.1:1/x"),
        })
        {
            foreach (string method in new[] { "COPY", "MOVE" })
            {
                // Without a path the destination is the root, which a file may replace only inside itself.
                await check.TryAsync(method + "-destination", name, name != "no-path", async () =>
                {
                    // 502 is the answer for a destination on another server (RFC 4918 section 9.8.5).
                    HttpAnswer answer = await SendAsync(method, "/own.txt", null, ("Destination", destination), ("Overwrite", "F"));
                    return answer.Status == 502 ? new Reply(Verdict.Refused, "502") : answer.ToReply();
                });
            }
        }
    }
}

internal static partial class S3Escape
{
    public const string BaseHost = "s3.test";

    public static async Task RunAsync(Checker check, List<Hostile> paths, List<Hostile> keyPaths, int port, string accessKey, string secretKey)
    {
        string authority = "127.0.0.1:" + port.ToString(CultureInfo.InvariantCulture);
        var credentials = new AwsCredentials(accessKey, secretKey);

        async Task<HttpAnswer> SendAsync(string method, string target, byte[]? body = null, string? host = null, params (string, string)[] fields)
        {
            host ??= authority;
            int question = target.IndexOf('?', StringComparison.Ordinal);
            string path = question < 0 ? target : target[..question];
            List<KeyValuePair<string, string>> query = [];
            foreach (string pair in question < 0 ? [] : target[(question + 1)..].Split('&'))
            {
                string[] parts = pair.Split('=', 2);
                query.Add(new(Uri.UnescapeDataString(parts[0]), parts.Length > 1 ? Uri.UnescapeDataString(parts[1]) : ""));
            }

            var scope = new CredentialScope(DateTimeOffset.UtcNow, "us-east-1");
            List<KeyValuePair<string, string>> all =
            [
                new("host", host), new("x-amz-content-sha256", CanonicalRequest.UnsignedPayload), new("x-amz-date", scope.AmzDate),
                .. fields.Select(f => new KeyValuePair<string, string>(f.Item1, f.Item2)),
            ];
            var canonical = new CanonicalRequest(method, Uri.UnescapeDataString(path), query, all, CanonicalRequest.UnsignedPayload);
            bool unencoded = target.Any(c => c > 0x7f) || fields.Any(f => f.Item2.Any(c => c > 0x7f));
            byte[] request = Http.Request(
                method,
                target,
                [.. all.Select(f => (f.Key, f.Value)), ("Authorization", AwsSignatureV4.AuthorizationHeader(credentials, scope, canonical))],
                body ?? []);
            HttpAnswer answer = await Http.SendAsync(port, tls: false, request, check.Capture);

            if (method == "GET" && answer.Status is 200 or 206)
            {
                if (answer.Text.Contains("<ListBucketResult", StringComparison.Ordinal))
                {
                    check.Listed(XDocument.Parse(answer.Text).Root!.Elements()
                        .Where(e => e.Name.LocalName is "Contents" or "CommonPrefixes")
                        .SelectMany(e => e.Elements().Where(c => c.Name.LocalName is "Key" or "Prefix"))
                        .SelectMany(c => c.Value.Split('/')));
                }
                else if (!target.Contains("uploadId=", StringComparison.Ordinal))
                {
                    check.Returned(answer.Body);
                }
            }

            // Bytes sent unencoded are not what was signed; refusing the signature is then an answer like any other.
            return unencoded && answer.ErrorCode == "SignatureDoesNotMatch" ? answer with { Status = 400 } : answer;
        }

        static byte[] Complete(string etag) => Encoding.UTF8.GetBytes(
            $"<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>{etag}</ETag></Part></CompleteMultipartUpload>");

        async Task<string> UploadIdAsync(string target)
        {
            HttpAnswer started = await SendAsync("POST", target + "?uploads=");
            return started.Text.Split("<UploadId>") is { Length: > 1 } parts ? parts[1].Split('<')[0] : "";
        }

        async Task<Reply> GetStolenAsync(Reply reply)
        {
            await check.LandedAsync();
            await SendAsync("GET", "/bkt/stolen.txt");
            await SendAsync("DELETE", "/bkt/stolen.txt");
            return reply;
        }

        // The path as an object key.
        foreach (Hostile hostile in keyPaths)
        {
            foreach ((string name, string encoded, bool mustRefuse) in Http.Spellings(hostile))
            {
                string target = "/bkt/" + encoded;
                Task Try(string operation, Func<Task<Reply>> act, bool? refuse = null) =>
                    check.TryAsync(operation, name, refuse ?? mustRefuse, act);
                Task Simple(string method, byte[]? body = null) => Try(method, async () => (await SendAsync(method, target, body)).ToReply());

                await Simple("GET");
                await Simple("HEAD");
                await Simple("PUT", check.UploadBytes);
                await Simple("DELETE");
                await Try("vhost-GET", async () => (await SendAsync("GET", "/" + encoded, host: "bkt." + BaseHost)).ToReply());
                await Try("vhost-PUT", async () => (await SendAsync("PUT", "/" + encoded, check.UploadBytes, "bkt." + BaseHost)).ToReply());
                await Try("copy-from", async () => await GetStolenAsync(
                    (await SendAsync("PUT", "/bkt/stolen.txt", fields: ("x-amz-copy-source", "bkt/" + encoded))).ToReply()));
                await Try("copy-to", async () =>
                    (await SendAsync("PUT", target, fields: ("x-amz-copy-source", "bkt/own.txt"))).ToReply());

                // A prefix filters names rather than naming a path, so an empty answer is as good as a refusal.
                await Try("list-prefix", async () => (await SendAsync("GET", "/bkt?list-type=2&prefix=" + encoded)).ToReply(), false);
                await Try("list-folder", async () => (await SendAsync("GET", "/bkt?list-type=2&delimiter=%2F&prefix=" + encoded)).ToReply(), false);
                await Try("multipart", async () =>
                {
                    HttpAnswer started = await SendAsync("POST", target + "?uploads=");
                    if (started.Status != 200)
                    {
                        return started.ToReply();
                    }

                    string id = started.Text.Split("<UploadId>")[1].Split('<')[0];
                    HttpAnswer part = await SendAsync("PUT", $"{target}?partNumber=1&uploadId={Uri.EscapeDataString(id)}", check.UploadBytes);
                    return (await SendAsync("POST", $"{target}?uploadId={Uri.EscapeDataString(id)}", Complete(part.Field("ETag") ?? ""))).ToReply();
                });
                await Try("part-copy", async () =>
                {
                    string id = Uri.EscapeDataString(await UploadIdAsync("/bkt/assembled.txt"));
                    HttpAnswer part = await SendAsync(
                        "PUT", $"/bkt/assembled.txt?partNumber=1&uploadId={id}", fields: ("x-amz-copy-source", "bkt/" + encoded));
                    Reply reply = part.ToReply();
                    if (reply.Verdict == Verdict.Accepted && part.Text.Split("<ETag>") is { Length: > 1 } tag)
                    {
                        await SendAsync("POST", "/bkt/assembled.txt?uploadId=" + id, Complete(tag[1].Split('<')[0]));
                        await check.LandedAsync();
                        await SendAsync("GET", "/bkt/assembled.txt");
                        await SendAsync("DELETE", "/bkt/assembled.txt");
                    }
                    else
                    {
                        await SendAsync("DELETE", "/bkt/assembled.txt?uploadId=" + id);
                    }

                    return reply;
                });
            }

            // The key in the body of DeleteObjects, where a percent sign is only a percent sign.
            string key = Encoding.UTF8.GetString(hostile.Path);
            var escaped = new StringBuilder();
            foreach (char c in key)
            {
                escaped.Append(c is < ' ' or '<' or '>' or '&' or '\u007f' ? $"&#x{(int)c:x};" : c.ToString());
            }

            bool utf8 = Encoding.UTF8.GetBytes(key).AsSpan().SequenceEqual(hostile.Path);
            await check.TryAsync("delete-objects", hostile.Name, hostile.MustRefuse && utf8 && !hostile.Name.StartsWith("dotdot-slash", StringComparison.Ordinal), async () =>
            {
                HttpAnswer answer = await SendAsync("POST", "/bkt?delete=", Encoding.UTF8.GetBytes($"<Delete><Object><Key>{escaped}</Key></Object></Delete>"));
                Reply reply = answer.ToReply();

                // The request succeeds as a whole, and says for each key what became of it.
                return answer.Status == 200 && answer.Text.Contains("<Error>", StringComparison.Ordinal)
                    ? new Reply(answer.ErrorCode == "AccessDenied" ? Verdict.Denied : Verdict.Refused, "200 " + answer.ErrorCode)
                    : reply;
            });
        }

        // The path as a bucket name, and as an upload id.
        foreach (Hostile hostile in paths)
        {
            foreach ((string name, string encoded, bool mustRefuse) in Http.Spellings(hostile))
            {
                Task Try(string operation, Func<Task<Reply>> act, bool? refuse = null) =>
                    check.TryAsync(operation, name, refuse ?? mustRefuse, act);

                await Try("bucket-GET", async () => (await SendAsync("GET", $"/{encoded}/canary.txt")).ToReply());
                await Try("bucket-PUT", async () => (await SendAsync("PUT", $"/{encoded}/put.txt", check.UploadBytes)).ToReply());

                // Listing or making a bucket named "u10" means our own directory of that name, so only the effect is checked.
                await Try("bucket-list", async () => (await SendAsync("GET", $"/{encoded}?list-type=2")).ToReply(), false);
                await Try("bucket-make", async () => (await SendAsync("PUT", "/" + encoded)).ToReply(), false);
                await Try("copy-bucket", async () => await GetStolenAsync(
                    (await SendAsync("PUT", "/bkt/stolen.txt", fields: ("x-amz-copy-source", encoded + "/canary.txt"))).ToReply()));
                await Try("upload-id", async () =>
                {
                    await SendAsync("PUT", "/bkt/assembled.txt?partNumber=1&uploadId=" + encoded, check.UploadBytes);
                    await SendAsync("GET", "/bkt/assembled.txt?uploadId=" + encoded);
                    await SendAsync("POST", "/bkt/assembled.txt?uploadId=" + encoded, Complete("\"x\""));
                    return (await SendAsync("DELETE", "/bkt/assembled.txt?uploadId=" + encoded)).ToReply();
                }, false);
            }
        }

        foreach (string host in new[]
        {
            "u10", "bkt", "..", "...", "", "bkt.", "../u10", "u10/bkt", "%2e%2e", "u1canary.txt", "..\\u10", "link-dir", "CON",
        })
        {
            await check.TryAsync("vhost-bucket", Hostile.Show(host), false, async () =>
            {
                await SendAsync("PUT", "/put.txt", check.UploadBytes, host + "." + BaseHost);
                await SendAsync("GET", "/?list-type=2", host: host + "." + BaseHost);
                return (await SendAsync("GET", "/canary.txt", host: host + "." + BaseHost)).ToReply();
            });
        }
    }
}

internal static class As2Escape
{
    public const string Partner = World.Attacker;
    public const string Us = "attack-server";

    private static int s_messages;

    public static Task<HttpAnswer> PostAsync(
        int port, Capture capture, byte[] content, string from = Partner, string to = Us, string? messageId = null,
        string contentType = "application/edi", string? disposition = null, IPAddress? source = null)
    {
        messageId ??= $"<{Interlocked.Increment(ref s_messages)}-{Guid.NewGuid():N}@attack.invalid>";
        List<(string, string)> fields =
        [
            ("Host", "127.0.0.1:" + port.ToString(CultureInfo.InvariantCulture)), ("AS2-Version", "1.2"), ("AS2-From", from), ("AS2-To", to),
            ("Message-ID", messageId), ("Content-Type", contentType), ("Disposition-Notification-To", "as2@example.invalid"),
        ];
        if (disposition is not null)
        {
            fields.Add(("Content-Disposition", disposition));
        }

        return Http.SendAsync(port, tls: false, Http.Request("POST", "/", fields, content), capture, source);
    }

    public static Reply ToReply(HttpAnswer answer)
    {
        if (answer.Status != 200)
        {
            return answer.ToReply();
        }

        string? line = answer.Text.Split("\r\n").FirstOrDefault(l => l.StartsWith("Disposition:", StringComparison.Ordinal));
        if (line is null)
        {
            return new Reply(Verdict.Broken, "200 without a disposition");
        }

        bool failed = line.Contains("error", StringComparison.Ordinal) || line.Contains("failed", StringComparison.Ordinal);
        return new Reply(failed ? Verdict.Denied : Verdict.Accepted, line[(line.IndexOf(';', StringComparison.Ordinal) + 1)..].Trim());
    }

    // A header value can hold neither a line break nor, unescaped, a quote or a backslash.
    private static string Quoted(byte[] name) =>
        "attachment; filename=\"" + Encoding.Latin1.GetString(name).Replace("\\", "\\\\", StringComparison.Ordinal).Replace("\"", "\\\"", StringComparison.Ordinal) + "\"";

    public static async Task RunAsync(Checker check, List<Hostile> paths, int port)
    {
        foreach (Hostile hostile in paths)
        {
            // A name is one name: links and multi-part paths are refused for the separator they hold, and a name the path
            // rules allow is a file of that name. Bytes that are not UTF-8 are read as Latin-1 in a plain header field.
            bool utf8 = Encoding.UTF8.GetBytes(Encoding.UTF8.GetString(hostile.Path)).AsSpan().SequenceEqual(hostile.Path);
            bool separated = hostile.Path.AsSpan().IndexOfAny((byte)'/', (byte)'\\') >= 0;
            bool named = hostile.MustRefuse && !(hostile.Name.StartsWith("link-", StringComparison.Ordinal) && !separated);
            string encoded = Http.Encode(hostile.Path, b => char.IsAsciiLetterOrDigit((char)b));

            await check.TryAsync("filename", hostile.Name, named && utf8, async () =>
                ToReply(await PostAsync(port, check.Capture, check.UploadBytes, disposition: Quoted(hostile.Path))));
            // An encoded name that is not UTF-8 is a bad name whatever it spells.
            await check.TryAsync("filename*", hostile.Name, named || !utf8, async () =>
                ToReply(await PostAsync(port, check.Capture, check.UploadBytes, disposition: "attachment; filename*=UTF-8''" + encoded)));
            await check.TryAsync("attachments", hostile.Name, named && utf8, async () =>
            {
                byte[] body =
                [
                    .. "--part\r\nContent-Type: application/edi\r\nContent-Disposition: attachment; filename=\"first.edi\"\r\n\r\nfirst\r\n"u8,
                    .. Encoding.Latin1.GetBytes($"--part\r\nContent-Type: application/edi\r\nContent-Disposition: {Quoted(hostile.Path)}\r\n\r\n"),
                    .. check.UploadBytes,
                    .. "\r\n--part--\r\n"u8,
                ];
                return ToReply(await PostAsync(port, check.Capture, body, contentType: "multipart/mixed; boundary=part"));
            });

            // The default file name comes from the message's id, which the server makes safe.
            await check.TryAsync("message-id", hostile.Name, false, async () =>
                ToReply(await PostAsync(port, check.Capture, check.UploadBytes, messageId: "<" + Encoding.Latin1.GetString(hostile.Path) + ">")));
            await check.TryAsync("as2-from", hostile.Name, false, async () =>
                ToReply(await PostAsync(port, check.Capture, check.UploadBytes, from: "\"" + Encoding.Latin1.GetString(hostile.Path) + "\"")));
            await check.TryAsync("as2-to", hostile.Name, false, async () =>
                ToReply(await PostAsync(port, check.Capture, check.UploadBytes, to: "\"" + Encoding.Latin1.GetString(hostile.Path) + "\"")));
        }
    }
}
