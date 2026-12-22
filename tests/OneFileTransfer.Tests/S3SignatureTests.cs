using System.Security.Cryptography;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Auditing;
using RecursiveAI.OneFileTransfer.Limits;
using RecursiveAI.OneFileTransfer.Stores;

namespace OneFileTransfer.Tests;

/// <summary>What the S3 server accepts and refuses before anything is stored.</summary>
public class S3SignatureTests
{
    private const string Streaming = "STREAMING-AWS4-HMAC-SHA256-PAYLOAD";
    private const string Trailing = Streaming + "-TRAILER";
    private const string Unsigned = "STREAMING-UNSIGNED-PAYLOAD-TRAILER";

    private static readonly byte[] Data = Encoding.ASCII.GetBytes(new string('a', 10000));
    private static readonly string Crc32C = Crc(Data);

    // The content tag S3 uses; nothing is protected by it.
    private static byte[] Md5(byte[] data)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.MD5);
        hash.AppendData(data);
        return hash.GetHashAndReset();
    }

    private static string Crc(byte[] data)
    {
        uint value = uint.MaxValue;
        foreach (byte b in data)
        {
            value = System.Numerics.BitOperations.Crc32C(value, b);
        }

        byte[] bytes = BitConverter.GetBytes(~value);
        Array.Reverse(bytes);
        return Convert.ToBase64String(bytes);
    }

    private static async Task RefusedAsync(S3Rig rig, S3Reply reply, int status, string code, string path = "alice/bkt/k")
    {
        Assert.Equal((status, code), (reply.Status, reply.Code));
        Assert.False(await rig.ExistsAsync(path), "something was stored");
        Assert.Empty(rig.Uploads);
        Assert.Empty(rig.Errors);
    }

    // The two worked examples of the Amazon S3 API reference, "Signature calculations for the authorization header".
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task DocumentedChunkedUploadExamplesAreAccepted(bool trailer)
    {
        await using var rig = new S3Rig(time: new ManualTime { Now = new DateTimeOffset(2013, 5, 24, 0, 0, 0, TimeSpan.Zero) }, baseHostName: "unused.invalid");
        await rig.Store.CreateDirectoryAsync(VirtualPath.Parse("example"));
        await rig.Store.CreateDirectoryAsync(VirtualPath.Parse("example/examplebucket"));
        string[] signatures = trailer
            ?
            [
                "106e2a8a18243abcf37539882f36619c00e2dfc72633413f02d3b74544bfeb8e",
                "b474d8862b1487a5145d686f57f013e54db672cee1c953b3010fb58501ef5aa2",
                "1c1344b170168f8e65b41376b44b20fe354e373826ccbbe2c1d40a8cae51e5c7",
                "2ca2aba2005185cf7159c6277faf83795951dd77a3a99e6e65d5c9f85863f992",
            ]
            :
            [
                "4f232c4386841ef735655705268965c44a0e4690baa4adea153f7db9fa80a0a9",
                "ad80c730a21e5b8d04586a2213dd63b9a0e99e0e2307b0ade35a65485a288648",
                "0055627c9e194cb4542bae2aa5492e3c1575bbb81b612b7d234b86a503ef5497",
                "b6c6ea8a5354eaf15b3cb7646744f4275b71ea724fed81ceb9323e279d449df9",
            ];
        string signed = trailer
            ? "content-encoding;host;x-amz-content-sha256;x-amz-date;x-amz-decoded-content-length;x-amz-storage-class;x-amz-trailer"
            : "content-encoding;content-length;host;x-amz-content-sha256;x-amz-date;x-amz-decoded-content-length;x-amz-storage-class";
        byte[] data = Encoding.ASCII.GetBytes(new string('a', 66560));
        List<byte> body =
        [
            .. Encoding.ASCII.GetBytes($"10000;chunk-signature={signatures[1]}\r\n"), .. data.AsSpan(0, 65536), .. "\r\n"u8,
            .. Encoding.ASCII.GetBytes($"400;chunk-signature={signatures[2]}\r\n"), .. data.AsSpan(65536), .. "\r\n"u8,
            .. Encoding.ASCII.GetBytes($"0;chunk-signature={signatures[3]}\r\n"),
        ];
        body.AddRange(trailer
            ? Encoding.ASCII.GetBytes("x-amz-checksum-crc32c:sOO8/Q==\r\nx-amz-trailer-signature:d81f82fc3505edab99d459891051a732e8730629a2e4a59689829ca17fe2e435\r\n\r\n")
            : "\r\n"u8.ToArray());
        string head = "PUT /examplebucket/chunkObject.txt HTTP/1.1\r\nHost: s3.amazonaws.com\r\nx-amz-date: 20130524T000000Z\r\n"
            + "x-amz-storage-class: REDUCED_REDUNDANCY\r\nContent-Encoding: aws-chunked\r\nx-amz-decoded-content-length: 66560\r\n"
            + $"x-amz-content-sha256: {(trailer ? Trailing : Streaming)}\r\n"
            + (trailer ? "x-amz-trailer: x-amz-checksum-crc32c\r\n" : "")
            + "Authorization: AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request,"
            + $"SignedHeaders={signed},Signature={signatures[0]}\r\n";
        if (!trailer)
        {
            Assert.Equal(66824, body.Count);
        }

        S3Reply reply = await rig.RawAsync(head, [.. body]);

        Assert.True(reply.Status == 200, reply.Text);
        Assert.Equal("\"" + Convert.ToHexStringLower(Md5(data)) + "\"", reply.Headers["ETag"]);
        Assert.Equal(66560, (await rig.Store.StatAsync(VirtualPath.Parse("example/examplebucket/chunkObject.txt")))!.Length);
        Assert.Equal(["example/examplebucket/chunkObject.txt"], rig.Uploads);
    }

    [Fact]
    public async Task WrongSecretAndUnknownKeyLookTheSameAndAreAudited()
    {
        await using S3Rig rig = await new S3Rig().WithBucketsAsync();
        S3Reply wrong = await rig.RawAsync(rig.Sign("alice", "PUT", "/bkt/k", secret: "not-it").Head, Data);
        S3Reply unknown = await rig.RawAsync(rig.Sign("mallory", "PUT", "/bkt/k").Head, Data);
        await RefusedAsync(rig, wrong, 403, "SignatureDoesNotMatch");
        await RefusedAsync(rig, unknown, 403, "SignatureDoesNotMatch");
        Assert.Equal(wrong.Text.Split("<RequestId>")[0], unknown.Text.Split("<RequestId>")[0]);
        Assert.Equal(2, rig.Audit.Count(e => e is { Action: AuditAction.Login, Outcome: AuditOutcome.Denied }));
        Assert.DoesNotContain(rig.Audit, e => (e.Detail + e.UserName + e.Path).Contains("test-secret", StringComparison.Ordinal));
    }

    [Fact]
    public async Task FailedSignaturesAreHeldBack()
    {
        await using S3Rig rig = await new S3Rig(new TransferLimits { MaxLoginFailuresPerAddress = 3, LoginBackoff = TimeSpan.FromMinutes(1) }).WithBucketsAsync();
        for (int i = 0; i < 3; i++)
        {
            Assert.Equal(403, (await rig.RawAsync(rig.Sign("alice", "GET", "/bkt/k", secret: "guess" + i).Head, [], false)).Status);
        }

        // Even the right secret waits now.
        S3Reply reply = await rig.SendAsync("alice", "PUT", "/bkt/k", Data);
        await RefusedAsync(rig, reply, 503, "SlowDown");
        Assert.True(reply.Headers.ContainsKey("Retry-After"));
    }

    [Theory]
    [InlineData(-16)]
    [InlineData(16)]
    public async Task SkewedClockIsRefused(int minutes)
    {
        await using S3Rig rig = await new S3Rig().WithBucketsAsync();
        (string head, _) = rig.Sign("alice", "PUT", "/bkt/k", at: DateTimeOffset.UtcNow.AddMinutes(minutes));
        await RefusedAsync(rig, await rig.RawAsync(head, Data), 403, "RequestTimeTooSkewed");
    }

    [Fact]
    public async Task ChangedAndUnsignedHeadersAreRefused()
    {
        await using S3Rig rig = await new S3Rig().WithBucketsAsync();
        (string head, _) = rig.Sign("alice", "PUT", "/bkt/k", [("x-amz-meta-note", "one")]);
        await RefusedAsync(rig, await rig.RawAsync(head.Replace("meta-note: one", "meta-note: two", StringComparison.Ordinal), Data), 403, "SignatureDoesNotMatch");
        await RefusedAsync(rig, await rig.RawAsync(head + "x-amz-meta-added: yes\r\n", Data), 403, "AccessDenied");
        await RefusedAsync(rig, await rig.RawAsync(head.Replace("/bkt/k ", "/bkt/other ", StringComparison.Ordinal), Data), 403, "SignatureDoesNotMatch", "alice/bkt/other");
        await RefusedAsync(rig, await rig.RawAsync("PUT /bkt/k HTTP/1.1\r\nHost: x\r\n", Data), 403, "AccessDenied");
    }

    [Fact]
    public async Task BodiesThatDoNotMatchTheirDeclarationsAreNotStored()
    {
        await using S3Rig rig = await new S3Rig().WithBucketsAsync();
        string hash = Convert.ToHexStringLower(SHA256.HashData(Data));
        byte[] changed = [.. Data];
        changed[^1] ^= 1;

        await RefusedAsync(rig, await rig.RawAsync(rig.Sign("alice", "PUT", "/bkt/k", payloadHash: hash).Head, changed), 400, "XAmzContentSHA256Mismatch");
        await RefusedAsync(rig, await rig.SendAsync("alice", "PUT", "/bkt/k", Data, ("content-md5", Convert.ToBase64String(Md5(changed)))), 400, "BadDigest");
        await RefusedAsync(rig, await rig.SendAsync("alice", "PUT", "/bkt/k", Data, ("content-md5", "nonsense")), 400, "InvalidDigest");
        await RefusedAsync(rig, await rig.SendAsync("alice", "PUT", "/bkt/k", changed, ("x-amz-checksum-crc32c", Crc32C)), 400, "BadDigest");
        await RefusedAsync(rig, await rig.SendAsync("alice", "PUT", "/bkt/k", Data, ("x-amz-checksum-xxhash3", "AAAA")), 400, "InvalidRequest");
        S3Reply cut = await rig.RawAsync(rig.Sign("alice", "PUT", "/bkt/k").Head + "Content-Length: 20000\r\n", Data, closeEarly: true);
        Assert.InRange(cut.Status, 400, 499);
        Assert.False(await rig.ExistsAsync("alice/bkt/k"));

        Assert.Equal(200, (await rig.RawAsync(rig.Sign("alice", "PUT", "/bkt/k", payloadHash: hash).Head, Data)).Status);
    }

    [Theory]
    [InlineData("none", 200, null)]
    [InlineData("changed chunk", 403, "SignatureDoesNotMatch")]
    [InlineData("chunks out of order", 403, "SignatureDoesNotMatch")]
    [InlineData("chunk dropped", 400, "IncompleteBody")]
    [InlineData("final chunk unsigned", 403, "SignatureDoesNotMatch")]
    [InlineData("cut before the final chunk", 400, "IncompleteBody")]
    [InlineData("data after the end", 400, "InvalidRequest")]
    public async Task SignedChunksAreChecked(string fault, int status, string? code)
    {
        await using S3Rig rig = await new S3Rig().WithBucketsAsync();
        byte[] first = Data[..6000];
        byte[] second = [.. Data[6000..].Select(_ => (byte)'b')];
        (string head, S3Rig.SignedAs signed) = rig.Sign("alice", "PUT", "/bkt/k", [("x-amz-decoded-content-length", "10000")], Streaming);
        List<byte[]> chunks = signed.Chunks(first, second);
        byte[] end = [.. chunks[2], .. "\r\n"u8];
        switch (fault)
        {
            case "changed chunk":
                chunks[0][^10] ^= 1;
                break;
            case "chunks out of order":
                (chunks[0], chunks[1]) = (chunks[1], chunks[0]);
                break;
            case "chunk dropped":
                chunks[1] = [];
                break;
            case "final chunk unsigned":
                end = [.. "0;chunk-signature=00\r\n\r\n"u8];
                break;
            case "cut before the final chunk":
                end = [];
                break;
            case "data after the end":
                end = [.. end, .. "more"u8];
                break;
        }

        S3Reply reply = await rig.RawAsync(head, [.. chunks[0], .. chunks[1], .. end]);

        if (code is null)
        {
            Assert.True(reply.Status == status, reply.Text);
            Assert.True(await rig.ExistsAsync("alice/bkt/k"));
        }
        else
        {
            await RefusedAsync(rig, reply, status, code);
        }
    }

    [Theory]
    [InlineData(Trailing, "none", 200, null)]
    [InlineData(Trailing, "missing", 400, "MalformedTrailerError")]
    [InlineData(Trailing, "changed", 400, "BadDigest")]
    [InlineData(Trailing, "badly signed", 403, "SignatureDoesNotMatch")]
    [InlineData(Unsigned, "none", 200, null)]
    [InlineData(Unsigned, "missing", 400, "MalformedTrailerError")]
    [InlineData(Unsigned, "changed", 400, "BadDigest")]
    [InlineData(Unsigned, "another name", 400, "MalformedTrailerError")]
    public async Task TrailingChecksumsAreChecked(string mode, string fault, int status, string? code)
    {
        const string Name = "x-amz-checksum-crc32c";
        await using S3Rig rig = await new S3Rig().WithBucketsAsync();
        (string head, S3Rig.SignedAs signed) = rig.Sign(
            "alice", "PUT", "/bkt/k", [("x-amz-decoded-content-length", "10000"), ("x-amz-trailer", Name)], mode);
        string value = fault == "changed" ? "AAAAAA==" : Crc32C;
        List<byte> body = [];
        if (mode == Trailing)
        {
            signed.Chunks(Data).ForEach(body.AddRange);
        }
        else
        {
            body.AddRange([.. "2710\r\n"u8, .. Data, .. "\r\n0\r\n"u8]);
        }

        string lines = fault switch
        {
            "missing" => "",
            "another name" => $"x-amz-checksum-sha1:{value}\r\n",
            _ => $"{Name}:{value}\r\n",
        };
        if (mode == Trailing && fault != "missing")
        {
            lines += "x-amz-trailer-signature:" + (fault == "badly signed" ? new string('0', 64) : signed.TrailerSignature(Name, value)) + "\r\n";
        }

        body.AddRange(Encoding.ASCII.GetBytes(lines + "\r\n"));
        S3Reply reply = await rig.RawAsync(head, [.. body]);

        if (code is null)
        {
            Assert.True(reply.Status == status, reply.Text);
            Assert.Equal(Crc32C, reply.Headers[Name]);
        }
        else
        {
            await RefusedAsync(rig, reply, status, code);
        }
    }

    [Theory]
    [InlineData("crc32", "123456789", "y/Q5Jg==")]
    [InlineData("crc32c", "123456789", "4waSgw==")]
    [InlineData("crc64nvme", "123456789", "rosUhgp5mIg=")]
    public async Task ChecksumsMatchTheirPublishedCheckValues(string algorithm, string input, string expected)
    {
        await using S3Rig rig = await new S3Rig().WithBucketsAsync();
        S3Reply reply = await rig.SendAsync("alice", "PUT", "/bkt/k", Encoding.ASCII.GetBytes(input), ("x-amz-checksum-" + algorithm, expected));
        Assert.True(reply.Status == 200, reply.Text);
    }

    [Theory]
    [InlineData("zz\r\n")]
    [InlineData("-1\r\n")]
    [InlineData("ffffffffffffffffff\r\n")]
    [InlineData("\r\n")]
    [InlineData("4;chunk-signature=\r\naaaa\r\n")]
    [InlineData("4\r\naaaaaaaa\r\n")]
    [InlineData("2\r\naa\r\n2\r\naa\r\n0\r\nx\r\n\r\n")]
    [InlineData("4\r\naaaa\r\n0\r\nx-amz-checksum-crc32c:a\r\nx-amz-checksum-crc32c:a\r\n\r\n")]
    public async Task MalformedChunkFramingIsATypedError(string body)
    {
        await using S3Rig rig = await new S3Rig().WithBucketsAsync();
        (string head, _) = rig.Sign("alice", "PUT", "/bkt/k", [("x-amz-decoded-content-length", "4"), ("x-amz-trailer", "x-amz-checksum-crc32c")], Unsigned);
        S3Reply reply = await rig.RawAsync(head, Encoding.ASCII.GetBytes(body));
        Assert.InRange(reply.Status, 400, 499);
        Assert.False(await rig.ExistsAsync("alice/bkt/k"));
        Assert.Empty(rig.Errors);

        (string longLine, _) = rig.Sign("alice", "PUT", "/bkt/k", [("x-amz-decoded-content-length", "4"), ("x-amz-trailer", "x-amz-checksum-crc32c")], Unsigned);
        Assert.Equal(400, (await rig.RawAsync(longLine, Encoding.ASCII.GetBytes(new string('1', 10000)))).Status);
    }

    [Theory]
    [InlineData("Authorization: AWS4-HMAC-SHA256 nonsense")]
    [InlineData("Authorization: AWS4-HMAC-SHA256 Credential=a/b,SignedHeaders=host,Signature=0")]
    [InlineData("Authorization: AWS4-HMAC-SHA256 Credential=TEST-alice/20000101/r/s3/aws4_request,SignedHeaders=host,Signature=0\r\nx-amz-date: nonsense")]
    [InlineData("Authorization: AWS TEST-alice:AAAA")]
    public async Task MalformedAuthorizationIsATypedError(string header)
    {
        await using var rig = new S3Rig();
        S3Reply reply = await rig.RawAsync($"GET /bkt/k HTTP/1.1\r\nHost: x\r\n{header}\r\n", [], false);
        Assert.InRange(reply.Status, 400, 499);
        Assert.NotNull(reply.Code);
        Assert.Empty(rig.Errors);
    }

    [Theory]
    [InlineData("/bkt/k?X-Amz-Algorithm=AWS4-HMAC-SHA256")]
    [InlineData("/bkt/k?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=%ff&X-Amz-Signature=0")]
    [InlineData("/bkt/k?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Expires=999999999&X-Amz-Signature=0")]
    [InlineData("/bkt/k?a=1&a=2")]
    [InlineData("/bkt/k?X-Amz-Signature=%zz")]
    public async Task MalformedQueriesAreTypedErrors(string target)
    {
        await using var rig = new S3Rig();
        S3Reply reply = await rig.RawAsync($"GET {target} HTTP/1.1\r\nHost: x\r\n", [], false);
        Assert.InRange(reply.Status, 400, 499);
        Assert.Empty(rig.Errors);
    }
}
