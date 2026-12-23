using System.Buffers.Binary;
using System.Security.Cryptography;

namespace OneFileTransfer.Tests;

/// <summary>The checksum of a whole object that a CompleteMultipartUpload request may give.</summary>
public class S3ChecksumTests
{
    // The check values of the three CRCs are those of this text; splitting it exercises the joining of part checksums.
    private static readonly byte[][] Pieces = ["1234"u8.ToArray(), "567"u8.ToArray(), "89"u8.ToArray()];

    private static async Task<S3Rig> RigAsync() => await new S3Rig().WithBucketsAsync();

    public static TheoryData<string, string> Kinds => new()
    {
        { "crc32", "FULL_OBJECT" }, { "crc32", "COMPOSITE" }, { "crc32c", "FULL_OBJECT" }, { "crc32c", "COMPOSITE" },
        { "crc64nvme", "FULL_OBJECT" }, { "sha1", "COMPOSITE" }, { "sha256", "COMPOSITE" },
    };

    // Bit by bit, to share nothing with the server's tables and joining.
    private static byte[] Digest(string algorithm, byte[] data)
    {
        if (algorithm == "sha1")
        {
#pragma warning disable CA5350 // SHA-1 is one of the checksum algorithms S3 offers; it authenticates nothing.
            return SHA1.HashData(data);
#pragma warning restore CA5350
        }

        if (algorithm == "sha256")
        {
            return SHA256.HashData(data);
        }

        ulong polynomial = algorithm switch { "crc32" => 0xEDB88320, "crc32c" => 0x82F63B78, _ => 0x9A6C9329AC4BC9B5 };
        ulong mask = algorithm == "crc64nvme" ? ulong.MaxValue : uint.MaxValue;
        ulong value = mask;
        foreach (byte b in data)
        {
            value ^= b;
            for (int bit = 0; bit < 8; bit++)
            {
                value = (value & 1) != 0 ? (value >> 1) ^ polynomial : value >> 1;
            }
        }

        byte[] result = new byte[8];
        BinaryPrimitives.WriteUInt64BigEndian(result, value ^ mask);
        return algorithm == "crc64nvme" ? result : result[4..];
    }

    private static string Base64(string algorithm, byte[] data) => Convert.ToBase64String(Digest(algorithm, data));

    private static string Whole(string algorithm, string type, byte[][] pieces) => type == "FULL_OBJECT"
        ? Base64(algorithm, [.. pieces.SelectMany(p => p)])
        : Base64(algorithm, [.. pieces.SelectMany(p => Digest(algorithm, p))]) + "-" + pieces.Length;

    private static async Task<string> CreateAsync(S3Rig rig, params (string, string)[] headers)
    {
        S3Reply reply = await rig.SendAsync("alice", "POST", "/bkt/big?uploads", (byte[]?)null, headers);
        Assert.Equal(200, reply.Status);
        return reply.Text.Split("<UploadId>")[1].Split('<')[0];
    }

    // Uploads the pieces, each with its own checksum when an algorithm is named, and returns the completion document.
    private static async Task<string> UploadAsync(S3Rig rig, string id, string? algorithm)
    {
        var document = new StringBuilder("<CompleteMultipartUpload>");
        for (int i = 0; i < Pieces.Length; i++)
        {
            (string, string)[] headers = algorithm is null ? [] : [("x-amz-checksum-" + algorithm, Base64(algorithm, Pieces[i]))];
            S3Reply part = await rig.SendAsync("alice", "PUT", $"/bkt/big?partNumber={i + 1}&uploadId={id}", Pieces[i], headers);
            Assert.Equal(200, part.Status);
            document.Append($"<Part><PartNumber>{i + 1}</PartNumber><ETag>{part.Headers["ETag"]}</ETag></Part>");
        }

        return document.Append("</CompleteMultipartUpload>").ToString();
    }

    private static Task<S3Reply> CompleteAsync(S3Rig rig, string id, string document, params (string, string)[] headers) =>
        rig.SendAsync("alice", "POST", "/bkt/big?uploadId=" + id, document, headers);

    private static async Task RefusedAsync(S3Rig rig, Task<S3Reply> send, string code)
    {
        S3Reply reply = await send;
        Assert.Equal((400, code), (reply.Status, reply.Code));
        Assert.False(await rig.ExistsAsync("alice/bkt/big"));
        Assert.Empty(rig.Uploads);
    }

    [Theory]
    [InlineData("crc32", "cbf43926")]
    [InlineData("crc32c", "e3069283")]
    [InlineData("crc64nvme", "ae8b14860a799888")]
    public async Task PartChecksumsJoinToThePublishedCheckValue(string algorithm, string check)
    {
        await using S3Rig rig = await RigAsync();
        string id = await CreateAsync(rig, ("x-amz-checksum-algorithm", algorithm.ToUpperInvariant()), ("x-amz-checksum-type", "FULL_OBJECT"));
        string document = await UploadAsync(rig, id, algorithm);

        S3Reply done = await CompleteAsync(rig, id, document, ("x-amz-checksum-" + algorithm, Convert.ToBase64String(Convert.FromHexString(check))));

        Assert.Equal(200, done.Status);
    }

    [Theory]
    [MemberData(nameof(Kinds))]
    public async Task AWholeObjectChecksumIsVerified(string algorithm, string type)
    {
        await using S3Rig rig = await RigAsync();
        string id = await CreateAsync(rig, ("x-amz-checksum-algorithm", algorithm.ToUpperInvariant()), ("x-amz-checksum-type", type));

        // The parts carry no checksum of their own: the algorithm named at creation is enough.
        string document = await UploadAsync(rig, id, null);
        string header = "x-amz-checksum-" + algorithm;
        string wrong = Whole(algorithm, type, [Pieces[1], Pieces[0], Pieces[2]]);

        await RefusedAsync(rig, CompleteAsync(rig, id, document, (header, wrong), ("x-amz-checksum-type", type)), "BadDigest");
        S3Reply done = await CompleteAsync(rig, id, document, (header, Whole(algorithm, type, Pieces)), ("x-amz-checksum-type", type));

        Assert.Equal(200, done.Status);
        string name = "Checksum" + algorithm.ToUpperInvariant();
        Assert.Contains($"<{name}>{Whole(algorithm, type, Pieces)}</{name}><ChecksumType>{type}</ChecksumType>", done.Text, StringComparison.Ordinal);
        Assert.Equal("123456789", (await rig.SendAsync("alice", "GET", "/bkt/big")).Text);
    }

    [Theory]
    [MemberData(nameof(Kinds))]
    public async Task TheTypeNeedNotBeRepeatedAndPartChecksumsAreEnough(string algorithm, string type)
    {
        await using S3Rig rig = await RigAsync();

        // Nothing named at creation: the checksum each part arrived with serves.
        string id = await CreateAsync(rig);
        string document = await UploadAsync(rig, id, algorithm);
        string header = "x-amz-checksum-" + algorithm;

        await RefusedAsync(rig, CompleteAsync(rig, id, document, (header, Whole(algorithm, type, [Pieces[0], Pieces[1]]))), "BadDigest");
        Assert.Equal(200, (await CompleteAsync(rig, id, document, (header, Whole(algorithm, type, Pieces)))).Status);
    }

    [Fact]
    public async Task AnUploadThatNamesNoAlgorithmCanBeCheckedWithCrc64Nvme()
    {
        await using S3Rig rig = await RigAsync();
        string id = await CreateAsync(rig);
        string document = await UploadAsync(rig, id, null);

        // No other checksum was taken as the parts arrived, and the object is not read again to take one.
        await RefusedAsync(rig, CompleteAsync(rig, id, document, ("x-amz-checksum-crc32", Whole("crc32", "FULL_OBJECT", Pieces))), "InvalidRequest");
        S3Reply done = await CompleteAsync(rig, id, document, ("x-amz-checksum-crc64nvme", Whole("crc64nvme", "FULL_OBJECT", Pieces)));
        Assert.Equal(200, done.Status);
    }

    [Fact]
    public async Task CopiedPartsAreCoveredByTheWholeObjectChecksum()
    {
        await using S3Rig rig = await RigAsync();
        Assert.Equal(200, (await rig.SendAsync("alice", "PUT", "/bkt/source", "123456789"u8.ToArray())).Status);
        rig.Uploads.Clear();
        string id = await CreateAsync(rig, ("x-amz-checksum-algorithm", "SHA256"));
        var document = new StringBuilder("<CompleteMultipartUpload>");
        int number = 0;
        foreach (string range in (string[])["bytes=0-3", "bytes=4-6", "bytes=7-8"])
        {
            S3Reply copy = await rig.SendAsync(
                "alice", "PUT", $"/bkt/big?partNumber={++number}&uploadId={id}", (byte[]?)null,
                ("x-amz-copy-source", "bkt/source"), ("x-amz-copy-source-range", range));
            Assert.Contains($"<ChecksumSHA256>{Base64("sha256", Pieces[number - 1])}</ChecksumSHA256>", copy.Text, StringComparison.Ordinal);
            document.Append($"<Part><PartNumber>{number}</PartNumber><ETag>{copy.Text.Split("<ETag>")[1].Split('<')[0]}</ETag></Part>");
        }

        document.Append("</CompleteMultipartUpload>");

        await RefusedAsync(
            rig, CompleteAsync(rig, id, document.ToString(), ("x-amz-checksum-sha256", Whole("sha256", "COMPOSITE", [Pieces[0]]))), "BadDigest");
        S3Reply done = await CompleteAsync(rig, id, document.ToString(), ("x-amz-checksum-sha256", Whole("sha256", "COMPOSITE", Pieces)));
        Assert.Equal(200, done.Status);
    }

    [Fact]
    public async Task WhatContradictsTheUploadIsRefused()
    {
        await using S3Rig rig = await RigAsync();
        foreach ((string, string)[] headers in ((string, string)[][])
        [
            [("x-amz-checksum-algorithm", "MD5")],
            [("x-amz-checksum-algorithm", "SHA256"), ("x-amz-checksum-type", "FULL_OBJECT")],
            [("x-amz-checksum-algorithm", "CRC64NVME"), ("x-amz-checksum-type", "COMPOSITE")],
            [("x-amz-checksum-type", "FULL_OBJECT")],
        ])
        {
            Assert.Equal("InvalidRequest", (await rig.SendAsync("alice", "POST", "/bkt/big?uploads", (byte[]?)null, headers)).Code);
        }

        string id = await CreateAsync(rig, ("x-amz-checksum-algorithm", "CRC32"), ("x-amz-checksum-type", "FULL_OBJECT"));
        string document = await UploadAsync(rig, id, "crc32");
        string right = Whole("crc32", "FULL_OBJECT", Pieces);
        string listed = document.Replace("</ETag>", "</ETag><ChecksumCRC32>AAAAAA==</ChecksumCRC32>", StringComparison.Ordinal);

        await RefusedAsync(rig, CompleteAsync(rig, id, document, ("x-amz-checksum-type", "COMPOSITE")), "BadDigest");
        await RefusedAsync(rig, CompleteAsync(rig, id, document, ("x-amz-mp-object-size", "8")), "InvalidRequest");
        await RefusedAsync(rig, CompleteAsync(rig, id, document, ("x-amz-checksum-md5", "AAAAAA==")), "InvalidRequest");
        await RefusedAsync(rig, CompleteAsync(rig, id, document, ("x-amz-checksum-crc32", "not base64")), "InvalidRequest");
        await RefusedAsync(
            rig, CompleteAsync(rig, id, document, ("x-amz-checksum-crc32", right), ("x-amz-checksum-crc32c", right)), "InvalidRequest");
        await RefusedAsync(rig, CompleteAsync(rig, id, listed), "InvalidPart");
        Assert.Equal(200, (await CompleteAsync(rig, id, document, ("x-amz-checksum-crc32", right), ("x-amz-mp-object-size", "9"))).Status);
    }

    [Theory]
    [InlineData("crc32")]
    [InlineData("crc32c")]
    [InlineData("crc64nvme")]
    [InlineData("sha1")]
    [InlineData("sha256")]
    public async Task ListPartsReportsEachPartsChecksum(string algorithm)
    {
        await using S3Rig rig = await RigAsync();
        string id = await CreateAsync(rig, ("x-amz-checksum-algorithm", algorithm.ToUpperInvariant()));

        // The parts arrive without a checksum of their own; the upload's algorithm is what gets them one.
        await UploadAsync(rig, id, null);

        S3Reply listed = await rig.SendAsync("alice", "GET", "/bkt/big?uploadId=" + id);
        AssertListed(listed, algorithm);
    }

    private static void AssertListed(S3Reply listed, string algorithm)
    {
        Assert.Equal(200, listed.Status);
        string element = "Checksum" + algorithm.ToUpperInvariant();
        Assert.Contains($"<ChecksumAlgorithm>{algorithm.ToUpperInvariant()}</ChecksumAlgorithm>", listed.Text, StringComparison.Ordinal);
        foreach (byte[] piece in Pieces)
        {
            Assert.Contains($"<{element}>{Base64(algorithm, piece)}</{element}>", listed.Text, StringComparison.Ordinal);
        }
    }

    [Theory]
    [InlineData("sha256", "COMPOSITE")]
    [InlineData("crc32c", "FULL_OBJECT")]
    [InlineData("crc64nvme", "FULL_OBJECT")]
    public async Task OnLocalDiskAWholeObjectChecksumIsStillVerifiedAfterARestart(string algorithm, string type)
    {
        using var disk = new LocalBuckets();
        string id;
        string first;
        await using (S3Rig before = disk.Rig())
        {
            id = await CreateAsync(before, ("x-amz-checksum-algorithm", algorithm.ToUpperInvariant()), ("x-amz-checksum-type", type));
            first = await PartAsync(before, id, 1, Pieces[0]);
        }

        // Parts sent to the new server, without a checksum of their own, get the upload's algorithm.
        await using S3Rig after = disk.Rig();
        string second = await PartAsync(after, id, 2, Pieces[1]);
        string third = await PartAsync(after, id, 3, Pieces[2]);

        await using S3Rig last = disk.Rig();
        AssertListed(await last.SendAsync("alice", "GET", "/bkt/big?uploadId=" + id), algorithm);
        string document = $"<CompleteMultipartUpload>{first}{second}{third}</CompleteMultipartUpload>";
        S3Reply wrong = await CompleteAsync(last, id, document, ("x-amz-checksum-" + algorithm, Whole(algorithm, type, [Pieces[1], Pieces[0], Pieces[2]])));
        Assert.Equal((400, "BadDigest"), (wrong.Status, wrong.Code));

        S3Reply done = await CompleteAsync(last, id, document, ("x-amz-checksum-" + algorithm, Whole(algorithm, type, Pieces)));

        Assert.Equal(200, done.Status);
        Assert.Equal("123456789", File.ReadAllText(Path.Combine(disk.Bucket, "big")));
        Assert.Equal(["big"], Directory.EnumerateFileSystemEntries(disk.Bucket).Select(Path.GetFileName));
    }

    [Fact]
    public async Task APartSentAgainAfterARestartReplacesWhatWasKeptAboutIt()
    {
        using var disk = new LocalBuckets();
        string id;
        await using (S3Rig before = disk.Rig())
        {
            id = await CreateAsync(before, ("x-amz-checksum-algorithm", "CRC32"), ("x-amz-checksum-type", "FULL_OBJECT"));
            await PartAsync(before, id, 1, "old!"u8.ToArray());
        }

        await using S3Rig after = disk.Rig();
        string part = await PartAsync(after, id, 1, Pieces[0]);
        await using S3Rig last = disk.Rig();
        string document = $"<CompleteMultipartUpload>{part}</CompleteMultipartUpload>";
        S3Reply stale = await CompleteAsync(last, id, document, ("x-amz-checksum-crc32", Base64("crc32", "old!"u8.ToArray())));
        S3Reply done = await CompleteAsync(last, id, document, ("x-amz-checksum-crc32", Base64("crc32", Pieces[0])));

        Assert.Equal("BadDigest", stale.Code);
        Assert.Equal(200, done.Status);
        Assert.Equal(["big"], Directory.EnumerateFileSystemEntries(disk.Bucket).Select(Path.GetFileName));
    }

    [Fact]
    public async Task WhatCannotBeReadOfTheKeptChecksumsIsNotTrusted()
    {
        using var disk = new LocalBuckets();
        string id;
        string part;
        await using (S3Rig before = disk.Rig())
        {
            id = await CreateAsync(before, ("x-amz-checksum-algorithm", "CRC32"), ("x-amz-checksum-type", "FULL_OBJECT"));
            part = await PartAsync(before, id, 1, Pieces[0]);
        }

        string upload = Assert.Single(Directory.EnumerateDirectories(disk.Bucket));
        string note = Assert.Single(Directory.EnumerateFiles(upload, "n00001-*"));
        File.WriteAllText(note, "1\ncrc32 AA==");

        await using S3Rig after = disk.Rig();
        string document = $"<CompleteMultipartUpload>{part}</CompleteMultipartUpload>";
        S3Reply refused = await CompleteAsync(after, id, document, ("x-amz-checksum-crc32", Base64("crc32", Pieces[0])));
        S3Reply aborted = await after.SendAsync("alice", "DELETE", "/bkt/big?uploadId=" + id);

        Assert.Equal((400, "InvalidRequest"), (refused.Status, refused.Code));
        Assert.Equal(204, aborted.Status);
        Assert.Empty(Directory.EnumerateFileSystemEntries(disk.Bucket));
    }

    private static async Task<string> PartAsync(S3Rig rig, string id, int number, byte[] content)
    {
        S3Reply part = await rig.SendAsync("alice", "PUT", $"/bkt/big?partNumber={number}&uploadId={id}", content);
        Assert.Equal(200, part.Status);
        return $"<Part><PartNumber>{number}</PartNumber><ETag>{part.Headers["ETag"]}</ETag></Part>";
    }

    [Theory]
    [InlineData("/bkt/caf\u00e9")]
    [InlineData("/bkt?prefix=caf\u00e9")]
    public async Task UnencodedBytesInTheRequestLineGetAnErrorDocument(string target)
    {
        await using S3Rig rig = await RigAsync();

        S3Reply reply = await rig.RawAsync($"GET {target} HTTP/1.1\r\nHost: {rig.Authority}\r\n", [], declareLength: false);

        Assert.Equal((400, "InvalidRequest"), (reply.Status, reply.Code));
        Assert.Equal("application/xml", reply.Headers["Content-Type"]);
    }

    // A directory with one user's bucket, served by any number of servers in turn.
    private sealed class LocalBuckets : IDisposable
    {
        private readonly string _root = Directory.CreateTempSubdirectory("oft-s3-").FullName;

        public LocalBuckets() => Directory.CreateDirectory(Bucket);

        public string Bucket => Path.Combine(_root, "alice", "bkt");

        public S3Rig Rig() => new(storage: _ => RecursiveAI.OneFileTransfer.Storage.Local(_root));

        public void Dispose() => Directory.Delete(_root, recursive: true);
    }
}
