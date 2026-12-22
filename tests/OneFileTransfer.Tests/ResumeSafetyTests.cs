using System.Security.Cryptography;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Clients;
using RecursiveAI.OneFileTransfer.Ftp;
using RecursiveAI.OneFileTransfer.Sessions;
using RecursiveAI.OneFileTransfer.Sftp;
using RecursiveAI.OneFileTransfer.Stores;

namespace OneFileTransfer.Tests;

/// <summary>
/// Resuming an interrupted upload across a restart, over a store that loses kept uploads (S3, against our own S3 server) and
/// one that keeps them (local disk), and who a kept upload belongs to.
/// </summary>
public sealed class ResumeSafetyTests : IAsyncLifetime
{
    private const int PartBytes = 5 * 1024 * 1024;

    private readonly string _directory = Directory.CreateTempSubdirectory("resume-").FullName;
    private S3Rig _s3 = null!;

    public async ValueTask InitializeAsync() => _s3 = await new S3Rig().WithBucketsAsync();

    public async ValueTask DisposeAsync()
    {
        await _s3.DisposeAsync();
        Directory.Delete(_directory, recursive: true);
    }

    // A new store object is what a restarted process has.
    private IFileStore Open(string kind) => kind == "s3"
        ? new S3FileStore("bkt", new S3ClientSettings
        {
            Endpoint = new Uri("http://" + _s3.Authority),
            Region = "us-east-1",
            Credentials = AwsCredentialProviders.Static("TEST-alice", S3Rig.Secret("alice")),
            SharedConfiguration = new() { EnvironmentVariables = _ => null, HomeDirectory = "" },
            PartSize = PartBytes,
        })
        : new LocalFileStore(_directory);

    private static Rig Over(IFileStore store)
    {
        var rig = new Rig();
        rig.UseStorage(Storage.Custom(store, ""));
        return rig;
    }

    private static byte[] Random(int length) => RandomNumberGenerator.GetBytes(length);

    private static async Task<FileEntry> SeedAsync(IFileStore store, byte[] content) => await store.UploadAsync(Rig.P("f"), new MemoryStream(content));

    private static async Task<byte[]> ReadAsync(IFileStore store, string path = "f")
    {
        var content = new MemoryStream();
        await store.DownloadAsync(Rig.P(path), content);
        return content.ToArray();
    }

    // An upload that was cut after these bytes and kept, as a server leaves it.
    private static async Task<long> CutAsync(IFileStore store, byte[] sent, string user = "alice", string path = "f")
    {
        await using TransferSession session = await Over(store).LoginAsync(user);
        FileUpload upload = await session.OpenUploadAsync(Rig.P(path));
        await upload.WriteAsync(sent);
        await upload.SuspendAsync();
        return (await session.GetResumeLengthAsync(Rig.P(path)))!.Value;
    }

    private static Task<StatusCode> WriteAsync(RawSftp sftp, byte[] handle, long offset, ReadOnlyMemory<byte> data) =>
        
        sftp.StatusAsync(PacketType.Write, p => p.Bytes(handle).UInt64((ulong)offset).Bytes(data.Span));

    [Fact]
    public async Task SftpWritesNothingAfterOldBytesOnceAKeptUploadMayBeLost()
    {
        byte[] old = Random(PartBytes + 1000);
        await SeedAsync(Open("s3"), old);
        long kept = await CutAsync(Open("s3"), Random(PartBytes + 5000));
        Assert.Equal(PartBytes, kept);

        IFileStore restarted = Open("s3");
        await using RawSftp sftp = await RawSftp.StartAsync(Over(restarted));

        // As OpenSSH reput does (append, at the length the server reports), and at a position remembered from the cut upload,
        // with and without the append flag.
        foreach ((OpenFlags flags, long offset) in new (OpenFlags, long)[]
        {
            (OpenFlags.Write | OpenFlags.Create | OpenFlags.Append, old.Length),
            (OpenFlags.Write | OpenFlags.Create | OpenFlags.Append, 0),
            (OpenFlags.Write | OpenFlags.Create, kept),
            (OpenFlags.Write, old.Length),
        })
        {
            byte[] handle = await sftp.OpenAsync("f", flags);
            Assert.Equal(StatusCode.OpUnsupported, await WriteAsync(sftp, handle, offset, Random(100)));
            Assert.NotEqual(StatusCode.Ok, await sftp.CloseAsync(handle));
            Assert.Equal(old, await ReadAsync(restarted));
        }

        // The whole file from its start, without truncation, joins nothing and is still taken.
        byte[] whole = Random(old.Length + 10);
        byte[] rewrite = await sftp.OpenAsync("f", OpenFlags.Write);
        Assert.Equal(StatusCode.Ok, await WriteAsync(sftp, rewrite, 0, whole.AsMemory(0, 100_000)));
        for (int at = 100_000; at < whole.Length; at += 100_000)
        {
            Assert.Equal(StatusCode.Ok, await WriteAsync(sftp, rewrite, at, whole.AsMemory(at, Math.Min(100_000, whole.Length - at))));
        }

        Assert.Equal(StatusCode.Ok, await sftp.CloseAsync(rewrite));
        Assert.Equal(whole, await ReadAsync(restarted));
    }

    [Fact]
    public async Task SftpCarriesOnAfterARestartWhereTheUploadWasKept()
    {
        byte[] content = Random(90_000);
        await SeedAsync(Open("local"), Random(1000));
        Assert.Equal(40_000, await CutAsync(Open("local"), content[..40_000]));

        IFileStore restarted = Open("local");
        await using RawSftp sftp = await RawSftp.StartAsync(Over(restarted));

        // Any position other than the kept length would join it to the old file.
        byte[] wrong = await sftp.OpenAsync("f", OpenFlags.Write | OpenFlags.Create | OpenFlags.Append);
        Assert.Equal(StatusCode.OpUnsupported, await WriteAsync(sftp, wrong, 500, Random(100)));
        await sftp.CloseAsync(wrong);

        byte[] handle = await sftp.OpenAsync("f", OpenFlags.Write | OpenFlags.Create | OpenFlags.Append);
        Assert.Equal(StatusCode.Ok, await WriteAsync(sftp, handle, 40_000, content.AsMemory(40_000)));
        Assert.Equal(StatusCode.Ok, await sftp.CloseAsync(handle));
        Assert.Equal(content, await ReadAsync(restarted));

        // With nothing kept, a store that loses nothing still takes an edit that runs to the end of the file.
        byte[] edit = await sftp.OpenAsync("f", OpenFlags.Write);
        Assert.Equal(StatusCode.Ok, await WriteAsync(sftp, edit, 80_000, new byte[10_000]));
        Assert.Equal(StatusCode.Ok, await sftp.CloseAsync(edit));
        byte[] edited = [.. content[..80_000], .. new byte[10_000]];
        Assert.Equal(edited, await ReadAsync(restarted));
    }

    private static async Task<TransferResult> ResumeAsync(string protocol, Rig rig, Stream source)
    {
        if (protocol == "sftp")
        {
            await using SftpPair pair = await SftpPair.StartAsync(rig, client: new SftpClientSettings { BlockBytes = 64 * 1024 });
            return await pair.Client.ResumeUploadAsync(source, "f");
        }

        await using var ftp = new FtpRig(rig);
        await using FtpClient client = await FtpClient.ConnectAsync(new FtpClientSettings
        {
            Host = "127.0.0.1",
            Port = ftp.Server.LocalEndPoint.Port,
            UserName = "alice",
            Password = Rig.Password,
            CertificateHostName = "test certificate",
            AcceptAnyCertificate = true,
        });
        return await client.ResumeUploadAsync(source, "f");
    }

    [Theory]
    [InlineData("ftp")]
    [InlineData("sftp")]
    public async Task AClientReplacesNoOtherFileWhenTheKeptUploadIsGone(string protocol)
    {
        byte[] old = Random(PartBytes + 1000);
        byte[] next = Random(PartBytes + 500_000);
        await SeedAsync(Open("s3"), old);
        await CutAsync(Open("s3"), next[..(PartBytes + 5000)]);

        IFileStore restarted = Open("s3");
        await Assert.ThrowsAsync<PathConflictException>(() => ResumeAsync(protocol, Over(restarted), new MemoryStream(next)));
        Assert.Equal(old, await ReadAsync(restarted));

        // A source that cannot be read again cannot be sent whole.
        await Assert.ThrowsAsync<PathConflictException>(() => ResumeAsync(protocol, Over(restarted), new Unseekable(next)));
        Assert.Equal(old, await ReadAsync(restarted));
    }

    [Theory]
    [InlineData("ftp")]
    [InlineData("sftp")]
    public async Task AClientStartsOverWhereThatLosesNothingAndSaysSo(string protocol)
    {
        byte[] content = Random(PartBytes + 500_000);
        await SeedAsync(Open("s3"), content[..1_000_000]);

        IFileStore restarted = Open("s3");
        TransferResult result = await ResumeAsync(protocol, Over(restarted), new MemoryStream(content));

        Assert.Equal((0L, (long)content.Length), (result.StartOffset, result.BytesTransferred));
        Assert.Equal(content, await ReadAsync(restarted));
    }

    [Theory]
    [InlineData("ftp")]
    [InlineData("sftp")]
    public async Task AClientCarriesOnAfterARestartWhereTheUploadWasKept(string protocol)
    {
        byte[] content = Random(300_000);
        await SeedAsync(Open("local"), Random(1000));
        await CutAsync(Open("local"), content[..100_000]);

        IFileStore restarted = Open("local");
        TransferResult result = await ResumeAsync(protocol, Over(restarted), new MemoryStream(content));

        Assert.Equal((100_000L, 200_000L), (result.StartOffset, result.BytesTransferred));
        Assert.Equal(content, await ReadAsync(restarted));
    }

    [Theory]
    [InlineData("memory", false)]
    [InlineData("s3", false)]
    [InlineData("local", false)]
    [InlineData("local", true)]
    public async Task AKeptUploadIsOnlyItsOwners(string kind, bool restart)
    {
        IFileStore store = kind == "memory" ? new MemoryFileStore() : Open(kind);
        byte[] hers = Random(PartBytes + 1000);
        long kept = await CutAsync(store, hers);
        if (restart)
        {
            store = Open(kind);
        }

        await using TransferSession bob = await Over(store).LoginAsync("bob");
        Assert.Null(await bob.GetResumeLengthAsync(Rig.P("f")));
        Assert.Empty(await bob.GetPendingResumesAsync(VirtualPath.Root));
        Assert.Null(await bob.ResumeUploadAsync(Rig.P("f")));
        Assert.False(await bob.DiscardResumableUploadAsync(Rig.P("f")));
        await Assert.ThrowsAsync<PathNotFoundException>(async () => await bob.OpenDownloadAsync(Rig.P("f")));

        // His own uploads, kept, committed and deleted, leave hers alone.
        byte[] his = Random(PartBytes + 2000);
        await CutAsync(store, his, "bob");
        await Rig.UploadAsync(bob, "f", "his file");
        await bob.DeleteFileAsync(Rig.P("f"));

        await using TransferSession alice = await Over(store).LoginAsync("alice");
        Assert.Equal(kept, await alice.GetResumeLengthAsync(Rig.P("f")));
        await using (FileUpload upload = (await alice.ResumeUploadAsync(Rig.P("f")))!)
        {
            await upload.WriteAsync(hers.AsMemory((int)upload.Length));
            await upload.CompleteAsync();
        }

        Assert.Equal(hers, await ReadAsync(store));
    }

    private sealed class Unseekable(byte[] content) : MemoryStream(content)
    {
        public override bool CanSeek => false;
    }
}
