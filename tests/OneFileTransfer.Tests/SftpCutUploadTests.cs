using System.Security.Cryptography;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Sftp;
using RecursiveAI.OneFileTransfer.Stores;

namespace OneFileTransfer.Tests;

/// <summary>
/// SFTP uploads cut by a lost connection, and a client that comes back at once, whether or not the server has noticed the
/// cut: it either ends with exactly its file or is refused, and the file there is never a mix of two.
/// </summary>
public sealed class SftpCutUploadTests : IAsyncLifetime
{
    private const int MiB = 1024 * 1024;
    private const int PartBytes = 5 * MiB;
    private const int BlockBytes = 128 * 1024;

    private readonly string _directory = Directory.CreateTempSubdirectory("cut-").FullName;
    private S3Rig _s3 = null!;

    public async ValueTask InitializeAsync() => _s3 = await new S3Rig().WithBucketsAsync();

    public async ValueTask DisposeAsync()
    {
        await _s3.DisposeAsync();
        Directory.Delete(_directory, recursive: true);
    }

    private IFileStore Open(string kind) => kind switch
    {
        "s3" => new S3FileStore("bkt", new S3ClientSettings
        {
            Endpoint = new Uri("http://" + _s3.Authority),
            Region = "us-east-1",
            Credentials = AwsCredentialProviders.Static("TEST-alice", S3Rig.Secret("alice")),
            SharedConfiguration = new() { EnvironmentVariables = _ => null, HomeDirectory = "" },
            PartSize = PartBytes,
        }),
        "local" => new LocalFileStore(_directory),
        _ => new MemoryFileStore(64 * MiB),
    };

    private static Rig Over(IFileStore store)
    {
        var rig = new Rig();
        rig.UseStorage(Storage.Custom(store, ""));
        return rig;
    }

    private static byte[] Random(int length) => RandomNumberGenerator.GetBytes(length);

    private static async Task<byte[]> ReadAsync(IFileStore store)
    {
        var content = new MemoryStream();
        await store.DownloadAsync(Rig.P("f"), content);
        return content.ToArray();
    }

    private static async Task<long> SizeAsync(RawSftp sftp)
    {
        (PacketType reply, PacketReader body) = await sftp.CallAsync(PacketType.Stat, p => p.String("f"));
        Assert.Equal(PacketType.Attrs, reply);
        body.UInt32();
        return (long)body.UInt64();
    }

    private static Task<StatusCode> WriteAsync(RawSftp sftp, byte[] handle, long offset, ReadOnlyMemory<byte> data) =>
        sftp.StatusAsync(PacketType.Write, p => p.Bytes(handle).UInt64((ulong)offset).Bytes(data.Span));

    private static async Task SendAsync(RawSftp sftp, byte[] handle, byte[] content, int from, int to)
    {
        for (int at = from; at < to; at += BlockBytes)
        {
            Assert.Equal(StatusCode.Ok, await WriteAsync(sftp, handle, at, content.AsMemory(at, Math.Min(BlockBytes, to - at))));
        }
    }

    // The server notices that the connection is gone, and has dealt with what was open on it.
    private static async Task LoseAsync(RawSftp sftp, CancellationTokenSource connection)
    {
        await connection.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => sftp.Serving);
    }

    private const OpenFlags Replace = OpenFlags.Write | OpenFlags.Create | OpenFlags.Truncate;

    // A new client that carries on from the size it is told, and finishes if it is let.
    private static async Task<(long Size, StatusCode Write)> ResumeAsync(Rig rig, byte[] content)
    {
        await using RawSftp sftp = await RawSftp.StartAsync(rig);
        long size = await SizeAsync(sftp);
        byte[] handle = await sftp.OpenAsync("f", OpenFlags.Write);
        StatusCode first = await WriteAsync(sftp, handle, size, content.AsMemory((int)size, Math.Min(BlockBytes, content.Length - (int)size)));
        if (first == StatusCode.Ok)
        {
            await SendAsync(sftp, handle, content, (int)Math.Min(size + BlockBytes, content.Length), content.Length);
            Assert.Equal(StatusCode.Ok, await sftp.CloseAsync(handle));
        }
        else
        {
            Assert.NotEqual(StatusCode.Ok, await sftp.CloseAsync(handle));
        }

        return (size, first);
    }

    [Theory]
    [InlineData(1 * MiB, 0)]
    [InlineData(5 * MiB, 5 * MiB)]
    [InlineData(7 * MiB, 5 * MiB)]
    [InlineData(10 * MiB, 10 * MiB)]
    public async Task ACutUploadOnS3IsCarriedOnFromTheWholePartsThatWereKept(int sent, int kept)
    {
        IFileStore store = Open("s3");
        Rig rig = Over(store);
        byte[] old = Random(12 * MiB);
        byte[] content = Random(11 * MiB);
        await store.UploadAsync(Rig.P("f"), new MemoryStream(old));
        using var connection = new CancellationTokenSource();
        await using RawSftp first = await RawSftp.StartAsync(rig, lost: connection.Token);
        await SendAsync(first, await first.OpenAsync("f", Replace), content, 0, sent);

        // Back before the server knows: the size is that of the file that is there, and nothing may be added to it.
        (long size, StatusCode write) = await ResumeAsync(rig, Random(13 * MiB));
        Assert.Equal((old.Length, StatusCode.OpUnsupported), (size, write));
        Assert.Equal(old, await ReadAsync(store));

        await LoseAsync(first, connection);
        Assert.Equal(old, await ReadAsync(store));
        Assert.Equal((kept, StatusCode.Ok), await ResumeAsync(rig, content));
        Assert.Equal(content, await ReadAsync(store));
    }

    // These stores keep kept uploads for good, so only the upload still open says that the file there is not what a client
    // is resuming.
    [Theory]
    [InlineData("local")]
    [InlineData("memory")]
    [InlineData("s3")]
    public async Task NothingIsAddedToTheOldFileWhileACutUploadHasNotBeenNoticed(string kind)
    {
        IFileStore store = Open(kind);
        Rig rig = Over(store);
        byte[] old = Random(100_000);
        byte[] content = Random(PartBytes + 200_000);
        await store.UploadAsync(Rig.P("f"), new MemoryStream(old));
        using var connection = new CancellationTokenSource();
        await using RawSftp first = await RawSftp.StartAsync(rig, lost: connection.Token);
        await SendAsync(first, await first.OpenAsync("f", Replace), content, 0, PartBytes + 100_000);

        // One client writes before the server notices the cut, and one asks before and writes after.
        Assert.Equal((old.Length, StatusCode.OpUnsupported), await ResumeAsync(rig, content));
        await using RawSftp late = await RawSftp.StartAsync(rig);
        Assert.Equal(old.Length, await SizeAsync(late));
        byte[] handle = await late.OpenAsync("f", OpenFlags.Write);
        await LoseAsync(first, connection);
        Assert.Equal(StatusCode.OpUnsupported, await WriteAsync(late, handle, old.Length, content.AsMemory(old.Length, 1000)));
        Assert.Equal(old, await ReadAsync(store));

        long kept = kind == "s3" ? PartBytes : PartBytes + 100_000;
        Assert.Equal((kept, StatusCode.Ok), await ResumeAsync(rig, content));
        Assert.Equal(content, await ReadAsync(store));
    }

    [Theory]
    [InlineData("local")]
    [InlineData("s3")]
    public async Task AnOlderUploadThatIsCutAfterANewerOneStartedIsNotKept(string kind)
    {
        IFileStore store = Open(kind);
        Rig rig = Over(store);
        using var connection = new CancellationTokenSource();
        await using RawSftp first = await RawSftp.StartAsync(rig, lost: connection.Token);
        await SendAsync(first, await first.OpenAsync("f", Replace), Random(PartBytes + 100_000), 0, PartBytes + 100_000);

        byte[] newer = Random(PartBytes + 300_000);
        await using RawSftp second = await RawSftp.StartAsync(rig);
        byte[] handle = await second.OpenAsync("f", Replace);
        await SendAsync(second, handle, newer, 0, newer.Length);
        Assert.Equal(StatusCode.Ok, await second.CloseAsync(handle));

        await LoseAsync(first, connection);
        Assert.Equal(newer.Length, await SizeAsync(second));
        Assert.Equal(newer, await ReadAsync(store));
    }

    [Fact]
    public async Task AnAppendAtAPositionIsNotTakenForANewFileThatIsStillBeingSent()
    {
        Rig rig = Over(Open("local"));
        await using RawSftp first = await RawSftp.StartAsync(rig);
        Assert.Equal(StatusCode.Ok, await first.WriteAsync(await first.OpenAsync("f", Replace), 0, "the start, "));
        await using RawSftp second = await RawSftp.StartAsync(rig);
        byte[] handle = await second.OpenAsync("f", OpenFlags.Write | OpenFlags.Create | OpenFlags.Append);
        Assert.Equal(StatusCode.OpUnsupported, await second.WriteAsync(handle, 11, "the end"));
    }

    // FTP asks the session the same question before it adds to a file.
    [Theory]
    [InlineData("APPE f")]
    [InlineData("REST 3000")]
    public async Task FtpAddsNothingToTheOldFileWhileACutUploadHasNotBeenNoticed(string command)
    {
        Rig rig = Over(Open("local"));
        await using var ftp = new FtpRig(rig);
        await using RawSftp first = await RawSftp.StartAsync(rig);
        await rig.Storage.Resolve("alice").Store.UploadAsync(Rig.P("f"), new MemoryStream(Random(3000)));
        Assert.Equal(StatusCode.Ok, await first.WriteAsync(await first.OpenAsync("f", Replace), 0, "the new file"));

        using FtpProbe probe = await ftp.LoginAsync();
        await probe.PassivePortAsync();
        if (command.StartsWith("REST", StringComparison.Ordinal))
        {
            await probe.ExpectAsync(command, 350);
            await probe.ExpectAsync("STOR f", 550);
        }
        else
        {
            await probe.ExpectAsync(command, 550);
        }
    }

    // A store write that the end of the connection interrupts is part of the cut, not a failed write.
    [Fact]
    public async Task AWriteThatTheLostConnectionInterruptsLeavesTheUploadKept()
    {
        var store = new StallingStore(new MemoryFileStore(64 * MiB));
        Rig rig = Over(store);
        byte[] old = Random(3000);
        byte[] content = Random(2000);
        await store.UploadAsync(Rig.P("f"), new MemoryStream(old));
        using var connection = new CancellationTokenSource();
        await using RawSftp first = await RawSftp.StartAsync(rig, lost: connection.Token);
        byte[] handle = await first.OpenAsync("f", Replace);
        await SendAsync(first, handle, content, 0, 1000);
        Task stalled = store.Stall();
        await first.SendAsync(PacketType.Write, p => p.Bytes(handle).UInt64(1000).Bytes(content.AsSpan(1000)));
        await stalled.WaitAsync(TimeSpan.FromSeconds(10));
        await LoseAsync(first, connection);

        Assert.Equal((1000, StatusCode.Ok), await ResumeAsync(rig, content));
        Assert.Equal(content, await ReadAsync(store));
    }
}

// A memory store whose next write waits until it is cancelled.
internal sealed class StallingStore(MemoryFileStore inner) : IResumableFileStore
{
    private TaskCompletionSource? _stall;

    /// <summary>Makes the next write stall; the task ends when it has.</summary>
    public Task Stall() => (_stall = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously)).Task;

    public ValueTask<FileEntry?> StatAsync(VirtualPath path, CancellationToken cancellationToken = default) => inner.StatAsync(path, cancellationToken);

    public ValueTask<ListPage> ListAsync(VirtualPath directory, ListRequest request, CancellationToken cancellationToken = default) =>
        inner.ListAsync(directory, request, cancellationToken);

    public ValueTask<Stream> OpenReadAsync(VirtualPath path, ByteRange range = default, CancellationToken cancellationToken = default) =>
        inner.OpenReadAsync(path, range, cancellationToken);

    public async ValueTask<IFileUpload> BeginWriteAsync(VirtualPath path, FileWriteOptions options, CancellationToken cancellationToken = default) =>
        new Upload(this, (IResumableUpload)await inner.BeginWriteAsync(path, options, cancellationToken));

    public ValueTask CreateDirectoryAsync(VirtualPath path, CancellationToken cancellationToken = default) => inner.CreateDirectoryAsync(path, cancellationToken);

    public ValueTask DeleteFileAsync(VirtualPath path, CancellationToken cancellationToken = default) => inner.DeleteFileAsync(path, cancellationToken);

    public ValueTask DeleteDirectoryAsync(VirtualPath path, CancellationToken cancellationToken = default) => inner.DeleteDirectoryAsync(path, cancellationToken);

    public ValueTask CopyFileAsync(VirtualPath source, VirtualPath destination, bool overwrite, CancellationToken cancellationToken = default) =>
        inner.CopyFileAsync(source, destination, overwrite, cancellationToken);

    public ValueTask MoveAsync(VirtualPath source, VirtualPath destination, bool overwrite, CancellationToken cancellationToken = default) =>
        inner.MoveAsync(source, destination, overwrite, cancellationToken);

    public ValueTask<long?> GetSuspendedLengthAsync(VirtualPath path, string owner, CancellationToken cancellationToken = default) =>
        inner.GetSuspendedLengthAsync(path, owner, cancellationToken);

    public ValueTask<IResumableUpload?> ResumeWriteAsync(VirtualPath path, string owner, CancellationToken cancellationToken = default) =>
        inner.ResumeWriteAsync(path, owner, cancellationToken);

    public ValueTask DiscardSuspendedAsync(VirtualPath path, string owner, CancellationToken cancellationToken = default) =>
        inner.DiscardSuspendedAsync(path, owner, cancellationToken);

    private sealed class Upload(StallingStore store, IResumableUpload inner) : IResumableUpload
    {
        public long Length => inner.Length;

        public async ValueTask WriteAsync(ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default)
        {
            if (Interlocked.Exchange(ref store._stall, null) is { } stall)
            {
                stall.SetResult();
                await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
            }

            await inner.WriteAsync(data, cancellationToken);
        }

        public ValueTask<Stream> OpenStagedAsync(CancellationToken cancellationToken = default) => inner.OpenStagedAsync(cancellationToken);

        public ValueTask<FileEntry> CommitAsync(CancellationToken cancellationToken = default) => inner.CommitAsync(cancellationToken);

        public ValueTask AbortAsync(CancellationToken cancellationToken = default) => inner.AbortAsync(cancellationToken);

        public ValueTask SuspendAsync(string owner, CancellationToken cancellationToken = default) => inner.SuspendAsync(owner, cancellationToken);

        public ValueTask DisposeAsync() => inner.DisposeAsync();
    }
}
