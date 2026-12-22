using System.IO.Pipelines;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Clients;
using RecursiveAI.OneFileTransfer.Sftp;
using RecursiveAI.OneFileTransfer.Stores;

namespace OneFileTransfer.Tests;

/// <summary>A server that answers as a test tells it to, to show what the client does with anything a server can say.</summary>
internal sealed class ScriptedSftp : IAsyncDisposable
{
    private readonly Pipe _up = new();
    private readonly Pipe _down = new();
    private Task _serving = Task.CompletedTask;
    private Stream _output = Stream.Null;

    public SftpClient Client { get; private set; } = null!;

    /// <param name="answer">Called for each request in turn. Returning false hangs up.</param>
    public static async Task<ScriptedSftp> StartAsync(Func<ScriptedSftp, PacketType, uint, PacketReader, Task<bool>> answer, SftpClientSettings? settings = null)
    {
        var server = new ScriptedSftp();
        server._output = server._down.Writer.AsStream();
        server._serving = server.ServeAsync(server._up.Reader.AsStream(), answer);
        server.Client = await SftpClient.ConnectAsync(server._down.Reader.AsStream(), server._up.Writer.AsStream(), settings);
        return server;
    }

    public async Task SendAsync(PacketWriter packet)
    {
        await _output.WriteAsync(packet.Finish());
        await _output.FlushAsync();
    }

    public Task StatusAsync(uint id, StatusCode code) =>
        SendAsync(new PacketWriter(PacketType.Status).UInt32(id).UInt32((uint)code).String("said").String(""));

    public Task HandleAsync(uint id) => SendAsync(new PacketWriter(PacketType.Handle).UInt32(id).String("h"));

    public Task DataAsync(uint id, int length) => SendAsync(new PacketWriter(PacketType.Data).UInt32(id).Bytes(new byte[length]));

    // Flags 1 is a size, 4 a mode (draft-02 section 5).
    public Task AttributesAsync(uint id, long size, uint mode = 0x81A4) =>
        SendAsync(new PacketWriter(PacketType.Attrs).UInt32(id).UInt32(5).UInt64((ulong)size).UInt32(mode));

    public Task NamesAsync(uint id, params string[] names)
    {
        PacketWriter packet = new PacketWriter(PacketType.Name).UInt32(id).UInt32((uint)names.Length);
        foreach (string name in names)
        {
            packet.String(name).String("").UInt32(4).UInt32(0x81A4);
        }

        return SendAsync(packet);
    }

    public async ValueTask DisposeAsync()
    {
        await Client.DisposeAsync();
        await _serving.WaitAsync(TimeSpan.FromSeconds(10));
    }

    private async Task ServeAsync(Stream input, Func<ScriptedSftp, PacketType, uint, PacketReader, Task<bool>> answer)
    {
        byte[] header = new byte[4];
        while (true)
        {
            (byte[]? buffer, int length) = await PacketStream.ReadAsync(input, header, 1 << 20, default);
            if (buffer is null)
            {
                break;
            }

            var reader = new PacketReader(buffer.AsSpan(0, length).ToArray());
            var type = (PacketType)reader.Byte();
            if (type == PacketType.Init)
            {
                await SendAsync(new PacketWriter(PacketType.Version).UInt32(3));
            }
            else if (!await answer(this, type, reader.UInt32(), reader))
            {
                break;
            }
        }

        await _output.DisposeAsync();
    }
}

/// <summary>The SFTP client's handling of storage targets, hostile names, failures and resume.</summary>
public sealed class SftpClientTests : IDisposable
{
    private readonly string _directory = Directory.CreateTempSubdirectory("sftp-client-").FullName;

    public void Dispose() => Directory.Delete(_directory, recursive: true);

    private StorageLocation Target(string kind) =>
        (kind == "local" ? Storage.Local(Path.Join(_directory, "store")) : Storage.Memory()).Resolve("alice");

    private static async Task<List<FileEntry>> FilesAsync(StorageLocation location) =>
        await location.Store.StatAsync(location.Root) is null
            ? []
            : [.. (await location.Store.ListAsync(location.Root, new ListRequest())).Entries];

    // A file of the given size of which only the first block is ever sent.
    private static Func<ScriptedSftp, PacketType, uint, PacketReader, Task<bool>> FirstBlockThen(StatusCode? after) =>
        async (server, type, id, body) =>
        {
            switch (type)
            {
                case PacketType.Open:
                    await server.HandleAsync(id);
                    return true;
                case PacketType.FStat:
                    await server.AttributesAsync(id, 200_000);
                    return true;
                case PacketType.Read:
                    body.Bytes();
                    if (body.UInt64() == 0)
                    {
                        await server.DataAsync(id, (int)body.UInt32());
                        return true;
                    }

                    if (after is not { } status)
                    {
                        return false;
                    }

                    await server.StatusAsync(id, status);
                    return true;
                default:
                    await server.StatusAsync(id, StatusCode.Ok);
                    return true;
            }
        };

    [Theory]
    [InlineData("memory", null)]
    [InlineData("local", null)]
    [InlineData("memory", (int)StatusCode.Eof)]
    [InlineData("local", (int)StatusCode.Eof)]
    [InlineData("local", (int)StatusCode.Failure)]
    public async Task ADownloadBrokenMidwayLeavesNothing(string kind, int? after)
    {
        StorageLocation target = Target(kind);
        await using ScriptedSftp server = await ScriptedSftp.StartAsync(FirstBlockThen((StatusCode?)after));
        Exception? failure = await Record.ExceptionAsync(() => server.Client.DownloadAsync("f", target));
        Assert.IsType(after == (int)StatusCode.Failure ? typeof(RemoteStorageException) : typeof(TransferProtocolException), failure);
        Assert.Empty(await FilesAsync(target));
        Assert.Equal(after is not null, server.Client.IsConnected);
    }

    [Fact]
    public async Task ADownloadBrokenMidwayLeavesNoLocalFile()
    {
        string local = Path.Join(_directory, "out");
        await using ScriptedSftp server = await ScriptedSftp.StartAsync(FirstBlockThen(null));
        await Assert.ThrowsAsync<TransferProtocolException>(() => server.Client.DownloadAsync("f", local));
        Assert.Empty(Directory.GetFileSystemEntries(_directory));
    }

    [Fact]
    public async Task ABrokenDownloadIntoStorageCanBeResumed()
    {
        StorageLocation target = Target("local");
        await using (ScriptedSftp server = await ScriptedSftp.StartAsync(FirstBlockThen(null)))
        {
            await Assert.ThrowsAsync<TransferProtocolException>(() => server.Client.ResumeDownloadAsync("f", target));
        }

        Assert.Empty(await FilesAsync(target));
        await using SftpPair pair = await SftpPair.StartAsync(new Rig());
        await pair.Client.UploadAsync(new MemoryStream(new byte[200_000]), "f");
        TransferResult resumed = await pair.Client.ResumeDownloadAsync("f", target);
        Assert.Equal((32_768L, 200_000L), (resumed.StartOffset, resumed.Stored!.Length));
    }

    [Theory]
    [InlineData("../x", true)]
    [InlineData("/etc/passwd", true)]
    [InlineData("a/b", true)]
    [InlineData("line\nfeed", true)]
    [InlineData("..\\x", false)]
    [InlineData("C:x", false)]
    [InlineData("NUL", false)]
    public async Task AHostileListedNameIsNeverWritten(string name, bool refusedByListing)
    {
        StorageLocation target = Target("local");
        string local = Path.Join(_directory, "down", "here");
        bool listed = false;
        int opened = 0;
        await using ScriptedSftp server = await ScriptedSftp.StartAsync(async (s, type, id, _) =>
        {
            switch (type)
            {
                case PacketType.OpenDir:
                    listed = false;
                    await s.HandleAsync(id);
                    break;
                case PacketType.ReadDir when !listed:
                    listed = true;
                    await s.NamesAsync(id, ".", "..", "fine", name);
                    break;
                case PacketType.ReadDir:
                    await s.StatusAsync(id, StatusCode.Eof);
                    break;
                case PacketType.Open:
                    opened++;
                    await s.StatusAsync(id, StatusCode.Failure);
                    break;
                default:
                    await s.StatusAsync(id, StatusCode.Ok);
                    break;
            }

            return true;
        });
        if (refusedByListing)
        {
            await Assert.ThrowsAsync<PermissionDeniedException>(() => server.Client.ListAsync("d"));
        }
        else
        {
            Assert.Equal(["fine", name], (await server.Client.ListAsync("d")).Select(e => e.Name));
        }

        await Assert.ThrowsAsync<PermissionDeniedException>(() => server.Client.DownloadDirectoryAsync("d", target));
        await Assert.ThrowsAsync<PermissionDeniedException>(() => server.Client.DownloadDirectoryAsync("d", local));
        Assert.Equal(0, opened);
        Assert.Empty(await FilesAsync(target));
        Assert.False(Directory.Exists(local));
    }

    [Theory]
    [InlineData("d/..", null)]
    [InlineData("d/..\\x", null)]
    [InlineData("/", null)]
    [InlineData("f", "../x")]
    [InlineData("f", "/etc/passwd")]
    public async Task ANameThatWouldLeaveTheTargetIsRefusedBeforeAnythingIsSent(string remotePath, string? targetPath)
    {
        StorageLocation target = Target("local");
        await using ScriptedSftp server = await ScriptedSftp.StartAsync((_, _, _, _) => Task.FromResult(false));
        await Assert.ThrowsAsync<PermissionDeniedException>(() => server.Client.DownloadAsync(remotePath, target, targetPath));
        await Assert.ThrowsAsync<PermissionDeniedException>(() => server.Client.DeleteFileAsync("a\0b"));
        Assert.True(server.Client.IsConnected);
    }

    [Theory]
    [InlineData((int)StatusCode.NoSuchFile, typeof(PathNotFoundException))]
    [InlineData((int)StatusCode.PermissionDenied, typeof(PermissionDeniedException))]
    [InlineData((int)StatusCode.FileAlreadyExists, typeof(PathConflictException))]
    [InlineData((int)StatusCode.QuotaExceeded, typeof(QuotaExceededException))]
    [InlineData((int)StatusCode.ConnectionLost, typeof(TransferProtocolException))]
    [InlineData((int)StatusCode.Failure, typeof(RemoteStorageException))]
    public async Task AStatusBecomesATypedError(int status, Type expected)
    {
        await using ScriptedSftp server = await ScriptedSftp.StartAsync(async (s, _, id, _) =>
        {
            await s.StatusAsync(id, (StatusCode)status);
            return true;
        });
        var failure = (FileTransferException?)await Record.ExceptionAsync(() => server.Client.DownloadAsync("f", new MemoryStream()));
        Assert.IsType(expected, failure);
        Assert.Equal(status, failure!.ReplyCode);
    }

    [Fact]
    public async Task ALostConnectionIsAProtocolError()
    {
        await using ScriptedSftp server = await ScriptedSftp.StartAsync((_, _, _, _) => Task.FromResult(false));
        await Assert.ThrowsAsync<TransferProtocolException>(() => server.Client.DeleteFileAsync("f"));
        Assert.False(server.Client.IsConnected);
        await Assert.ThrowsAsync<TransferProtocolException>(() => server.Client.ListAsync());
    }

    [Fact]
    public async Task AListingThatOnlyRepeatsDotsEnds()
    {
        await using ScriptedSftp server = await ScriptedSftp.StartAsync(
            async (s, type, id, _) =>
            {
                await (type switch
                {
                    PacketType.OpenDir => s.HandleAsync(id),
                    PacketType.ReadDir => s.NamesAsync(id, ".", ".."),
                    _ => s.StatusAsync(id, StatusCode.Ok),
                });
                return true;
            },
            new SftpClientSettings { MaxListingEntries = 10 });
        await Assert.ThrowsAsync<LimitExceededException>(() => server.Client.ListAsync());
    }

    [Fact]
    public async Task AFileOverTheLimitIsNotStored()
    {
        StorageLocation target = Target("memory");
        await using ScriptedSftp server = await ScriptedSftp.StartAsync(FirstBlockThen(StatusCode.Eof), new SftpClientSettings { MaxFileBytes = 1000 });
        await Assert.ThrowsAsync<LimitExceededException>(() => server.Client.DownloadAsync("f", target));
        Assert.Empty(await FilesAsync(target));
    }

    // Nothing is answered until a whole window has arrived, which a client waiting for each reply would never send.
    [Fact]
    public async Task ReadsAndWritesArePipelined()
    {
        const int Window = 4;
        List<(uint Id, long Offset, int Length)> held = [];
        int writes = 0;
        List<uint> unanswered = [];
        await using ScriptedSftp server = await ScriptedSftp.StartAsync(
            async (s, type, id, body) =>
            {
                switch (type)
                {
                    case PacketType.Open:
                        await s.HandleAsync(id);
                        break;
                    case PacketType.FStat:
                        await s.AttributesAsync(id, Window * 1000);
                        break;
                    case PacketType.Read:
                        body.Bytes();
                        held.Add((id, (long)body.UInt64(), (int)body.UInt32()));
                        if (held.Count == Window)
                        {
                            foreach ((uint read, long offset, int length) in held)
                            {
                                await (offset < Window * 1000 ? s.DataAsync(read, length) : s.StatusAsync(read, StatusCode.Eof));
                            }
                        }
                        else if (held.Count > Window)
                        {
                            await s.StatusAsync(id, StatusCode.Eof);
                        }

                        break;
                    case PacketType.Write:
                        unanswered.Add(id);
                        if (++writes == Window)
                        {
                            foreach (uint write in unanswered)
                            {
                                await s.StatusAsync(write, StatusCode.Ok);
                            }
                        }

                        break;
                    default:
                        await s.StatusAsync(id, StatusCode.Ok);
                        break;
                }

                return true;
            },
            new SftpClientSettings { MaxPendingRequests = Window, BlockBytes = 1000 });
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var back = new MemoryStream();
        Assert.Equal(Window * 1000, (await server.Client.DownloadAsync("f", back, limit.Token)).BytesTransferred);
        Assert.Equal(Window * 1000, (await server.Client.UploadAsync(new MemoryStream(new byte[Window * 1000]), "f", limit.Token)).BytesTransferred);
    }

    [Fact]
    public async Task StorageTargetsWorkBothWays()
    {
        var rig = new Rig();
        Storage mine = Storage.Local(Path.Join(_directory, "mine"));
        await using SftpPair pair = await SftpPair.StartAsync(rig, client: new SftpClientSettings { UserName = "alice" });
        await pair.Client.UploadAsync(new MemoryStream([1, 2, 3]), "a");
        TransferResult pulled = await pair.Client.DownloadAsync("a", mine, "in/a");
        Assert.Equal((3L, "/alice/in/a"), (pulled.Stored!.Length, pulled.Stored.Path.Value));
        Assert.Equal(3, (await pair.Client.UploadAsync(mine, "in/a", "b")).BytesTransferred);

        await pair.Client.CreateDirectoryAsync("tree");
        await pair.Client.CreateDirectoryAsync("tree/sub");
        await pair.Client.UploadAsync(new MemoryStream([4]), "tree/sub/c");
        var down = new DirectoryTransferResult(1, 1, 1, 0);
        Assert.Equal(down, await pair.Client.DownloadDirectoryAsync("tree", mine, "copy"));
        Assert.Equal(down, await pair.Client.UploadDirectoryAsync(mine, "copy", "again"));
        Assert.Equal(1, (await pair.Client.GetEntryAsync("again/sub/c"))!.Length);
    }

    [Fact]
    public async Task StorageWithoutALocationNeedsAUserName()
    {
        await using SftpPair pair = await SftpPair.StartAsync(new Rig());
        await Assert.ThrowsAsync<InvalidOperationException>(() => pair.Client.DownloadAsync("a", Storage.Memory()));
    }

    [Fact]
    public async Task AMissingSourceTruncatesNothing()
    {
        await using SftpPair pair = await SftpPair.StartAsync(new Rig());
        await pair.Client.UploadAsync(new MemoryStream([1, 2, 3]), "a");
        await Assert.ThrowsAsync<PathNotFoundException>(() => pair.Client.UploadAsync(Target("memory"), "none", "a"));
        await Assert.ThrowsAsync<PathNotFoundException>(() => pair.Client.UploadAsync(Path.Join(_directory, "none"), "a"));
        Assert.Equal(3, (await pair.Client.GetEntryAsync("a"))!.Length);
    }

    [Fact]
    public async Task ResumingOverALongerCopyStartsAgain()
    {
        await using SftpPair pair = await SftpPair.StartAsync(new Rig());
        await pair.Client.UploadAsync(new MemoryStream(new byte[100]), "a");
        TransferResult up = await pair.Client.ResumeUploadAsync(new MemoryStream([1, 2, 3]), "a");
        Assert.Equal((0L, 3L), (up.StartOffset, up.BytesTransferred));

        string local = Path.Join(_directory, "a");
        await File.WriteAllBytesAsync(local + ".partial", new byte[100]);
        TransferResult down = await pair.Client.ResumeDownloadAsync("a", local);
        Assert.Equal((0L, 3L), (down.StartOffset, down.BytesTransferred));
        Assert.Equal([1, 2, 3], await File.ReadAllBytesAsync(local));
    }

    [Fact]
    public async Task AnUnseekableSourceShorterThanTheServersFileIsRefused()
    {
        await using SftpPair pair = await SftpPair.StartAsync(new Rig());
        await pair.Client.UploadAsync(new MemoryStream(new byte[100]), "a");
        var source = new AsyncOnlyStream(new MemoryStream(new byte[10]));
        await Assert.ThrowsAsync<PathConflictException>(() => pair.Client.ResumeUploadAsync(source, "a"));
        Assert.Equal(100, (await pair.Client.GetEntryAsync("a"))!.Length);
    }
}
