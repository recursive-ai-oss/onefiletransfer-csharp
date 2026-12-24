using System.Diagnostics;
using System.IO.Pipelines;
using System.Security.Cryptography;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Auditing;
using RecursiveAI.OneFileTransfer.Clients;
using RecursiveAI.OneFileTransfer.Sessions;
using RecursiveAI.OneFileTransfer.Sftp;
using RecursiveAI.OneFileTransfer.Stores;

namespace OneFileTransfer.Tests;

/// <summary>The SFTP server and client talking to each other over pipes.</summary>
internal sealed class SftpPair : IAsyncDisposable
{
    private readonly Stream _toServer;
    private readonly Stream _toClient;

    private SftpPair(TransferSession session, Task serving, SftpClient client, Stream toServer, Stream toClient)
    {
        Session = session;
        Serving = serving;
        Client = client;
        _toServer = toServer;
        _toClient = toClient;
    }

    public TransferSession Session { get; }

    public Task Serving { get; }

    public SftpClient Client { get; }

    public static async Task<SftpPair> StartAsync(Rig rig, SftpServerSettings? server = null, SftpClientSettings? client = null)
    {
        TransferSession session = await rig.LoginAsync();
        var up = new Pipe();
        var down = new Pipe();
        // Neither side may make a synchronous stream call: some transports refuse them.
        Stream toServer = new AsyncOnlyStream(up.Writer.AsStream());
        Stream toClient = new AsyncOnlyStream(down.Writer.AsStream());
        Task serving = SftpServerChannel.ServeAsync(session, new AsyncOnlyStream(up.Reader.AsStream()), toClient, server);
        SftpClient connected = await SftpClient.ConnectAsync(new AsyncOnlyStream(down.Reader.AsStream()), toServer, client);
        return new SftpPair(session, serving, connected, toServer, toClient);
    }

    public async ValueTask DisposeAsync()
    {
        await Client.DisposeAsync();
        await _toServer.DisposeAsync();
        await Serving;
        await _toClient.DisposeAsync();
        await Session.DisposeAsync();
    }
}

internal sealed class AsyncOnlyStream(Stream inner) : Stream
{
    public override bool CanRead => inner.CanRead;

    public override bool CanSeek => false;

    public override bool CanWrite => inner.CanWrite;

    public override long Length => throw new NotSupportedException();

    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) => inner.ReadAsync(buffer, cancellationToken);

    public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) => inner.WriteAsync(buffer, cancellationToken);

    public override Task FlushAsync(CancellationToken cancellationToken) => inner.FlushAsync(cancellationToken);

    public override async ValueTask DisposeAsync()
    {
        await inner.DisposeAsync();
        await base.DisposeAsync();
    }

    public override int Read(byte[] buffer, int offset, int count) => throw new InvalidOperationException("Synchronous read.");

    public override void Write(byte[] buffer, int offset, int count) => throw new InvalidOperationException("Synchronous write.");

    public override void Flush() => throw new InvalidOperationException("Synchronous flush.");

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();
}

/// <summary>A client that sends exactly the packets a test writes.</summary>
internal sealed class RawSftp : IAsyncDisposable
{
    private readonly Stream _toServer;
    private readonly Stream _fromServer;
    private uint _id;

    private RawSftp(TransferSession session, Task serving, Stream toServer, Stream fromServer)
    {
        Session = session;
        Serving = serving;
        _toServer = toServer;
        _fromServer = fromServer;
    }

    public TransferSession Session { get; }

    public Task Serving { get; }

    public static async Task<RawSftp> StartAsync(Rig rig, uint version = 3, SftpServerSettings? settings = null, bool init = true, CancellationToken lost = default)
    {
        TransferSession session = await rig.LoginAsync();
        var up = new Pipe();
        var down = new Pipe();
        Stream output = down.Writer.AsStream();
        Task serving = Serve(session, up.Reader.AsStream(), output, settings, lost);
        var raw = new RawSftp(session, serving, up.Writer.AsStream(), down.Reader.AsStream());
        if (init)
        {
            await raw.SendRawAsync(new PacketWriter(PacketType.Init).UInt32(version).Finish());
            await raw.ReceiveAsync();
        }

        return raw;

        static async Task Serve(TransferSession session, Stream input, Stream output, SftpServerSettings? settings, CancellationToken lost)
        {
            try
            {
                await SftpServerChannel.ServeAsync(session, input, output, settings, lost);
            }
            finally
            {
                await output.DisposeAsync();
            }
        }
    }

    public async Task SendRawAsync(ReadOnlyMemory<byte> bytes)
    {
        await _toServer.WriteAsync(bytes);
        await _toServer.FlushAsync();
    }

    public async Task<uint> SendAsync(PacketType type, Action<PacketWriter> body)
    {
        uint id = ++_id;
        PacketWriter packet = new PacketWriter(type).UInt32(id);
        body(packet);
        await SendRawAsync(packet.Finish());
        return id;
    }

    public async Task<(PacketType Type, uint Id, PacketReader Body)> ReceiveAsync()
    {
        (byte[]? buffer, int length) = await PacketStream.ReadAsync(_fromServer, new byte[4], 1 << 20, default);
        Assert.NotNull(buffer);
        var reader = new PacketReader(buffer.AsSpan(0, length).ToArray());
        var type = (PacketType)reader.Byte();
        return (type, reader.UInt32(), reader);
    }

    public async Task<(PacketType Type, PacketReader Body)> CallAsync(PacketType type, Action<PacketWriter> body)
    {
        uint id = await SendAsync(type, body);
        (PacketType reply, uint answered, PacketReader reader) = await ReceiveAsync();
        Assert.Equal(id, answered);
        return (reply, reader);
    }

    public async Task<StatusCode> StatusAsync(PacketType type, Action<PacketWriter> body)
    {
        (PacketType reply, PacketReader reader) = await CallAsync(type, body);
        Assert.Equal(PacketType.Status, reply);
        return (StatusCode)reader.UInt32();
    }

    public async Task<byte[]> OpenAsync(string path, OpenFlags flags)
    {
        (PacketType reply, PacketReader reader) = await CallAsync(PacketType.Open, p => p.String(path).UInt32((uint)flags).UInt32(0));
        Assert.Equal(PacketType.Handle, reply);
        return reader.Bytes().ToArray();
    }

    public Task<StatusCode> WriteAsync(byte[] handle, long offset, string text) =>
        StatusAsync(PacketType.Write, p => p.Bytes(handle).UInt64((ulong)offset).Bytes(Encoding.UTF8.GetBytes(text)));

    public Task<StatusCode> CloseAsync(byte[] handle) => StatusAsync(PacketType.Close, p => p.Bytes(handle));

    /// <summary>Ends the input, as a client that closes its channel does, and waits for the server to finish.</summary>
    public async Task EndAsync()
    {
        await _toServer.DisposeAsync();
        await Serving;
    }

    public async ValueTask DisposeAsync()
    {
        await _toServer.DisposeAsync();
        try
        {
            await Serving;
        }
        catch (Exception e) when (e is TransferProtocolException or OperationCanceledException)
        {
        }

        await _fromServer.DisposeAsync();
        await Session.DisposeAsync();
    }
}

public sealed class SftpTests
{
    private const OpenFlags Put = OpenFlags.Write | OpenFlags.Create | OpenFlags.Truncate;

    // The user's root is the store's root, so that seeded files are the user's.
    private static Rig Rooted(Rig rig)
    {
        rig.UseStorage(Storage.Custom(rig.Store, ""));
        return rig;
    }

    private static MemoryStream Text(string text) => new(Encoding.UTF8.GetBytes(text));

    private static async Task<string> GetAsync(SftpClient client, string path)
    {
        var content = new MemoryStream();
        await client.DownloadAsync(path, content);
        return Encoding.UTF8.GetString(content.ToArray());
    }

    [Fact]
    public async Task ClientAndServerCoverTheOrdinaryOperations()
    {
        var rig = Rooted(new Rig());
        await using SftpPair pair = await SftpPair.StartAsync(rig);
        SftpClient client = pair.Client;

        Assert.Equal("/", await client.ResolvePathAsync());
        await client.CreateDirectoryAsync("/docs");
        Assert.Equal(5, (await client.UploadAsync(Text("hello"), "docs/a.txt")).BytesTransferred);
        Assert.Equal("hello", await GetAsync(client, "/docs/a.txt"));
        await client.SetPermissionsAsync("docs/a.txt", 0x180);
        await client.SetLastModifiedAsync("docs/a.txt", new DateTimeOffset(2001, 2, 3, 4, 5, 6, TimeSpan.Zero));
        RemoteEntry entry = Assert.Single(await client.ListAsync("docs"));
        Assert.Equal(("a.txt", "docs/a.txt", 5L, 2001), (entry.Name, entry.Path, entry.Length, entry.LastModified!.Value.Year));

        await client.UploadAsync(Text("other"), "docs/b.txt");
        await Assert.ThrowsAsync<PathConflictException>(() => client.RenameAsync("docs/a.txt", "docs/b.txt"));
        await client.RenameAsync("docs/a.txt", "docs/b.txt", overwrite: true);
        Assert.Equal("hello", await GetAsync(client, "docs/b.txt"));
        Assert.Null(await client.GetEntryAsync("docs/a.txt"));
        await Assert.ThrowsAsync<PathConflictException>(() => client.DeleteDirectoryAsync("docs"));
        await client.DeleteFileAsync("docs/b.txt");
        await client.DeleteDirectoryAsync("docs");
        Assert.Empty(await client.ListAsync());
        Assert.Equal(["upload /docs/a.txt", "upload /docs/b.txt"], rig.EventsOf("upload"));
        Assert.Single(rig.EventsOf("download"), e => e == "download /docs/a.txt 5");
    }

    [Fact]
    public async Task SeveralChannelsServeAtOnce()
    {
        var rig = Rooted(new Rig());
        await using SftpPair first = await SftpPair.StartAsync(rig);
        await using SftpPair second = await SftpPair.StartAsync(rig);
        byte[] content = RandomNumberGenerator.GetBytes(500_000);
        await Task.WhenAll(first.Client.UploadAsync(new MemoryStream(content), "a"), second.Client.UploadAsync(new MemoryStream(content), "b"));
        Assert.Equal(["a", "b"], (await first.Client.ListAsync()).Select(e => e.Name));
    }

    [Fact]
    public async Task PipelinedTransfersAndResumeRoundTrip()
    {
        var rig = Rooted(new Rig());
        await using SftpPair pair = await SftpPair.StartAsync(rig, client: new SftpClientSettings { BlockBytes = 1000, MaxPendingRequests = 16 });
        byte[] content = RandomNumberGenerator.GetBytes(300_123);
        await pair.Client.UploadAsync(new MemoryStream(content), "big");
        var back = new MemoryStream();
        Assert.Equal(content.Length, (await pair.Client.DownloadAsync("big", back)).BytesTransferred);
        Assert.Equal(content, back.ToArray());

        var half = new MemoryStream();
        half.Write(content, 0, 1234);
        // A copy this small that the client did not record is fetched again.
        Assert.Equal(content.Length, (await pair.Client.ResumeDownloadAsync("big", half)).BytesTransferred);
        Assert.Equal(content, half.ToArray());

        await pair.Client.UploadAsync(new MemoryStream(content, 0, 70_000), "part");
        Assert.Equal(content.Length - 70_000, (await pair.Client.ResumeUploadAsync(new MemoryStream(content), "part")).BytesTransferred);
        var resumed = new MemoryStream();
        await pair.Client.DownloadAsync("part", resumed);
        Assert.Equal(content, resumed.ToArray());
    }

    [Fact]
    public async Task WritesThatArriveOutOfOrderAreReassembled()
    {
        var rig = Rooted(new Rig());
        await using RawSftp sftp = await RawSftp.StartAsync(rig);
        byte[] handle = await sftp.OpenAsync("f", Put);
        foreach ((long offset, string text) in new[] { (6L, "gh"), (2L, "cd"), (0L, "ab"), (4L, "ef") })
        {
            Assert.Equal(StatusCode.Ok, await sftp.WriteAsync(handle, offset, text));
        }

        Assert.Equal(StatusCode.Ok, await sftp.CloseAsync(handle));
        Assert.Equal("abcdefgh", await rig.ReadAsync("f"));
    }

    [Theory]
    [InlineData(100_000_000L, (int)StatusCode.OpUnsupported)] // far beyond the window
    [InlineData(1L, (int)StatusCode.OpUnsupported)] // goes back
    public async Task AWriteThatCannotBePlacedFailsTheUploadAndKeepsTheOldFile(long offset, int expected)
    {
        var rig = Rooted(new Rig());
        await rig.SeedAsync("f", "old content");
        await using RawSftp sftp = await RawSftp.StartAsync(rig);
        byte[] handle = await sftp.OpenAsync("f", Put);
        Assert.Equal(StatusCode.Ok, await sftp.WriteAsync(handle, 0, "new"));
        Assert.Equal((StatusCode)expected, await sftp.WriteAsync(handle, offset, "x"));
        Assert.Equal((StatusCode)expected, await sftp.WriteAsync(handle, 3, "y"));
        Assert.Equal((StatusCode)expected, await sftp.CloseAsync(handle));
        Assert.Equal("old content", await rig.ReadAsync("f"));
        Assert.Empty(rig.EventsOf("upload"));
    }

    [Fact]
    public async Task AGapAtCloseAndAPartialChangeAreRefused()
    {
        var rig = Rooted(new Rig());
        await rig.SeedAsync("f", "0123456789");
        await using RawSftp sftp = await RawSftp.StartAsync(rig);
        byte[] gap = await sftp.OpenAsync("g", Put);
        Assert.Equal(StatusCode.Ok, await sftp.WriteAsync(gap, 5, "late"));
        Assert.Equal(StatusCode.BadMessage, await sftp.CloseAsync(gap));

        byte[] middle = await sftp.OpenAsync("f", OpenFlags.Write);
        Assert.Equal(StatusCode.Ok, await sftp.WriteAsync(middle, 2, "XX"));
        Assert.Equal(StatusCode.OpUnsupported, await sftp.CloseAsync(middle));
        Assert.Equal("0123456789", await rig.ReadAsync("f"));
        Assert.False(await rig.ExistsAsync("g"));

        // Carrying on from a point before the end, past the old length, is a resume.
        byte[] tail = await sftp.OpenAsync("f", OpenFlags.Write);
        Assert.Equal(StatusCode.Ok, await sftp.WriteAsync(tail, 8, "89abc"));
        Assert.Equal(StatusCode.Ok, await sftp.CloseAsync(tail));
        Assert.Equal("0123456789abc", await rig.ReadAsync("f"));

        byte[] append = await sftp.OpenAsync("f", OpenFlags.Write | OpenFlags.Append);
        Assert.Equal(StatusCode.Ok, await sftp.WriteAsync(append, 0, "!"));
        Assert.Equal(StatusCode.Ok, await sftp.CloseAsync(append));
        Assert.Equal("0123456789abc!", await rig.ReadAsync("f"));
    }

    [Fact]
    public async Task AnUploadCutOffIsKeptForResumeAndRaisesNothingUntilItCompletes()
    {
        var rig = Rooted(new Rig());
        await using (RawSftp sftp = await RawSftp.StartAsync(rig))
        {
            byte[] handle = await sftp.OpenAsync("f", Put);
            Assert.Equal(StatusCode.Ok, await sftp.WriteAsync(handle, 0, "first "));
            await sftp.EndAsync();
        }

        Assert.False(await rig.ExistsAsync("f"));
        Assert.Empty(rig.EventsOf("upload"));
        await using SftpPair pair = await SftpPair.StartAsync(rig);
        Assert.Equal(6, (await pair.Client.GetEntryAsync("f"))!.Length);
        Assert.Empty(await pair.Client.ListAsync());
        Assert.Equal(4, (await pair.Client.ResumeUploadAsync(Text("first half"), "f")).BytesTransferred);
        Assert.Equal("first half", await rig.ReadAsync("f"));
        Assert.Equal(["upload /f"], rig.EventsOf("upload"));
    }

    [Fact]
    public async Task ResumeOfAnUploadThatOnlyMissedItsCloseCommitsIt()
    {
        var rig = Rooted(new Rig());
        await using (RawSftp sftp = await RawSftp.StartAsync(rig))
        {
            byte[] handle = await sftp.OpenAsync("f", Put);
            await sftp.WriteAsync(handle, 0, "all of it");
        }

        await using SftpPair pair = await SftpPair.StartAsync(rig);
        Assert.Equal(0, (await pair.Client.ResumeUploadAsync(Text("all of it"), "f")).BytesTransferred);
        Assert.Equal("all of it", await rig.ReadAsync("f"));
    }

    [Fact]
    public async Task ClosingAResumedUploadWithoutWritingDoesNotClaimSuccess()
    {
        var rig = Rooted(new Rig());
        await using (RawSftp sftp = await RawSftp.StartAsync(rig))
        {
            await sftp.WriteAsync(await sftp.OpenAsync("f", Put), 0, "half");
        }

        await using RawSftp again = await RawSftp.StartAsync(rig);
        Assert.Equal(StatusCode.BadMessage, await again.CloseAsync(await again.OpenAsync("f", OpenFlags.Write | OpenFlags.Create)));
        Assert.False(await rig.ExistsAsync("f"));
        Assert.Equal(4, await rig.Store.GetSuspendedLengthAsync(Rig.P("f"), "alice"));
    }

    [Fact]
    public async Task AnOutputThatFailsWithAnyExceptionEndsTheChannel()
    {
        var rig = Rooted(new Rig());
        await using TransferSession session = await rig.LoginAsync();
        var input = new MemoryStream();
        input.Write(new PacketWriter(PacketType.Init).UInt32(3).Finish().Span);
        input.Write(new PacketWriter(PacketType.Stat).UInt32(1).String("/").Finish().Span);
        input.Position = 0;

        // A stream that cannot be written throws NotSupportedException, which no transport is bound to avoid.
        await SftpServerChannel.ServeAsync(session, input, new MemoryStream([], writable: false)).WaitAsync(TimeSpan.FromSeconds(10));
    }

    [Fact]
    public async Task ResumeCanBeTurnedOff()
    {
        var rig = Rooted(new Rig());
        var settings = new SftpServerSettings { ResumeInterruptedUploads = false };
        await using (RawSftp sftp = await RawSftp.StartAsync(rig, settings: settings))
        {
            await sftp.WriteAsync(await sftp.OpenAsync("f", Put), 0, "half");
        }

        Assert.Equal(0, rig.Store.UsedBytes);
    }

    [Theory]
    [InlineData("../x")]
    [InlineData("/..")]
    [InlineData("a/../../x")]
    [InlineData("//host/share")]
    [InlineData("a\\..\\b")]
    [InlineData("C:/x")]
    [InlineData("a\0b")]
    [InlineData("NUL")]
    [InlineData("x:stream")]
    public async Task EveryPathRequestRefusesAnEscape(string path)
    {
        var rig = Rooted(new Rig { Quota = 1000 });
        await rig.SeedAsync("ok", "x");
        await using RawSftp sftp = await RawSftp.StartAsync(rig);
        (PacketType Type, Action<PacketWriter> Body)[] requests =
        [
            (PacketType.Open, p => p.String(path).UInt32((uint)Put).UInt32(0)),
            (PacketType.Open, p => p.String(path).UInt32((uint)OpenFlags.Read).UInt32(0)),
            (PacketType.Stat, p => p.String(path)),
            (PacketType.LStat, p => p.String(path)),
            (PacketType.SetStat, p => p.String(path).UInt32(0)),
            (PacketType.OpenDir, p => p.String(path)),
            (PacketType.Remove, p => p.String(path)),
            (PacketType.MkDir, p => p.String(path).UInt32(0)),
            (PacketType.RmDir, p => p.String(path)),
            (PacketType.RealPath, p => p.String(path)),
            (PacketType.Rename, p => p.String(path).String("y")),
            (PacketType.Rename, p => p.String("ok").String(path)),
            (PacketType.Extended, p => p.String("posix-rename@openssh.com").String(path).String("y")),
            (PacketType.Extended, p => p.String("posix-rename@openssh.com").String("ok").String(path)),
            (PacketType.Extended, p => p.String("lsetstat@openssh.com").String(path).UInt32(0)),
            (PacketType.Extended, p => p.String("statvfs@openssh.com").String(path)),
            (PacketType.Extended, p => p.String("expand-path@openssh.com").String(path)),
        ];
        foreach ((PacketType type, Action<PacketWriter> body) in requests)
        {
            Assert.Equal(StatusCode.PermissionDenied, await sftp.StatusAsync(type, body));
        }

        Assert.Equal("x", await rig.ReadAsync("ok"));
    }

    [Fact]
    public async Task NamesThatAreNotUtf8AreRefused()
    {
        Rig rig = Rooted(new Rig());
        await using RawSftp sftp = await RawSftp.StartAsync(rig);
        Assert.Equal(StatusCode.PermissionDenied, await sftp.StatusAsync(PacketType.Stat, p => p.Bytes([0xC0, 0xAF])));
        Assert.Contains(rig.Audit, e => e is { Action: AuditAction.ResolvePath, Outcome: AuditOutcome.Denied });
    }

    [Theory]
    [InlineData(Permissions.Read)]
    [InlineData(Permissions.Write)]
    [InlineData(Permissions.Delete)]
    [InlineData(Permissions.List)]
    [InlineData(Permissions.CreateDirectory)]
    public async Task EachMissingPermissionIsRefused(Permissions missing)
    {
        var rig = Rooted(new Rig { Permissions = Permissions.All & ~missing });
        await rig.SeedAsync("f", "x");
        await using RawSftp sftp = await RawSftp.StartAsync(rig);
        (PacketType Type, Action<PacketWriter> Body)[] requests = missing switch
        {
            Permissions.Read => [(PacketType.Open, p => p.String("f").UInt32((uint)OpenFlags.Read).UInt32(0))],
            Permissions.Write =>
            [
                (PacketType.Open, p => p.String("g").UInt32((uint)Put).UInt32(0)),
                (PacketType.Open, p => p.String("f").UInt32((uint)OpenFlags.Write).UInt32(0)),
                (PacketType.SetStat, p => p.String("f").UInt32(4).UInt32(0x1FF)),
                (PacketType.Rename, p => p.String("f").String("g")),
            ],
            Permissions.Delete => [(PacketType.Remove, p => p.String("f")), (PacketType.RmDir, p => p.String("d")), (PacketType.Rename, p => p.String("f").String("g"))],
            Permissions.List => [(PacketType.OpenDir, p => p.String("/"))],
            _ => [(PacketType.MkDir, p => p.String("d").UInt32(0))],
        };
        foreach ((PacketType type, Action<PacketWriter> body) in requests)
        {
            Assert.Equal(StatusCode.PermissionDenied, await sftp.StatusAsync(type, body));
        }

        Assert.Equal("x", await rig.ReadAsync("f"));
    }

    [Fact]
    public async Task AWriteOnlyUserCanDropFilesAndSetPermissionsButNotCarryOnAnExistingOne()
    {
        var rig = Rooted(new Rig { Permissions = Permissions.Write });
        await rig.SeedAsync("f", "kept");
        await using RawSftp sftp = await RawSftp.StartAsync(rig);
        byte[] handle = await sftp.OpenAsync("g", Put);
        await sftp.WriteAsync(handle, 0, "drop");
        Assert.Equal(StatusCode.Ok, await sftp.CloseAsync(handle));
        Assert.Equal(StatusCode.Ok, await sftp.StatusAsync(PacketType.SetStat, p => p.String("g").UInt32(4).UInt32(0x1A4)));
        Assert.Equal(StatusCode.PermissionDenied, await sftp.StatusAsync(PacketType.Open, p => p.String("f").UInt32((uint)OpenFlags.Write).UInt32(0)));
        Assert.Equal("kept", await rig.ReadAsync("f"));
    }

    [Theory]
    [InlineData(3u, (int)StatusCode.Failure)]
    [InlineData(6u, (int)StatusCode.QuotaExceeded)]
    public async Task QuotaStopsAnUploadPartWay(uint version, int expected)
    {
        var rig = Rooted(new Rig { Quota = 8 });
        await using RawSftp sftp = await RawSftp.StartAsync(rig, version);
        byte[] handle;
        if (version == 3)
        {
            handle = await sftp.OpenAsync("f", Put);
        }
        else
        {
            (PacketType type, PacketReader reader) = await sftp.CallAsync(PacketType.Open, p => p.String("f").UInt32(2).UInt32(1).UInt32(0).Byte(1));
            Assert.Equal(PacketType.Handle, type);
            handle = reader.Bytes().ToArray();
        }

        Assert.Equal(StatusCode.Ok, await sftp.WriteAsync(handle, 0, "12345"));
        Assert.Equal((StatusCode)expected, await sftp.WriteAsync(handle, 5, "67890"));
        Assert.Equal((StatusCode)expected, await sftp.CloseAsync(handle));
        Assert.False(await rig.ExistsAsync("f"));
        Assert.Equal(0, rig.Store.UsedBytes);
    }

    [Fact]
    public async Task APreCommitRefusalIsReportedAtClose()
    {
        var rig = Rooted(new Rig(preCommit: _ => new ValueTask<bool>(false)));
        await using RawSftp sftp = await RawSftp.StartAsync(rig);
        byte[] handle = await sftp.OpenAsync("f", Put);
        await sftp.WriteAsync(handle, 0, "bad");
        Assert.Equal(StatusCode.PermissionDenied, await sftp.CloseAsync(handle));
        Assert.False(await rig.ExistsAsync("f"));
        Assert.Empty(rig.EventsOf("upload"));
    }

    [Fact]
    public async Task ClosedAndForeignHandlesAreRefused()
    {
        var rig = Rooted(new Rig());
        await using RawSftp first = await RawSftp.StartAsync(rig);
        await using RawSftp second = await RawSftp.StartAsync(rig, 6);
        byte[] handle = await first.OpenAsync("f", Put);
        Assert.Equal(StatusCode.InvalidHandle, await second.WriteAsync(handle, 0, "x"));
        Assert.Equal(StatusCode.InvalidHandle, await second.CloseAsync(handle));
        Assert.Equal(StatusCode.Ok, await first.CloseAsync(handle));
        Assert.Equal(StatusCode.Failure, await first.WriteAsync(handle, 0, "x"));
        Assert.Equal(StatusCode.Failure, await first.CloseAsync(handle));
    }

    [Fact]
    public async Task ACloseSentJustBeforeTheInputEndsStillCommits()
    {
        var rig = Rooted(new Rig());
        await using RawSftp sftp = await RawSftp.StartAsync(rig);
        byte[] handle = await sftp.OpenAsync("f", Put);
        await sftp.SendAsync(PacketType.Write, p => p.Bytes(handle).UInt64(0).Bytes("data"u8));
        await sftp.SendAsync(PacketType.Close, p => p.Bytes(handle));
        await sftp.EndAsync();
        Assert.Equal("data", await rig.ReadAsync("f"));
    }

    // The requests WinSCP 6.7.2 sends to replace a file, as its own log shows them: a temporary name, then the old file is
    // removed, the new one renamed into place and its time set. The upload event names the file under its own name.
    [Fact]
    public async Task AReplacementThroughATemporaryNameEndsUnderTheFinalName()
    {
        var rig = Rooted(new Rig());
        await rig.SeedAsync("report.csv", "old");
        await using RawSftp sftp = await RawSftp.StartAsync(rig);
        Assert.Equal(StatusCode.NoSuchFile, await sftp.StatusAsync(PacketType.LStat, p => p.String("/report.csv.filepart")));
        byte[] handle = await sftp.OpenAsync("/report.csv.filepart", Put);
        Assert.Equal(StatusCode.Ok, await sftp.WriteAsync(handle, 0, "new"));
        Assert.Equal(StatusCode.Ok, await sftp.CloseAsync(handle));
        Assert.Equal(StatusCode.Ok, await sftp.StatusAsync(PacketType.Remove, p => p.String("/report.csv")));
        Assert.Equal(StatusCode.Ok, await sftp.StatusAsync(PacketType.Rename, p => p.String("/report.csv.filepart").String("/report.csv")));
        Assert.Equal(
            StatusCode.Ok,
            await sftp.StatusAsync(PacketType.SetStat, p => p.String("/report.csv").UInt32(8).UInt32(1_583_298_367).UInt32(1_583_298_367)));

        Assert.Equal("new", await rig.ReadAsync("report.csv"));
        Assert.False(await rig.ExistsAsync("report.csv.filepart"));
        Assert.Equal(["upload /report.csv"], rig.EventsOf("upload"));
        Assert.Equal(["delete /report.csv"], rig.EventsOf("delete"));
        Assert.Empty(rig.EventsOf("rename"));
    }

    // FileZilla resumes with reput: it opens the file without truncating, asks for its size through the handle and writes
    // from there. With a replacement cut off part way that size is the replacement's, or the end of the new file would be
    // put after the old one.
    [Fact]
    public async Task AResumedReplacementCarriesOnFromTheSizeTheHandleGives()
    {
        var rig = Rooted(new Rig());
        await rig.SeedAsync("f", "the old file");
        await using (RawSftp cut = await RawSftp.StartAsync(rig))
        {
            Assert.Equal(StatusCode.Ok, await cut.WriteAsync(await cut.OpenAsync("f", Put), 0, "the new"));
            await cut.EndAsync();
        }

        await using RawSftp sftp = await RawSftp.StartAsync(rig);
        byte[] handle = await sftp.OpenAsync("f", OpenFlags.Write | OpenFlags.Create);
        (PacketType type, PacketReader reader) = await sftp.CallAsync(PacketType.FStat, p => p.Bytes(handle));
        Assert.Equal(PacketType.Attrs, type);
        ulong size = Attributes.Read(reader, 3).Size!.Value;
        Assert.Equal(7UL, size);
        Assert.Equal(StatusCode.Ok, await sftp.WriteAsync(handle, (long)size, " one, complete"));
        Assert.Equal(StatusCode.Ok, await sftp.CloseAsync(handle));
        Assert.Equal("the new one, complete", await rig.ReadAsync("f"));
    }

    // A listing still shows the old file while its replacement waits, so a client may resume from that size instead.
    [Theory]
    [InlineData(12, StatusCode.BadMessage)]
    [InlineData(3, StatusCode.OpUnsupported)]
    public async Task AResumeFromElsewhereNeverMixesTheOldFileIntoTheReplacement(long offset, int refusal)
    {
        var rig = Rooted(new Rig());
        await rig.SeedAsync("f", "the old file");
        await using (RawSftp cut = await RawSftp.StartAsync(rig))
        {
            Assert.Equal(StatusCode.Ok, await cut.WriteAsync(await cut.OpenAsync("f", Put), 0, "the new"));
            await cut.EndAsync();
        }

        await using RawSftp sftp = await RawSftp.StartAsync(rig);
        byte[] handle = await sftp.OpenAsync("f", OpenFlags.Write | OpenFlags.Create);
        StatusCode written = await sftp.WriteAsync(handle, offset, "tail");
        StatusCode closed = await sftp.CloseAsync(handle);
        Assert.Equal((StatusCode)refusal, written == StatusCode.Ok ? closed : written);
        Assert.Equal("the old file", await rig.ReadAsync("f"));

        // What had arrived is still there to resume.
        handle = await sftp.OpenAsync("f", OpenFlags.Write | OpenFlags.Create);
        Assert.Equal(StatusCode.Ok, await sftp.WriteAsync(handle, 7, " one"));
        Assert.Equal(StatusCode.Ok, await sftp.CloseAsync(handle));
        Assert.Equal("the new one", await rig.ReadAsync("f"));
    }

    [Fact]
    public async Task CopyDataCopiesBetweenHandles()
    {
        var rig = Rooted(new Rig());
        await rig.SeedAsync("a", "copy me");
        await using RawSftp sftp = await RawSftp.StartAsync(rig);
        byte[] from = await sftp.OpenAsync("a", OpenFlags.Read);
        byte[] to = await sftp.OpenAsync("b", Put);
        Assert.Equal(StatusCode.Ok, await sftp.StatusAsync(PacketType.Extended, p => p.String("copy-data").Bytes(from).UInt64(0).UInt64(0).Bytes(to).UInt64(0)));
        Assert.Equal(StatusCode.Ok, await sftp.CloseAsync(to));
        Assert.Equal("copy me", await rig.ReadAsync("b"));
    }

    [Fact]
    public async Task VersionSixAttributesAndRealPath()
    {
        var rig = Rooted(new Rig());
        await rig.SeedAsync("d/f", "12345");
        await using RawSftp sftp = await RawSftp.StartAsync(rig, 9);
        (PacketType type, PacketReader reader) = await sftp.CallAsync(PacketType.Stat, p => p.String("d/f").UInt32(0));
        Assert.Equal(PacketType.Attrs, type);
        var attributes = Attributes.Read(reader, 6);
        Assert.Equal((FileType.Regular, 5UL, 0), (attributes.Type, attributes.Size!.Value, reader.Remaining));

        (type, reader) = await sftp.CallAsync(PacketType.RealPath, p => p.String("d").Byte(3).String("f"));
        Assert.Equal((PacketType.Name, 1u, "/d/f"), (type, reader.UInt32(), reader.Text()));
        Assert.Equal(FileType.Regular, Attributes.Read(reader, 6).Type);
    }

    [Fact]
    public async Task HardLinksSymbolicLinksAndSizeChangesAreUnsupported()
    {
        var rig = Rooted(new Rig());
        await rig.SeedAsync("f", "x");
        await using RawSftp sftp = await RawSftp.StartAsync(rig);
        Assert.Equal(StatusCode.OpUnsupported, await sftp.StatusAsync(PacketType.Extended, p => p.String("hardlink@openssh.com").String("f").String("g")));
        Assert.Equal(StatusCode.OpUnsupported, await sftp.StatusAsync(PacketType.Extended, p => p.String("fsync@openssh.com").String("h")));
        Assert.Equal(StatusCode.OpUnsupported, await sftp.StatusAsync(PacketType.SymLink, p => p.String("f").String("g")));
        Assert.Equal(StatusCode.OpUnsupported, await sftp.StatusAsync(PacketType.ReadLink, p => p.String("f")));
        Assert.Equal(StatusCode.OpUnsupported, await sftp.StatusAsync(PacketType.SetStat, p => p.String("f").UInt32(1).UInt64(0)));
        Assert.Equal(StatusCode.OpUnsupported, await sftp.StatusAsync((PacketType)99, p => p.String("f")));
    }

    [Fact]
    public async Task MalformedPacketsAreAnsweredAndTheChannelGoesOn()
    {
        var rig = Rooted(new Rig());
        await using RawSftp sftp = await RawSftp.StartAsync(rig, settings: new SftpServerSettings { MaxOpenHandles = 2 });
        Assert.Equal(StatusCode.BadMessage, await sftp.StatusAsync(PacketType.Stat, _ => { }));
        Assert.Equal(StatusCode.BadMessage, await sftp.StatusAsync(PacketType.Stat, p => p.UInt32(uint.MaxValue)));
        Assert.Equal(StatusCode.BadMessage, await sftp.StatusAsync(PacketType.Write, p => p.UInt32(100)));
        Assert.Equal(StatusCode.BadMessage, await sftp.StatusAsync(PacketType.SetStat, p => p.String("f").UInt32(0x80000000).UInt32(uint.MaxValue)));
        Assert.Equal(StatusCode.BadMessage, await sftp.StatusAsync(PacketType.Extended, _ => { }));
        await sftp.OpenAsync("a", Put);
        await sftp.OpenAsync("b", Put);
        Assert.Equal(StatusCode.Failure, await sftp.StatusAsync(PacketType.Open, p => p.String("c").UInt32((uint)Put).UInt32(0)));
        Assert.Equal(StatusCode.Failure, await sftp.StatusAsync(PacketType.OpenDir, p => p.String("/")));
    }

    [Theory]
    [InlineData(new byte[] { 0xFF, 0xFF, 0xFF, 0xFF })]
    [InlineData(new byte[] { 0, 0, 0, 0 })]
    [InlineData(new byte[] { 0, 0, 0, 2, 3, 0 })]
    public async Task ABrokenFrameClosesTheChannel(byte[] bytes)
    {
        await using RawSftp sftp = await RawSftp.StartAsync(Rooted(new Rig()));
        await sftp.SendRawAsync(bytes);
        await Assert.ThrowsAsync<TransferProtocolException>(() => sftp.Serving.WaitAsync(TimeSpan.FromSeconds(10)));
    }

    [Fact]
    public async Task AChannelMustStartWithTheVersion()
    {
        await using RawSftp sftp = await RawSftp.StartAsync(Rooted(new Rig()), init: false);
        await sftp.SendAsync(PacketType.Stat, p => p.String("/"));
        await Assert.ThrowsAsync<TransferProtocolException>(() => sftp.Serving.WaitAsync(TimeSpan.FromSeconds(10)));
    }

    [Fact]
    public async Task AnIdleChannelIsClosedAndItsUploadKept()
    {
        var rig = Rooted(new Rig());
        await using RawSftp sftp = await RawSftp.StartAsync(rig, settings: new SftpServerSettings { IdleTimeout = TimeSpan.FromMilliseconds(200) });
        await sftp.WriteAsync(await sftp.OpenAsync("f", Put), 0, "half");
        await Assert.ThrowsAsync<TransferProtocolException>(() => sftp.Serving.WaitAsync(TimeSpan.FromSeconds(10)));
        Assert.Equal(4, await rig.Store.GetSuspendedLengthAsync(Rig.P("f"), "alice"));
    }

    // Set ONEFILETRANSFER_SFTP_LARGE_MB and run this test alone to measure the memory a large transfer takes.
    [Fact]
    public async Task ALargeFileMovesInBoundedMemory()
    {
        long bytes = long.TryParse(Environment.GetEnvironmentVariable("ONEFILETRANSFER_SFTP_LARGE_MB"), out long mb) ? mb << 20 : 0;
        Assert.SkipWhen(bytes == 0, "No size was asked for.");
        string directory = Directory.CreateTempSubdirectory("sftp-large-").FullName;
        try
        {
            var rig = Rooted(new Rig());
            rig.UseStorage(Storage.Local(directory));
            await using SftpPair pair = await SftpPair.StartAsync(rig);
            long peakHeap = 0;
            using var stop = new CancellationTokenSource();
            Task sampling = Task.Run(async () =>
            {
                while (!stop.IsCancellationRequested)
                {
                    peakHeap = Math.Max(peakHeap, GC.GetTotalMemory(false));
                    await Task.Delay(20);
                }
            });
            var source = new PatternStream(bytes);
            Assert.Equal(bytes, (await pair.Client.UploadAsync(source, "large")).BytesTransferred);
            var sink = new PatternStream(bytes);
            Assert.Equal(bytes, (await pair.Client.DownloadAsync("large", sink)).BytesTransferred);
            await stop.CancelAsync();
            await sampling;
            TestContext.Current.TestOutputHelper!.WriteLine(
                $"{bytes >> 20} MiB up and down: peak managed heap {peakHeap >> 20} MiB, peak working set {Process.GetCurrentProcess().PeakWorkingSet64 >> 20} MiB");
            Assert.True(peakHeap < 200 << 20);
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    // A file whose every byte follows from its position: it is read as a source and checks what is written to it.
    private sealed class PatternStream(long length) : Stream
    {
        private long _position;

        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => true;

        public override long Length => length;

        public override long Position
        {
            get => _position;
            set => throw new NotSupportedException();
        }

        public override int Read(byte[] buffer, int offset, int count)
        {
            int n = (int)Math.Min(count, length - _position);
            for (int i = 0; i < n; i++)
            {
                buffer[offset + i] = At(_position++);
            }

            return n;
        }

        public override void Write(byte[] buffer, int offset, int count)
        {
            for (int i = 0; i < count; i++)
            {
                if (buffer[offset + i] != At(_position++))
                {
                    throw new InvalidDataException("The bytes differ.");
                }
            }
        }

        public override void Flush()
        {
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        private static byte At(long position) => (byte)((position * 31) + (position >> 13));
    }
}
