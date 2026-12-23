using System.Security.Cryptography;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Clients;
using RecursiveAI.OneFileTransfer.Ftp;
using RecursiveAI.OneFileTransfer.Sftp;
using RecursiveAI.OneFileTransfer.Stores;
using RecursiveAI.OneFileTransfer.WebDav;

namespace OneFileTransfer.Tests;

/// <summary>A resumed download never joins the start of one version of a file to the rest of another without saying so.</summary>
public sealed class ResumeDownloadTests : IAsyncDisposable
{
    private const int Length = 3 * 1024 * 1024;

    private static readonly DateTimeOffset First = new(2020, 1, 1, 0, 0, 0, TimeSpan.Zero);

    private readonly string _directory = Directory.CreateTempSubdirectory("reget-").FullName;

    // One WebDAV server for a test: its address is part of what the client records about a partial copy.
    private WebDavRig? _dav;

    public async ValueTask DisposeAsync()
    {
        if (_dav is not null)
        {
            await _dav.DisposeAsync();
        }

        Directory.Delete(_directory, recursive: true);
    }

    public static TheoryData<string, string> Cases()
    {
        var cases = new TheoryData<string, string>();
        foreach (string protocol in (string[])["ftp", "sftp", "webdav"])
        {
            foreach (string sink in (string[])["file", "stream", "local", "memory"])
            {
                cases.Add(protocol, sink);
            }
        }

        return cases;
    }

    // The place a download goes, holding a longer file from before where that is possible.
    private sealed class Destination : IDisposable
    {
        private readonly string _kind;
        private readonly string _path;
        private readonly MemoryStream _stream = new();
        private readonly StorageLocation _location;

        public Destination(string kind, string directory)
        {
            _kind = kind;
            _path = Path.Join(directory, "out");
            _location = (kind == "memory" ? Storage.Custom(new MemoryFileStore(64 * 1024 * 1024), "") : Storage.Local(Path.Join(directory, "store")))
                .ResolveForClient("alice");
        }

        public byte[]? Old { get; private set; }

        public void Dispose() => _stream.Dispose();

        public async Task SeedAsync()
        {
            if (_kind == "stream")
            {
                return;
            }

            Old = RandomNumberGenerator.GetBytes(Length + 100_000);
            if (_kind == "file")
            {
                await File.WriteAllBytesAsync(_path, Old);
            }
            else
            {
                await _location.Store.UploadAsync(_location.Root.Combine(Rig.P("out")), new MemoryStream(Old));
            }
        }

        public TransferSink Sink() => _kind switch
        {
            "file" => TransferSink.ToFile(_path, keepPartial: true),
            "stream" => TransferSink.ToStream(_stream),
            _ => TransferSink.ToStorage(_location, Rig.P("out"), keepPartial: true),
        };

        public async Task<byte[]> ReadAsync()
        {
            if (_kind == "stream")
            {
                return _stream.ToArray();
            }

            if (_kind == "file")
            {
                return await File.ReadAllBytesAsync(_path);
            }

            var content = new MemoryStream();
            await _location.Store.DownloadAsync(_location.Root.Combine(Rig.P("out")), content);
            return content.ToArray();
        }
    }

    private sealed class CancelAtFirstBlock(CancellationTokenSource cancel) : IProgress<TransferProgress>
    {
        public void Report(TransferProgress value)
        {
            if (value.BytesTransferred < value.TotalBytes)
            {
                cancel.Cancel();
            }
        }
    }

    // One download by a new client of our server over the store.
    private async Task<TransferResult> DownloadAsync(
        string protocol,
        IFileStore store,
        TransferSink sink,
        bool resume,
        long maxCheck,
        CancellationTokenSource? cut = null)
    {
        IProgress<TransferProgress>? progress = cut is null ? null : new CancelAtFirstBlock(cut);
        CancellationToken token = cut?.Token ?? default;
        if (protocol == "webdav")
        {
            WebDavRig dav = _dav ??= new WebDavRig(store: store);
            await using WebDavClient webdav = await WebDavClient.ConnectAsync(new WebDavClientSettings
            {
                Url = new Uri(dav.Url("/")),
                UserName = "alice",
                Password = WebDavRig.Password,
                AllowBasicOverPlaintext = true,
                MaxResumeCheckBytes = maxCheck,
                Progress = progress,
            });
            return await webdav.DownloadAsync("f", sink, resume, token);
        }

        var rig = new Rig();
        rig.UseStorage(Storage.Custom(store, ""));
        if (protocol == "sftp")
        {
            await using SftpPair pair = await SftpPair.StartAsync(rig, client: new SftpClientSettings { MaxResumeCheckBytes = maxCheck, Progress = progress });
            return await pair.Client.DownloadAsync("f", sink, resume, token);
        }

        await using var ftp = new FtpRig(rig);
        await using FtpClient client = await FtpClient.ConnectAsync(new FtpClientSettings
        {
            Host = "127.0.0.1",
            Port = ftp.Server.LocalEndPoint.Port,
            UserName = "alice",
            Password = Rig.Password,
            CertificateHostName = "test.invalid",
            AcceptAnyCertificate = true,
            MaxResumeCheckBytes = maxCheck,
            Progress = progress,
        });
        return await client.DownloadAsync("f", sink, resume, token);
    }

    // The store the server serves. WebDavRig keeps its users below "shared".
    private static async Task SeedSourceAsync(MemoryFileStore store, string protocol, byte[] content, DateTimeOffset modified)
    {
        if (protocol == "webdav" && await store.StatAsync(Rig.P("shared")) is null)
        {
            await store.CreateDirectoryAsync(Rig.P("shared"));
        }

        VirtualPath path = Rig.P(protocol == "webdav" ? "shared/f" : "f");
        await store.UploadAsync(path, new MemoryStream(content));
        await store.SetLastModifiedAsync(path, modified);
    }

    private async Task<(MemoryFileStore Store, Destination Destination, byte[] Content)> CutAsync(string protocol, string sink)
    {
        var store = new MemoryFileStore(64 * 1024 * 1024);
        byte[] content = RandomNumberGenerator.GetBytes(Length);
        await SeedSourceAsync(store, protocol, content, First);
        var destination = new Destination(sink, _directory);
        await destination.SeedAsync();
        using var cancel = new CancellationTokenSource();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => DownloadAsync(protocol, store, destination.Sink(), resume: true, maxCheck: 0, cancel));
        if (destination.Old is { } old)
        {
            Assert.Equal(old, await destination.ReadAsync());
        }

        return (store, destination, content);
    }

    [Theory]
    [MemberData(nameof(Cases))]
    public async Task ACutDownloadOfAnUnchangedFileIsCarriedOn(string protocol, string sink)
    {
        (MemoryFileStore store, Destination destination, byte[] content) = await CutAsync(protocol, sink);
        using Destination owned = destination;

        TransferResult result = await DownloadAsync(protocol, store, destination.Sink(), resume: true, maxCheck: 1024 * 1024);

        Assert.InRange(result.StartOffset, 1, content.Length - 1);
        Assert.False(result.ContentNotCompared);
        Assert.Equal(content, await destination.ReadAsync());
    }

    [Theory]
    [MemberData(nameof(Cases))]
    public async Task ACutDownloadOfAChangedFileStartsAgain(string protocol, string sink)
    {
        (MemoryFileStore store, Destination destination, _) = await CutAsync(protocol, sink);
        using Destination owned = destination;
        byte[] next = RandomNumberGenerator.GetBytes(Length);
        await SeedSourceAsync(store, protocol, next, First.AddDays(1));

        // 0 leaves the record of the version as the only thing that can tell.
        TransferResult result = await DownloadAsync(protocol, store, destination.Sink(), resume: true, maxCheck: 0);

        Assert.Equal(0, result.StartOffset);
        Assert.Equal(next, await destination.ReadAsync());
    }

    [Theory]
    [InlineData("ftp", false, false)]
    [InlineData("ftp", false, true)]
    [InlineData("ftp", true, false)]
    [InlineData("ftp", true, true)]
    [InlineData("sftp", false, false)]
    [InlineData("sftp", false, true)]
    [InlineData("sftp", true, false)]
    [InlineData("sftp", true, true)]
    public async Task AnUnprovenPartStaysReportedAfterAnotherCut(string protocol, bool toFile, bool changes)
    {
        var store = new MemoryFileStore(64 * 1024 * 1024);
        byte[] content = RandomNumberGenerator.GetBytes(Length);
        await SeedSourceAsync(store, protocol, content, First);
        byte[] foreign = RandomNumberGenerator.GetBytes(5000);
        string path = Path.Join(_directory, "twice");
        using var stream = new MemoryStream();
        stream.Write(foreign);
        if (toFile)
        {
            await File.WriteAllBytesAsync(path + ".partial", foreign);
        }

        TransferSink Sink() => toFile ? TransferSink.ToFile(path, keepPartial: true) : TransferSink.ToStream(stream);
        using var cancel = new CancellationTokenSource();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => DownloadAsync(protocol, store, Sink(), resume: true, maxCheck: 100, cancel));
        if (changes)
        {
            content = RandomNumberGenerator.GetBytes(Length);
            await SeedSourceAsync(store, protocol, content, First.AddDays(1));
        }

        TransferResult result = await DownloadAsync(protocol, store, Sink(), resume: true, maxCheck: 100);

        byte[] got = toFile ? await File.ReadAllBytesAsync(path) : stream.ToArray();
        if (changes)
        {
            Assert.Equal((0L, false), (result.StartOffset, result.ContentNotCompared));
            Assert.Equal(content, got);
        }
        else
        {
            Assert.InRange(result.StartOffset, 5001, Length - 1);
            Assert.True(result.ContentNotCompared);
            Assert.Equal(foreign, got[..5000]);
            Assert.Equal(content[5000..], got[5000..]);
        }
    }

    [Theory]
    [InlineData("ftp")]
    [InlineData("sftp")]
    public async Task APartialCopyOfUnknownOriginIsFetchedAgainOrReported(string protocol)
    {
        var store = new MemoryFileStore(64 * 1024 * 1024);
        byte[] content = RandomNumberGenerator.GetBytes(5000);
        await SeedSourceAsync(store, protocol, content, First);

        // Shorter than the file, and as long as it: neither is its start.
        foreach (int length in (int[])[3000, 5000])
        {
            var small = new MemoryStream();
            small.Write(RandomNumberGenerator.GetBytes(length));
            TransferResult again = await DownloadAsync(protocol, store, TransferSink.ToStream(small), resume: true, maxCheck: 5000);
            Assert.Equal((0L, false), (again.StartOffset, again.ContentNotCompared));
            Assert.Equal(content, small.ToArray());

            var large = new MemoryStream();
            large.Write(RandomNumberGenerator.GetBytes(length));
            TransferResult trusted = await DownloadAsync(protocol, store, TransferSink.ToStream(large), resume: true, maxCheck: 100);
            Assert.Equal(((long)length, true), (trusted.StartOffset, trusted.ContentNotCompared));
        }
    }
}
