using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Clients;
using RecursiveAI.OneFileTransfer.Ftp;
using RecursiveAI.OneFileTransfer.Limits;
using RecursiveAI.OneFileTransfer.Sessions;
using RecursiveAI.OneFileTransfer.Sftp;
using RecursiveAI.OneFileTransfer.Stores;
using RecursiveAI.OneFileTransfer.WebDav;

namespace OneFileTransfer.Tests;

/// <summary>The ways an old file could be mixed with a new one, or lost, short of the plain restart cases.</summary>
public sealed class DataLossTests : IDisposable
{
    private readonly string _directory = Directory.CreateTempSubdirectory("loss-").FullName;

    public void Dispose() => Directory.Delete(_directory, recursive: true);

    private static Rig Over(IFileStore store, TransferLimits? limits = null)
    {
        var rig = new Rig(limits);
        rig.UseStorage(Storage.Custom(store, ""));
        return rig;
    }

    private static byte[] Random(int length) => RandomNumberGenerator.GetBytes(length);

    private static async Task SeedAsync(IFileStore store, byte[] content, string path = "f") =>
        await store.UploadAsync(Rig.P(path), new MemoryStream(content));

    private static async Task<byte[]> ReadAsync(IFileStore store, string path = "f")
    {
        var content = new MemoryStream();
        await store.DownloadAsync(Rig.P(path), content);
        return content.ToArray();
    }

    // What a killed process leaves: the temporary file of an upload that nothing holds any more.
    private async Task KillDuringUploadAsync(IFileStore store, byte[] sent)
    {
        await Task.Delay(20); // File times are coarse; the cut comes after the old file was written.
        TransferSession session = await Over(store).LoginAsync();
        FileUpload upload = await session.OpenUploadAsync(Rig.P("f"));
        await upload.WriteAsync(sent);
        string temporary = Assert.Single(Directory.GetFiles(_directory, ".~oft-u-*", SearchOption.AllDirectories));
        await upload.DisposeAsync();
        await session.DisposeAsync();
        await File.WriteAllBytesAsync(temporary, sent);
    }

    // Appending as OpenSSH reput and curl -C - do, at the length the old file has.
    private static async Task AssertAddingIsRefusedAsync(IFileStore store, byte[] old)
    {
        await using (var ftp = new FtpRig(Over(store)))
        {
            using FtpProbe probe = await ftp.LoginAsync();
            await probe.PassivePortAsync();
            Assert.Contains("without resuming", await probe.ExpectAsync("APPE f", 550), StringComparison.Ordinal);
            await probe.ExpectAsync("REST 10", 350);
            await probe.PassivePortAsync();
            await probe.ExpectAsync("STOR f", 550);
        }

        await using (RawSftp sftp = await RawSftp.StartAsync(Over(store)))
        {
            byte[] handle = await sftp.OpenAsync("f", OpenFlags.Write | OpenFlags.Create | OpenFlags.Append);
            Assert.Equal(StatusCode.OpUnsupported, await sftp.StatusAsync(PacketType.Write, p => p.Bytes(handle).UInt64((ulong)old.Length).Bytes("tail"u8)));
            Assert.NotEqual(StatusCode.Ok, await sftp.CloseAsync(handle));
        }

        Assert.Equal(old, await ReadAsync(store));
    }

    private static async Task AssertAppendsAsync(IFileStore store)
    {
        byte[] before = await ReadAsync(store);
        await using var ftp = new FtpRig(Over(store));
        using FtpProbe probe = await ftp.LoginAsync();
        await probe.UploadAsync("APPE f", "more");
        byte[] after = [.. before, .. "more"u8];
        Assert.Equal(after, await ReadAsync(store));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task NothingIsAddedToAFileWhoseUploadAKilledProcessCut(bool restartedAfterCleanUp)
    {
        byte[] old = Random(1000);
        var store = new LocalFileStore(_directory);
        await SeedAsync(store, old);
        await AssertAppendsAsync(store);
        old = await ReadAsync(store);
        await KillDuringUploadAsync(store, Random(5000));

        if (restartedAfterCleanUp)
        {
            // Past its hour the file is removed by the next listing, and what it stood for is still known.
            string temporary = Assert.Single(Directory.GetFiles(_directory, ".~oft-u-*"));
            File.SetLastWriteTimeUtc(Path.Join(_directory, "f"), DateTime.UtcNow - TimeSpan.FromMinutes(70));
            File.SetLastWriteTimeUtc(temporary, DateTime.UtcNow - TimeSpan.FromMinutes(61));
            await store.ListAsync(VirtualPath.Root, new ListRequest());
            Assert.False(File.Exists(temporary));
        }

        await AssertAddingIsRefusedAsync(new LocalFileStore(_directory), old);

        // A whole upload settles it.
        await Task.Delay(20);
        await SeedAsync(store, Random(100));
        await AssertAppendsAsync(store);
    }

    [Fact]
    public async Task NothingIsAddedToAFileWhoseKeptUploadExpired()
    {
        byte[] old = Random(1000);
        var store = new LocalFileStore(_directory, suspendedLifetime: TimeSpan.FromMilliseconds(100));
        await SeedAsync(store, old);
        await Task.Delay(20);
        await using (TransferSession session = await Over(store).LoginAsync())
        {
            FileUpload upload = await session.OpenUploadAsync(Rig.P("f"));
            await upload.WriteAsync(Random(5000));
            await upload.SuspendAsync();
        }

        await Task.Delay(150);
        await AssertAddingIsRefusedAsync(store, old);

        // The asking removed the expired upload; the answer stays.
        Assert.Empty(Directory.GetFiles(_directory, ".~oft-s-*"));
        await AssertAddingIsRefusedAsync(store, old);
    }

    [Theory]
    [InlineData("local")]
    [InlineData("memory")]
    public async Task NothingIsAddedToAFileWhoseCutUploadWasOneTooManyToKeep(string kind)
    {
        IFileStore store = kind == "local" ? new LocalFileStore(_directory) : new MemoryFileStore();
        byte[] old = Random(1000);
        await SeedAsync(store, old);
        await Task.Delay(20);
        await using (TransferSession session = await Over(store, new TransferLimits { MaxPendingUploadsPerUser = 0 }).LoginAsync())
        {
            FileUpload upload = await session.OpenUploadAsync(Rig.P("f"));
            await upload.WriteAsync(Random(5000));
            await Assert.ThrowsAsync<LimitExceededException>(async () => await upload.SuspendAsync());
        }

        await AssertAddingIsRefusedAsync(store, old);
    }

    [Fact]
    public async Task ADirectoryHoldingOnlyRecordsOfLostUploadsCanBeDeleted()
    {
        var store = new LocalFileStore(_directory);
        await store.CreateDirectoryAsync(Rig.P("d"));
        await SeedAsync(store, Random(10), "d/f");
        await store.RecordLostUploadAsync(Rig.P("d/f"));
        Assert.True(await store.HasLostUploadAsync(Rig.P("d/f")));
        Assert.Single((await store.ListAsync(Rig.P("d"), new ListRequest())).Entries);
        await store.DeleteFileAsync(Rig.P("d/f"));

        // One a killed process left long ago is recorded as it is removed, and that goes too.
        string abandoned = Path.Join(_directory, "d", ".~oft-u-" + new string('a', 32) + "-" + new string('b', 32));
        await File.WriteAllBytesAsync(abandoned, [1]);
        File.SetLastWriteTimeUtc(abandoned, DateTime.UtcNow - TimeSpan.FromHours(2));
        await store.DeleteDirectoryAsync(Rig.P("d"));
    }

    [Fact]
    public async Task AppendingNothingPublishesNothing()
    {
        var rig = new Rig();
        await rig.SeedAsync("alice/f", "content");
        await using var ftp = new FtpRig(rig);
        using FtpProbe probe = await ftp.LoginAsync();
        await probe.UploadAsync("APPE f", "");
        Assert.Empty(rig.EventsOf("upload"));
        await probe.UploadAsync("APPE new", "");
        Assert.Equal(["upload /new"], rig.EventsOf("upload"));
    }

    // Resumes "f" with one of the three clients against our server over the store.
    private static async Task<TransferResult> ResumeAsync(string protocol, IFileStore store, byte[] source, long maxCheck)
    {
        if (protocol == "sftp")
        {
            await using SftpPair pair = await SftpPair.StartAsync(Over(store), client: new SftpClientSettings { MaxResumeCheckBytes = maxCheck });
            return await pair.Client.ResumeUploadAsync(new MemoryStream(source), "f");
        }

        if (protocol == "webdav")
        {
            await using var dav = new WebDavRig(store: store);
            await using WebDavClient webdav = await WebDavClient.ConnectAsync(new WebDavClientSettings
            {
                Url = new Uri(dav.Url("/")),
                UserName = "alice",
                Password = WebDavRig.Password,
                AllowBasicOverPlaintext = true,
                MaxResumeCheckBytes = maxCheck,
            });
            return await webdav.ResumeUploadAsync(new MemoryStream(source), "f");
        }

        await using var ftp = new FtpRig(Over(store));
        await using FtpClient client = await FtpClient.ConnectAsync(new FtpClientSettings
        {
            Host = "127.0.0.1",
            Port = ftp.Server.LocalEndPoint.Port,
            UserName = "alice",
            Password = Rig.Password,
            CertificateHostName = "test.invalid",
            AcceptAnyCertificate = true,
            MaxResumeCheckBytes = maxCheck,
        });
        return await client.ResumeUploadAsync(new MemoryStream(source), "f");
    }

    [Theory]
    [InlineData("ftp")]
    [InlineData("sftp")]
    [InlineData("webdav")]
    public async Task AResumeThatSendsNothingSaysWhetherTheFileIsTheSame(string protocol)
    {
        var store = new MemoryFileStore();
        byte[] old = Random(100_000);
        byte[] source = Random(old.Length);
        string path = protocol == "webdav" ? "shared/f" : "f";
        await SeedAsync(store, old, path);

        await Assert.ThrowsAsync<PathConflictException>(() => ResumeAsync(protocol, store, source, 1 << 20));
        Assert.Equal(old, await ReadAsync(store, path));

        TransferResult unread = await ResumeAsync(protocol, store, source, old.Length - 1);
        Assert.True(unread.ContentNotCompared);
        Assert.Equal((0L, (long)old.Length), (unread.BytesTransferred, unread.StartOffset));
        Assert.Equal(old, await ReadAsync(store, path));

        TransferResult same = await ResumeAsync(protocol, store, old, 1 << 20);
        Assert.False(same.ContentNotCompared);
        Assert.Equal((0L, (long)old.Length), (same.BytesTransferred, same.StartOffset));
    }

    [Theory]
    [InlineData("ftp")]
    [InlineData("sftp")]
    public async Task AResumeStoresACutUploadThatAlreadyHoldsEveryByte(string protocol)
    {
        var store = new MemoryFileStore();
        byte[] source = Random(100_000);
        await SeedAsync(store, Random(1000));
        await using (TransferSession session = await Over(store).LoginAsync())
        {
            FileUpload upload = await session.OpenUploadAsync(Rig.P("f"));
            await upload.WriteAsync(source);
            await upload.SuspendAsync();
        }

        TransferResult result = await ResumeAsync(protocol, store, source, 1 << 20);

        Assert.False(result.ContentNotCompared);
        Assert.Equal(source, await ReadAsync(store));
    }

    private static async Task<HttpStatusCode> DavAsync(WebDavRig rig, string method, string source, string destination)
    {
        using var http = new HttpClient();
        using var request = new HttpRequestMessage(new HttpMethod(method), rig.Url(source));
        request.Headers.Authorization = new AuthenticationHeaderValue("Basic", Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes("alice:" + WebDavRig.Password)));
        request.Headers.Add("Destination", rig.Url(destination));
        using HttpResponseMessage response = await http.SendAsync(request);
        return response.StatusCode;
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AMoveTheHookRefusesDeletesNothing(bool accept)
    {
        int asked = 0;
        await using var rig = new WebDavRig(preCommit: _ =>
        {
            asked++;
            return new(accept);
        });
        byte[] kept = Random(1000);
        byte[] moved = Random(2000);
        var store = (MemoryFileStore)rig.Store;
        await SeedAsync(store, kept, "shared/report/inside");
        await SeedAsync(store, moved, "shared/report.filepart");

        HttpStatusCode status = await DavAsync(rig, "MOVE", "/report.filepart", "/report");

        Assert.Equal(1, asked);
        if (accept)
        {
            Assert.Equal(HttpStatusCode.NoContent, status);
            Assert.Equal(moved, await ReadAsync(store, "shared/report"));
        }
        else
        {
            Assert.False((int)status < 300);
            Assert.Equal(kept, await ReadAsync(store, "shared/report/inside"));
            Assert.Equal(moved, await ReadAsync(store, "shared/report.filepart"));
        }
    }

    [Fact]
    public async Task ACopyOverADirectoryThatWouldPassTheQuotaDeletesNothing()
    {
        await using var rig = new WebDavRig(quota: 5000);
        var store = (MemoryFileStore)rig.Store;
        byte[] kept = Random(100);
        await SeedAsync(store, kept, "shared/target/inside");
        await SeedAsync(store, Random(3000), "shared/big");

        Assert.Equal(HttpStatusCode.InsufficientStorage, await DavAsync(rig, "COPY", "/big", "/target"));

        Assert.Equal(kept, await ReadAsync(store, "shared/target/inside"));
    }
}
