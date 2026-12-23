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

/// <summary>After an upload over a file is refused, a client that resumes it does not add the new file's end to the old one.</summary>
public sealed class RefusedUploadTests : IDisposable
{
    private readonly string _directory = Directory.CreateTempSubdirectory("refused-").FullName;

    public void Dispose() => Directory.Delete(_directory, recursive: true);

    private static byte[] Random(int length) => RandomNumberGenerator.GetBytes(length);

    private IFileStore Open(string kind) => kind == "local" ? new LocalFileStore(_directory) : new MemoryFileStore();

    private static Rig Over(IFileStore store, TransferLimits? limits = null, bool refuse = false, long? quota = null)
    {
        var rig = new Rig(limits, refuse ? _ => new(false) : null) { Quota = quota };
        rig.UseStorage(Storage.Custom(store, ""));
        return rig;
    }

    private static async Task<byte[]> ReadAsync(IFileStore store, string path)
    {
        var content = new MemoryStream();
        await store.DownloadAsync(Rig.P(path), content);
        return content.ToArray();
    }

    private static async Task<byte[]> SeedAsync(IFileStore store, string path, int length)
    {
        byte[] content = Random(length);
        await store.UploadAsync(Rig.P(path), new MemoryStream(content));
        await Task.Delay(20); // File times are coarse; what follows comes after the file was written.
        return content;
    }

    private static FtpClientSettings Ftp(FtpRig rig) => new()
    {
        Host = "127.0.0.1",
        Port = rig.Server.LocalEndPoint.Port,
        UserName = "alice",
        Password = Rig.Password,
        CertificateHostName = "test.invalid",
        AcceptAnyCertificate = true,
    };

    private static async Task SendAsync(string protocol, Rig rig, byte[] content, bool resume)
    {
        if (protocol == "sftp")
        {
            await using SftpPair pair = await SftpPair.StartAsync(rig);
            await pair.Client.UploadAsync(TransferSource.FromStream(new MemoryStream(content)), "f", resume);
            return;
        }

        await using var server = new FtpRig(rig);
        await using FtpClient client = await FtpClient.ConnectAsync(Ftp(server));
        await client.UploadAsync(TransferSource.FromStream(new MemoryStream(content)), "f", resume);
    }

    // A client that resumes with each protocol, and one that appends without asking anything. The file stays the old one.
    private static async Task AssertNothingIsAddedAsync(IFileStore store, byte[] old, byte[] source)
    {
        foreach (string protocol in (string[])["ftp", "sftp"])
        {
            await Assert.ThrowsAsync<PathConflictException>(() => SendAsync(protocol, Over(store), source, resume: true));
            Assert.Equal(old, await ReadAsync(store, "f"));
        }

        await using var ftp = new FtpRig(Over(store));
        using FtpProbe probe = await ftp.LoginAsync();
        await probe.PassivePortAsync();
        await probe.ExpectAsync("APPE f", 550);
        Assert.Equal(old, await ReadAsync(store, "f"));
    }

    // A file nobody tried to replace is appended to as before.
    private static async Task AssertAppendsElsewhereAsync(IFileStore store)
    {
        byte[] log = await SeedAsync(store, "log", 100);
        await using var ftp = new FtpRig(Over(store));
        using FtpProbe probe = await ftp.LoginAsync();
        await probe.UploadAsync("APPE log", "more");
        byte[] expected = [.. log, .. "more"u8];
        Assert.Equal(expected, await ReadAsync(store, "log"));
    }

    public static TheoryData<string, string, string> Refusals()
    {
        var cases = new TheoryData<string, string, string>();
        foreach (string protocol in (string[])["ftp", "sftp"])
        {
            foreach (string store in (string[])["local", "memory"])
            {
                foreach (string rule in (string[])["hook", "size", "quota"])
                {
                    cases.Add(protocol, store, rule);
                }
            }
        }

        return cases;
    }

    [Theory]
    [MemberData(nameof(Refusals))]
    public async Task ARefusedReplacementIsNotCarriedOn(string protocol, string kind, string rule)
    {
        IFileStore store = Open(kind);
        byte[] old = await SeedAsync(store, "f", 3000);
        byte[] next = Random(50_000);
        Rig strict = rule switch
        {
            "hook" => Over(store, refuse: true),
            "size" => Over(store, new TransferLimits { MaxFileBytes = 10_000 }),
            _ => Over(store, quota: 10_000),
        };

        await Assert.ThrowsAnyAsync<FileTransferException>(() => SendAsync(protocol, strict, next, resume: false));
        Assert.Equal(old, await ReadAsync(store, "f"));

        // The rule is lifted, the client tries again by resuming, from a source that has changed meanwhile.
        await AssertNothingIsAddedAsync(store, old, next);
        await AssertNothingIsAddedAsync(store, old, Random(60_000));
        await AssertAppendsElsewhereAsync(store);

        // Sending the whole file settles it.
        await Task.Delay(20);
        await SendAsync(protocol, Over(store), next, resume: false);
        Assert.Equal(next, await ReadAsync(store, "f"));
    }

    [Theory]
    [InlineData("ftp", "local")]
    [InlineData("ftp", "memory")]
    [InlineData("sftp", "local")]
    [InlineData("sftp", "memory")]
    public async Task ARefusedResumeOfACutReplacementIsNotCarriedOnAgain(string protocol, string kind)
    {
        IFileStore store = Open(kind);
        byte[] old = await SeedAsync(store, "f", 30_000);
        byte[] next = Random(50_000);
        await using (TransferSession session = await Over(store).LoginAsync())
        {
            FileUpload upload = await session.OpenUploadAsync(Rig.P("f"));
            await upload.WriteAsync(next.AsMemory(0, 10_000));
            await upload.SuspendAsync();
        }

        await Assert.ThrowsAnyAsync<FileTransferException>(() => SendAsync(protocol, Over(store, refuse: true), next, resume: true));

        await AssertNothingIsAddedAsync(store, old, next);
    }

    [Theory]
    [InlineData("local")]
    [InlineData("memory")]
    public async Task AReplacementRefusedOverWebDavIsNotCarriedOnOverFtp(string kind)
    {
        IFileStore store = Open(kind);
        await store.CreateDirectoryAsync(Rig.P("shared"));
        byte[] old = await SeedAsync(store, "shared/f", 3000);
        await using (var dav = new WebDavRig(_ => new(false), store: store))
        {
            await using WebDavClient client = await WebDavClient.ConnectAsync(new WebDavClientSettings
            {
                Url = new Uri(dav.Url("/")),
                UserName = "alice",
                Password = WebDavRig.Password,
                AllowBasicOverPlaintext = true,
            });
            await Assert.ThrowsAnyAsync<FileTransferException>(() => client.UploadAsync(new MemoryStream(Random(50_000)), "f"));
        }

        var rig = new Rig();
        rig.UseStorage(Storage.Custom(store, "shared"));
        await using var ftp = new FtpRig(rig);
        using FtpProbe probe = await ftp.LoginAsync();
        await probe.PassivePortAsync();
        await probe.ExpectAsync("APPE f", 550);
        Assert.Equal(old, await ReadAsync(store, "shared/f"));
    }

    [Theory]
    [InlineData("local")]
    [InlineData("memory")]
    public async Task AnOldModificationTimeDoesNotBringASettledRefusalBack(string kind)
    {
        IFileStore store = Open(kind);
        await SeedAsync(store, "f", 3000);
        await Assert.ThrowsAnyAsync<FileTransferException>(() => SendAsync("ftp", Over(store, refuse: true), Random(50_000), resume: false));
        await Task.Delay(20);
        byte[] whole = await SeedAsync(store, "f", 4000);

        // What a client that preserves times does after the upload.
        await using (TransferSession session = await Over(store).LoginAsync())
        {
            await session.SetLastModifiedAsync(Rig.P("f"), new DateTimeOffset(2000, 1, 1, 0, 0, 0, TimeSpan.Zero));
        }

        await using var ftp = new FtpRig(Over(store));
        using FtpProbe probe = await ftp.LoginAsync();
        await probe.UploadAsync("APPE f", "more");
        byte[] expected = [.. whole, .. "more"u8];
        Assert.Equal(expected, await ReadAsync(store, "f"));
    }
}
