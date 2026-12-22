using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.As2;
using RecursiveAI.OneFileTransfer.Sessions;
using RecursiveAI.OneFileTransfer.Sftp;
using RecursiveAI.OneFileTransfer.Stores;
using OneFileTransfer.Tests.As2;
using static OneFileTransfer.Tests.As2.As2TestPartners;

namespace OneFileTransfer.Tests;

/// <summary>Replacing a file is a permission of its own, on every protocol.</summary>
public class OverwriteTests
{
    private const Permissions DropBox = Permissions.All & ~Permissions.Overwrite;

    private static Rig Rooted(Rig rig)
    {
        rig.UseStorage(Storage.Custom(rig.Store, ""));
        return rig;
    }

    private static async Task WriteAsync(FileUpload upload, string text) => await upload.WriteAsync(Encoding.UTF8.GetBytes(text));

    [Fact]
    public async Task AFileThatArrivesDuringAnUploadIsNotReplaced()
    {
        var rig = new Rig { Permissions = DropBox };
        await using TransferSession session = await rig.LoginAsync();
        await using FileUpload first = await session.OpenUploadAsync(Rig.P("f"));
        await using FileUpload second = await session.OpenUploadAsync(Rig.P("f"));
        await WriteAsync(first, "first");
        await WriteAsync(second, "second");
        await first.CompleteAsync();

        await Assert.ThrowsAsync<PermissionDeniedException>(async () => await second.CompleteAsync());

        Assert.Equal("first", await rig.ReadAsync("alice/f"));
    }

    [Fact]
    public async Task ResumingAnUploadOfANewFileIsNotAnOverwrite()
    {
        var rig = new Rig { Permissions = DropBox };
        await using TransferSession session = await rig.LoginAsync();
        await using (FileUpload cut = await session.OpenUploadAsync(Rig.P("f")))
        {
            await WriteAsync(cut, "first ");
            await cut.SuspendAsync();
        }

        await using FileUpload rest = (await session.ResumeUploadAsync(Rig.P("f")))!;
        await WriteAsync(rest, "half");
        await rest.CompleteAsync();

        Assert.Equal("first half", await rig.ReadAsync("alice/f"));
    }

    [Fact]
    public async Task RenameAndCopyOntoAFileNeedIt()
    {
        var rig = new Rig { Permissions = DropBox };
        await rig.SeedAsync("alice/kept", "kept");
        await rig.SeedAsync("alice/other", "other");
        await using TransferSession session = await rig.LoginAsync();

        await Assert.ThrowsAsync<PermissionDeniedException>(async () => await session.RenameAsync(Rig.P("other"), Rig.P("kept"), overwrite: true));
        await Assert.ThrowsAsync<PermissionDeniedException>(async () => await session.CopyAsync(Rig.P("other"), Rig.P("kept"), overwrite: true));
        await Assert.ThrowsAsync<PermissionDeniedException>(async () => await session.CopyFileAsync(Rig.P("other"), Rig.P("kept"), overwrite: true));
        await session.CopyAsync(Rig.P("other"), Rig.P("copy"), overwrite: true);
        await session.RenameAsync(Rig.P("other"), Rig.P("moved"), overwrite: true);

        Assert.Equal("kept", await rig.ReadAsync("alice/kept"));
        Assert.Equal("other", await rig.ReadAsync("alice/moved"));
    }

    [Fact]
    public void TheNamesInConfigurationFollow()
    {
        Assert.True(Permissions.All.HasFlag(Permissions.Overwrite));
        Assert.False(Permissions.ReadOnly.HasFlag(Permissions.Overwrite));
    }

    [Fact]
    public async Task FtpStorAppeAndRnto()
    {
        await using var server = new FtpRig(new Rig { Permissions = DropBox });
        await server.Rig.SeedAsync("alice/kept", "kept");
        using FtpProbe ftp = await server.LoginAsync();

        await ftp.UploadAsync("STOR new", "new");
        await ftp.UploadAsync("APPE appended", "new");
        foreach (string command in (string[])["STOR kept", "APPE kept"])
        {
            await ftp.PassivePortAsync();
            await ftp.ExpectAsync(command, 550);
        }

        await ftp.ExpectAsync("RNFR new", 350);
        await ftp.ExpectAsync("RNTO kept", 550);
        await ftp.ExpectAsync("RNFR new", 350);
        await ftp.ExpectAsync("RNTO renamed", 250);
        Assert.Contains("perm=dfr;", await ftp.ExpectAsync("MLST kept", 250), StringComparison.Ordinal);
        Assert.Equal("kept", await server.Rig.ReadAsync("alice/kept"));
    }

    [Theory]
    [InlineData(OpenFlags.Write | OpenFlags.Create | OpenFlags.Truncate)]
    [InlineData(OpenFlags.Write)]
    [InlineData(OpenFlags.Write | OpenFlags.Append)]
    public async Task SftpOpen(object flags)
    {
        var rig = Rooted(new Rig { Permissions = DropBox });
        await rig.SeedAsync("kept", "kept");
        await using RawSftp sftp = await RawSftp.StartAsync(rig);
        uint bits = (uint)(OpenFlags)flags;

        Assert.Equal(StatusCode.PermissionDenied, await sftp.StatusAsync(PacketType.Open, p => p.String("kept").UInt32(bits).UInt32(0)));

        byte[] handle = await sftp.OpenAsync("new", OpenFlags.Write | OpenFlags.Create | (OpenFlags)flags);
        await sftp.WriteAsync(handle, 0, "new");
        Assert.Equal(StatusCode.Ok, await sftp.CloseAsync(handle));
        Assert.Equal("kept", await rig.ReadAsync("kept"));
        Assert.Equal("new", await rig.ReadAsync("new"));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task SftpRenames(bool posix)
    {
        var rig = Rooted(new Rig { Permissions = DropBox });
        await rig.SeedAsync("kept", "kept");
        await rig.SeedAsync("other", "other");
        await using RawSftp sftp = await RawSftp.StartAsync(rig, version: posix ? 3u : 5u);
        Task<StatusCode> Rename(string from, string to) => posix
            ? sftp.StatusAsync(PacketType.Extended, p => p.String("posix-rename@openssh.com").String(from).String(to))
            : sftp.StatusAsync(PacketType.Rename, p => p.String(from).String(to).UInt32(1));

        Assert.Equal(StatusCode.PermissionDenied, await Rename("other", "kept"));
        Assert.Equal(StatusCode.Ok, await Rename("other", "moved"));
        Assert.Equal("kept", await rig.ReadAsync("kept"));
    }

    [Fact]
    public async Task WebDavPutMoveAndCopy()
    {
        await using var rig = new WebDavRig();
        Assert.Equal(201, await rig.Status("PUT", "/kept", "kept"));
        Assert.Equal(201, await rig.Status("PUT", "/new", "new", "dropbox"));
        Assert.Equal(201, await rig.Status("MKCOL", "/folder"));

        Assert.Equal(403, await rig.Status("PUT", "/kept", "replaced", "dropbox"));
        foreach (string method in (string[])["MOVE", "COPY"])
        {
            Assert.Equal(403, await rig.Status(method, "/new", null, "dropbox", ("Destination", rig.Url("/kept"))));
            Assert.Equal(403, await rig.Status(method, "/new", null, "dropbox", ("Destination", rig.Url("/folder"))));
        }

        Assert.Equal(201, await rig.Status("COPY", "/new", null, "dropbox", ("Destination", rig.Url("/copy"))));
        Assert.Equal(201, await rig.Status("MOVE", "/new", null, "dropbox", ("Destination", rig.Url("/moved"))));
        Assert.Equal("kept", await rig.Read("/kept"));
        Assert.Equal(["copy", "folder", "kept", "moved"], await rig.Files());
    }

    [Fact]
    public async Task WebDavAnEmptyFileCanBeFilledUnderOnesOwnLock()
    {
        await using var rig = new WebDavRig();
        Assert.Equal(201, await rig.Status("PUT", "/f", "", "dropbox"));
        Assert.Equal(403, await rig.Status("PUT", "/f", "unlocked", "dropbox"));
        string token = await rig.Lock("/f", "dropbox");

        Assert.Equal(204, await rig.Status("PUT", "/f", "content", "dropbox", ("If", $"({token})")));
        Assert.Equal(403, await rig.Status("PUT", "/f", "again", "dropbox", ("If", $"({token})")));
        Assert.Equal("content", await rig.Read("/f"));
    }

    [Fact]
    public async Task S3PutCopyAndMultipartCompletion()
    {
        await using S3Rig rig = await new S3Rig().WithBucketsAsync();
        Assert.Equal(200, (await rig.SendAsync("dropbox", "PUT", "/bkt/kept", "kept")).Status);
        Assert.Equal(200, (await rig.SendAsync("dropbox", "PUT", "/bkt/new", "new")).Status);

        Assert.Equal("AccessDenied", (await rig.SendAsync("dropbox", "PUT", "/bkt/kept", "replaced")).Code);
        Assert.Equal("AccessDenied", (await rig.SendAsync("dropbox", "PUT", "/bkt/kept", (byte[]?)null, ("x-amz-copy-source", "bkt/new"))).Code);
        Assert.Equal(200, (await rig.SendAsync("dropbox", "PUT", "/bkt/copy", (byte[]?)null, ("x-amz-copy-source", "bkt/new"))).Status);

        // The file arrives between the start of the upload and its completion.
        S3Reply created = await rig.SendAsync("dropbox", "POST", "/bkt/big?uploads");
        string id = created.Text.Split("<UploadId>")[1].Split('<')[0];
        S3Reply part = await rig.SendAsync("dropbox", "PUT", $"/bkt/big?partNumber=1&uploadId={id}", "parts");
        string done = $"<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>{part.Headers["ETag"]}</ETag></Part></CompleteMultipartUpload>";
        Assert.Equal(200, (await rig.SendAsync("dropbox", "PUT", "/bkt/big", "first")).Status);
        Assert.Equal("AccessDenied", (await rig.SendAsync("dropbox", "POST", "/bkt/big?uploadId=" + id, done)).Code);
        Assert.Equal("first", (await rig.SendAsync("dropbox", "GET", "/bkt/big")).Text);
        Assert.Equal("AccessDenied", (await rig.SendAsync("dropbox", "POST", "/bkt/kept?uploads")).Code);

        Assert.Equal(204, (await rig.SendAsync("dropbox", "DELETE", "/bkt/big")).Status);
        Assert.Equal(200, (await rig.SendAsync("dropbox", "POST", "/bkt/big?uploadId=" + id, done)).Status);
        Assert.Equal("kept", (await rig.SendAsync("dropbox", "GET", "/bkt/kept")).Text);
    }

    [Theory]
    [InlineData(Permissions.All, 1)]
    [InlineData(DropBox, 2)]
    public async Task As2TheSameNameTwice(Permissions permissions, int files)
    {
        await using As2Bob bob = As2Bob.Start(permissions: permissions, configure: s => s with { OverwriteExisting = true });
        using As2Client client = As2TransportTests.Client(bob.Partner);

        Assert.True((await client.SendAsync(new MemoryStream("first"u8.ToArray()), "order.edi")).IsDelivered);
        Assert.True((await client.SendAsync(new MemoryStream("second"u8.ToArray()), "order.edi")).IsDelivered);

        Assert.Equal(files, (await bob.FilesAsync()).Length);
        Assert.Equal(files == 1 ? "second"u8.ToArray() : "first"u8.ToArray(), await bob.ReadAsync("order.edi"));
    }

    [Fact]
    public async Task ACopyTheServerMakesForASftpClientIsNotADownload()
    {
        var rig = Rooted(new Rig());
        await rig.SeedAsync("a", "copy me");
        await rig.SeedAsync("empty", "");
        await using RawSftp sftp = await RawSftp.StartAsync(rig);
        foreach (string source in (string[])["a", "empty"])
        {
            byte[] from = await sftp.OpenAsync(source, OpenFlags.Read);
            byte[] to = await sftp.OpenAsync(source + ".copy", OpenFlags.Write | OpenFlags.Create | OpenFlags.Truncate);
            Assert.Equal(StatusCode.Ok, await sftp.StatusAsync(PacketType.Extended, p => p.String("copy-data").Bytes(from).UInt64(0).UInt64(0).Bytes(to).UInt64(0)));
            Assert.Equal(StatusCode.Ok, await sftp.CloseAsync(to));
            Assert.Equal(StatusCode.Ok, await sftp.CloseAsync(from));
        }

        Assert.Equal("copy me", await rig.ReadAsync("a.copy"));
        Assert.Empty(rig.Downloads);
    }
}
