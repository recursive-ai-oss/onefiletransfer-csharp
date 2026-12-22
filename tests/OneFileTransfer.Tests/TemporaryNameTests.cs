using System.Net.Sockets;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Auditing;
using RecursiveAI.OneFileTransfer.Events;
using RecursiveAI.OneFileTransfer.Sftp;
using RecursiveAI.OneFileTransfer.Stores;

namespace OneFileTransfer.Tests;

/// <summary>Uploads under a temporary name, renamed to their own when complete.</summary>
public sealed class TemporaryNameTests
{
    private const OpenFlags Put = OpenFlags.Write | OpenFlags.Create | OpenFlags.Truncate;

    // What the pre-commit hook was shown: the path and the content.
    private sealed class Hook
    {
        public List<string> Seen { get; } = [];

        public Func<string, bool> Accepts { get; set; } = static _ => true;

        public Func<Task>? Meanwhile { get; set; }

        public async ValueTask<bool> RunAsync(PreCommitEvent upload)
        {
            var content = new MemoryStream();
            await using (Stream stream = await upload.OpenReadAsync())
            {
                await stream.CopyToAsync(content);
            }

            Seen.Add($"{upload.Path} {Encoding.UTF8.GetString(content.ToArray())}");
            if (Meanwhile is { } meanwhile)
            {
                await meanwhile();
            }

            return Accepts(upload.Path.Value);
        }
    }

    private static Rig NewRig(Hook? hook = null, MemoryFileStore? store = null, IReadOnlyList<string>? suffixes = null)
    {
        var rig = new Rig(preCommit: hook is null ? null : hook.RunAsync, temporaryUploadSuffixes: suffixes);
        rig.UseStorage(Storage.Custom(store ?? rig.Store, ""));
        return rig;
    }

    private static async Task PutAsync(RawSftp sftp, string path, string content)
    {
        byte[] handle = await sftp.OpenAsync(path, Put);
        Assert.Equal(StatusCode.Ok, await sftp.WriteAsync(handle, 0, content));
        Assert.Equal(StatusCode.Ok, await sftp.CloseAsync(handle));
    }

    private static Task<StatusCode> RenameAsync(RawSftp sftp, string from, string to) =>
        sftp.StatusAsync(PacketType.Rename, p => p.String(from).String(to));

    private static Task<StatusCode> RemoveAsync(RawSftp sftp, string path) => sftp.StatusAsync(PacketType.Remove, p => p.String(path));

    // WinSCP's sequence for a file over 100 kB, without and with a file to replace.
    [Theory]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    [InlineData(true, true)]
    public async Task TheUploadIsAnnouncedOnceUnderItsOwnName(bool replaces, bool restarts)
    {
        var hook = new Hook();
        Rig first = NewRig(hook);
        if (replaces)
        {
            await first.SeedAsync("report.csv", "old");
        }

        await using RawSftp uploading = await RawSftp.StartAsync(first);
        await PutAsync(uploading, "/report.csv.filepart", "new");
        Assert.Equal(["/report.csv new"], hook.Seen);
        Assert.Empty(first.EventsOf("upload"));

        // A restart: another host, another connection, the same files.
        Rig second = restarts ? NewRig(hook, first.Store) : first;
        await using RawSftp renaming = restarts ? await RawSftp.StartAsync(second) : uploading;
        if (replaces)
        {
            Assert.Equal(StatusCode.Ok, await RemoveAsync(renaming, "/report.csv"));
        }

        Assert.Equal(StatusCode.Ok, await RenameAsync(renaming, "/report.csv.filepart", "/report.csv"));

        Assert.Equal(["upload /report.csv"], second.EventsOf("upload"));
        Assert.Empty(second.EventsOf("rename"));
        Assert.Equal(["/report.csv new", "/report.csv new"], hook.Seen);
        Assert.Equal("new", await first.ReadAsync("report.csv"));
        Assert.Contains(first.Audit.ToArray(), e => e is { Action: AuditAction.Upload, Outcome: AuditOutcome.Succeeded, Path: "/report.csv.filepart" });
        Assert.Contains(second.Audit.ToArray(), e => e is { Action: AuditAction.Rename, Path: "/report.csv.filepart", TargetPath: "/report.csv" });
    }

    // rclone over SFTP and FTP names its temporary file with eight characters of its own before ".partial".
    [Fact]
    public async Task RclonesTemporaryNameIsRecognised()
    {
        var hook = new Hook();
        Rig rig = NewRig(hook);
        await using RawSftp sftp = await RawSftp.StartAsync(rig);
        await PutAsync(sftp, "report.csv.f45c9460.partial", "new");
        Assert.Equal(StatusCode.Ok, await RenameAsync(sftp, "report.csv.f45c9460.partial", "report.csv"));
        await PutAsync(sftp, "notes.partial", "kept");

        Assert.Equal(["upload /report.csv", "upload /notes.partial"], rig.EventsOf("upload"));
        Assert.Equal("/report.csv new", hook.Seen[0]);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task AnotherFinalNameIsPutToTheHookAgain(bool accepted)
    {
        var hook = new Hook { Accepts = path => accepted || !path.EndsWith(".exe", StringComparison.Ordinal) };
        Rig rig = NewRig(hook);
        await using RawSftp sftp = await RawSftp.StartAsync(rig);
        await PutAsync(sftp, "a.csv.filepart", "data");

        StatusCode renamed = await RenameAsync(sftp, "a.csv.filepart", "a.exe");

        Assert.Equal(["/a.csv data", "/a.exe data"], hook.Seen);
        Assert.Equal(accepted, renamed == StatusCode.Ok);
        Assert.Equal(accepted, await rig.ExistsAsync("a.exe"));
        Assert.Equal(!accepted, await rig.ExistsAsync("a.csv.filepart"));
        Assert.Equal(accepted ? ["upload /a.exe"] : Array.Empty<string>(), rig.EventsOf("upload"));
        Assert.Empty(rig.EventsOf("rename"));
        Assert.Equal(!accepted, rig.Audit.ToArray().Any(e => e is { Action: AuditAction.Rename, Outcome: AuditOutcome.Denied, TargetPath: "/a.exe" }));
    }

    // Two endings show the hook a name that still ends in one, so its answer at upload says nothing about the final name.
    [Fact]
    public async Task ASecondEndingDoesNotGetPastTheHook()
    {
        var hook = new Hook { Accepts = path => !path.EndsWith(".exe", StringComparison.Ordinal) };
        Rig rig = NewRig(hook);
        await using RawSftp sftp = await RawSftp.StartAsync(rig);
        await PutAsync(sftp, "a.exe.filepart.filepart", "data");
        Assert.Equal(StatusCode.Ok, await RenameAsync(sftp, "a.exe.filepart.filepart", "a.exe.filepart"));
        Assert.NotEqual(StatusCode.Ok, await RenameAsync(sftp, "a.exe.filepart", "a.exe"));

        Assert.False(await rig.ExistsAsync("a.exe"));
        Assert.Empty(rig.EventsOf("upload"));
    }

    [Fact]
    public async Task AFileWrittenAgainWhileTheHookReadsItIsNotRenamed()
    {
        var hook = new Hook();
        Rig rig = NewRig(hook);
        await using RawSftp sftp = await RawSftp.StartAsync(rig);
        await PutAsync(sftp, "a.filepart", "checked");
        hook.Meanwhile = () => rig.SeedAsync("a.filepart", "something else");

        Assert.NotEqual(StatusCode.Ok, await RenameAsync(sftp, "a.filepart", "a"));

        Assert.False(await rig.ExistsAsync("a"));
        Assert.Empty(rig.EventsOf("upload"));
    }

    [Fact]
    public async Task ATemporaryFileThatKeepsItsNameIsNeverAnnounced()
    {
        Rig rig = NewRig();
        await using RawSftp sftp = await RawSftp.StartAsync(rig);
        await PutAsync(sftp, "a.filepart", "data");
        Assert.Equal(StatusCode.Ok, await RenameAsync(sftp, "a.filepart", "b.filepart"));

        Assert.Empty(rig.EventsOf("upload"));
        Assert.Equal(["rename /a.filepart /b.filepart"], rig.EventsOf("rename"));
        Assert.Equal("data", await rig.ReadAsync("b.filepart"));
    }

    [Fact]
    public async Task WithNoEndingsATemporaryNameIsAnOrdinaryOne()
    {
        var hook = new Hook();
        Rig rig = NewRig(hook, suffixes: []);
        await using RawSftp sftp = await RawSftp.StartAsync(rig);
        await PutAsync(sftp, "a.filepart", "data");
        Assert.Equal(StatusCode.Ok, await RenameAsync(sftp, "a.filepart", "a"));

        Assert.Equal(["upload /a.filepart"], rig.EventsOf("upload"));
        Assert.Equal(["rename /a.filepart /a"], rig.EventsOf("rename"));
        Assert.Equal(["/a.filepart data"], hook.Seen);
    }

    [Theory]
    [InlineData("")]
    [InlineData("a/b")]
    public void AnEndingThatCannotBePartOfANameIsRefused(string suffix) =>
        Assert.Throws<ArgumentException>(() => NewRig(suffixes: [suffix]));

    // Delete lets the user clear the way itself; replacing still takes Overwrite.
    [Fact]
    public async Task WithoutOverwriteTheSuffixGivesNothingMore()
    {
        Rig rig = NewRig();
        rig.Permissions = Permissions.All & ~Permissions.Overwrite;
        await rig.SeedAsync("f", "old");
        await using RawSftp sftp = await RawSftp.StartAsync(rig);
        await PutAsync(sftp, "f.filepart", "new");

        Assert.NotEqual(StatusCode.Ok, await RenameAsync(sftp, "f.filepart", "f"));
        Assert.Equal("old", await rig.ReadAsync("f"));
        Assert.Equal("new", await rig.ReadAsync("f.filepart"));
        Assert.Empty(rig.EventsOf("upload"));
    }

    // Such a user cannot rename, so the file is announced under the name it has and keeps.
    [Fact]
    public async Task WithoutDeleteTheNameIsAnOrdinaryOne()
    {
        var hook = new Hook();
        Rig rig = NewRig(hook);
        rig.Permissions = Permissions.All & ~(Permissions.Delete | Permissions.Overwrite);
        await rig.SeedAsync("f", "old");
        await using RawSftp sftp = await RawSftp.StartAsync(rig);
        await PutAsync(sftp, "f.filepart", "new");

        Assert.Equal(StatusCode.PermissionDenied, await RemoveAsync(sftp, "f"));
        Assert.Equal(StatusCode.PermissionDenied, await RenameAsync(sftp, "f.filepart", "f"));
        Assert.Equal("old", await rig.ReadAsync("f"));
        Assert.Equal(["upload /f.filepart"], rig.EventsOf("upload"));
        Assert.Equal(["/f.filepart new"], hook.Seen);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task OverFtpTheUploadIsAnnouncedWhenItGetsItsName(bool restarts)
    {
        var hook = new Hook();
        Rig first = NewRig(hook);
        await first.SeedAsync("report.csv", "old");
        await using var firstServer = new FtpRig(first);
        using FtpProbe uploading = await firstServer.LoginAsync();
        await uploading.UploadAsync("STOR report.csv.filepart", "new");
        Assert.Empty(first.EventsOf("upload"));

        Rig second = restarts ? NewRig(hook, first.Store) : first;
        await using var secondServer = new FtpRig(second);
        using FtpProbe ftp = await secondServer.LoginAsync();
        await ftp.ExpectAsync("DELE report.csv", 250);
        await ftp.ExpectAsync("RNFR report.csv.filepart", 350);
        await ftp.ExpectAsync("RNTO report.csv", 250);

        Assert.Equal(["upload /report.csv"], second.EventsOf("upload"));
        Assert.Equal(["/report.csv new", "/report.csv new"], hook.Seen);
        Assert.Equal("new", await first.ReadAsync("report.csv"));
    }

    [Fact]
    public async Task OverFtpARefusedNameLeavesTheFileWhereItWas()
    {
        var hook = new Hook { Accepts = path => !path.EndsWith(".exe", StringComparison.Ordinal) };
        Rig rig = NewRig(hook);
        await using var server = new FtpRig(rig);
        using FtpProbe ftp = await server.LoginAsync();
        await ftp.UploadAsync("STOR a.filepart", "data");
        await ftp.ExpectAsync("RNFR a.filepart", 350);
        await ftp.ExpectAsync("RNTO a.exe", 550);

        Assert.Equal("data", await rig.ReadAsync("a.filepart"));
        Assert.False(await rig.ExistsAsync("a.exe"));
        Assert.Empty(rig.EventsOf("upload"));
    }

    private static (string, string) To(WebDavRig rig, string path) => ("Destination", rig.Url(path));

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task OverWebDavTheUploadIsAnnouncedWhenItGetsItsName(bool restarts)
    {
        var store = new MemoryFileStore();
        var seen = new List<string>();
        ValueTask<bool> See(PreCommitEvent upload)
        {
            seen.Add(upload.Path.Value);
            return ValueTask.FromResult(true);
        }

        await using var first = new WebDavRig(See, store: store);
        Assert.Equal(201, await first.Status("PUT", "/report.csv", "old"));
        Assert.Equal(201, await first.Status("PUT", "/report.csv.filepart", "new"));
        Assert.Equal(["/report.csv"], first.Uploads);

        await using WebDavRig second = new(See, store: store);
        WebDavRig rig = restarts ? second : first;
        Assert.Equal(204, await rig.Status("DELETE", "/report.csv"));
        Assert.Equal(201, await rig.Status("MOVE", "/report.csv.filepart", headers: To(rig, "/report.csv")));

        Assert.Equal(restarts ? ["/report.csv"] : ["/report.csv", "/report.csv"], rig.Uploads);
        Assert.Equal(["/report.csv", "/report.csv", "/report.csv"], seen);
        Assert.Equal("new", await rig.Read("/report.csv"));
    }

    [Fact]
    public async Task OverWebDavARefusedNameAndAUserWithoutOverwriteLeaveBothFiles()
    {
        await using var rig = new WebDavRig(upload => ValueTask.FromResult(!upload.Path.Value.EndsWith(".exe", StringComparison.Ordinal)));
        Assert.Equal(201, await rig.Status("PUT", "/f", "old"));
        Assert.Equal(201, await rig.Status("PUT", "/f.filepart", "new"));

        Assert.Equal(403, await rig.Status("MOVE", "/f.filepart", headers: To(rig, "/f.exe")));
        Assert.Equal(403, await rig.Status("MOVE", "/f.filepart", user: "dropbox", headers: To(rig, "/f")));

        Assert.Equal("old", await rig.Read("/f"));
        Assert.Equal("new", await rig.Read("/f.filepart"));
        Assert.Equal(["/f"], rig.Uploads);
    }

    [Fact]
    public async Task OverWebDavNoEndingsAndUnrenamedFiles()
    {
        await using var rig = new WebDavRig();
        Assert.Equal(201, await rig.Status("PUT", "/a.filepart", "data"));
        Assert.Empty(rig.Uploads);

        await using var off = new WebDavRig(temporaryUploadSuffixes: []);
        Assert.Equal(201, await off.Status("PUT", "/a.filepart", "data"));
        Assert.Equal(201, await off.Status("MOVE", "/a.filepart", headers: To(off, "/a")));
        Assert.Equal(["/a.filepart"], off.Uploads);
    }
}
