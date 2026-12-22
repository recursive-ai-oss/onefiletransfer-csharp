using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Auditing;
using RecursiveAI.OneFileTransfer.Limits;
using RecursiveAI.OneFileTransfer.Sessions;
using RecursiveAI.OneFileTransfer.Stores;
using static OneFileTransfer.Tests.Rig;

namespace OneFileTransfer.Tests;

public class SessionTests
{
    [Fact]
    public async Task ACompleteUploadCommitsAndRaisesOneEvent()
    {
        var rig = new Rig();
        await using TransferSession session = await rig.LoginAsync();
        await using (FileUpload upload = await session.OpenUploadAsync(P("a.txt")))
        {
            await upload.WriteAsync("hel"u8.ToArray());
            Assert.False(await rig.ExistsAsync("alice/a.txt"));
            await upload.WriteAsync("lo"u8.ToArray());
            await upload.CompleteAsync();
            await Assert.ThrowsAsync<InvalidOperationException>(async () => await upload.CompleteAsync());
            await upload.AbortAsync();
        }

        Assert.Equal("hello", await rig.ReadAsync("alice/a.txt"));
        Assert.Equal(["upload /a.txt"], rig.EventsOf("upload"));
        Assert.Single(rig.Audit, a => a is { Action: AuditAction.Upload, Outcome: AuditOutcome.Succeeded, Bytes: 5 });
    }

    [Fact]
    public async Task AnAbortedUploadLeavesNothingAndRaisesNothing()
    {
        var rig = new Rig();
        await using (TransferSession session = await rig.LoginAsync())
        {
            await using (FileUpload disposed = await session.OpenUploadAsync(P("a.txt")))
            {
                await disposed.WriteAsync("partial"u8.ToArray());
            }

            // Left open: ending the session discards it.
            FileUpload open = await session.OpenUploadAsync(P("b.txt"));
            await open.WriteAsync("partial"u8.ToArray());
        }

        Assert.False(await rig.ExistsAsync("alice"));
        Assert.Equal(0, rig.Store.UsedBytes);
        Assert.Empty(rig.EventsOf("upload"));
        Assert.Equal(2, rig.Audit.Count(a => a is { Action: AuditAction.Upload, Outcome: AuditOutcome.Aborted }));
    }

    [Fact]
    public async Task ABrokenSourceStreamOrAShortBodyCannotCommit()
    {
        var rig = new Rig();
        await using TransferSession session = await rig.LoginAsync();
        await using (FileUpload upload = await session.OpenUploadAsync(P("a")))
        {
            await Assert.ThrowsAsync<TransferProtocolException>(async () => await upload.CopyFromAsync(new FailingStream()));
            await Assert.ThrowsAsync<TransferProtocolException>(async () => await upload.CompleteAsync());
        }

        await using (FileUpload upload = await session.OpenUploadAsync(P("b"), new UploadOptions { ExpectedLength = 10 }))
        {
            await upload.WriteAsync("short"u8.ToArray());
            await Assert.ThrowsAsync<TransferProtocolException>(async () => await upload.CompleteAsync());
        }

        Assert.Equal(0, rig.Store.UsedBytes);
        Assert.Empty(rig.EventsOf("upload"));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task APreCommitRejectionLeavesNoObject(bool hookThrows)
    {
        string? seen = null;
        var rig = new Rig(preCommit: async e =>
        {
            await using Stream content = await e.OpenReadAsync();
            seen = await new StreamReader(content).ReadToEndAsync();
            return hookThrows ? throw new InvalidOperationException("scanner down") : false;
        });
        await rig.SeedAsync("alice/a.txt", "old");
        await using TransferSession session = await rig.LoginAsync();

        await Assert.ThrowsAsync<UploadRejectedException>(() => UploadAsync(session, "a.txt", "virus"));

        Assert.Equal("virus", seen);
        Assert.Equal("old", await rig.ReadAsync("alice/a.txt"));
        Assert.Equal(3, rig.Store.UsedBytes);
        Assert.Empty(rig.EventsOf("upload"));
        Assert.Contains(rig.Audit, a => a is { Action: AuditAction.Upload, Outcome: AuditOutcome.Denied });
    }

    [Theory]
    [InlineData("../bob/secret")]
    [InlineData("..")]
    [InlineData("a\0")]
    [InlineData("..\\bob")]
    [InlineData("C:/x")]
    [InlineData("//host/share")]
    [InlineData("dir/CON")]
    public async Task EscapesAreRefusedAndAudited(string attempt)
    {
        var rig = new Rig();
        await using TransferSession session = await rig.LoginAsync();

        Assert.Throws<PermissionDeniedException>(() => session.Resolve(VirtualPath.Root, attempt));
        Assert.Throws<PermissionDeniedException>(() => session.ResolveName(attempt));

        Assert.Equal(2, rig.Audit.Count(a => a is { Action: AuditAction.ResolvePath, Outcome: AuditOutcome.Denied, UserName: "alice" }));
        Assert.DoesNotContain(rig.Audit, a => a.Path?.Any(char.IsControl) == true);
    }

    [Fact]
    public async Task AnAbsolutePathStaysInsideTheUsersRoot()
    {
        var rig = new Rig();
        await rig.SeedAsync("etc/passwd", "store root");
        await rig.SeedAsync("bob/secret", "bob");
        await using TransferSession session = await rig.LoginAsync();

        Assert.Null(await session.StatAsync(session.Resolve(VirtualPath.Root, "/etc/passwd")));
        await UploadAsync(session, "/bob", "mine");

        Assert.Equal("mine", await rig.ReadAsync("alice/bob"));
        Assert.Equal("bob", await rig.ReadAsync("bob/secret"));
        Assert.Throws<PermissionDeniedException>(() => session.ResolveName("/etc/passwd"));
    }

    public static TheoryData<string, Permissions> Operations() => new()
    {
        { "download", Permissions.Read },
        { "upload", Permissions.Write },
        { "append", Permissions.Write | Permissions.Overwrite },
        { "delete", Permissions.Delete },
        { "rmdir", Permissions.Delete },
        { "list", Permissions.List },
        { "enumerate", Permissions.List },
        { "mkdir", Permissions.CreateDirectory },
        { "rename", Permissions.Write | Permissions.Delete },
        { "copy", Permissions.Read | Permissions.Write },
        { "copydir", Permissions.Read | Permissions.Write | Permissions.CreateDirectory },
        { "mtime", Permissions.Write },
        { "multipart", Permissions.Write },
        { "resumelength", Permissions.Write },
    };

    [Theory]
    [MemberData(nameof(Operations))]
    public async Task EachOperationNeedsItsPermissions(string operation, Permissions needed)
    {
        // Allowed with exactly what it needs.
        var allowed = new Rig { Permissions = needed };
        await SeedTreeAsync(allowed);
        await using (TransferSession session = await allowed.LoginAsync())
        {
            await RunAsync(session, operation);
        }

        // Denied with everything but any one of them.
        foreach (Permissions one in Enum.GetValues<Permissions>().Where(p => int.IsPow2((int)p) && (needed & p) != 0))
        {
            var denied = new Rig { Permissions = Permissions.All & ~one };
            await SeedTreeAsync(denied);
            long before = denied.Store.UsedBytes;
            await using TransferSession session = await denied.LoginAsync();
            await Assert.ThrowsAsync<PermissionDeniedException>(() => RunAsync(session, operation));
            Assert.Equal(before, denied.Store.UsedBytes);
            Assert.True(await denied.ExistsAsync("alice/f"));
            Assert.Contains(denied.Audit, a => a is { Outcome: AuditOutcome.Denied, Detail: "permission" });
        }
    }

    [Fact]
    public async Task StatAndDirectoryChecksHaveTheirOwnRules()
    {
        var rig = new Rig { Permissions = Permissions.Write };
        await SeedTreeAsync(rig);
        await using TransferSession dropBox = await rig.LoginAsync();
        Assert.True(await dropBox.DirectoryExistsAsync(P("d")));

        // Refused whether or not the file exists, so a drop box does not reveal names.
        await Assert.ThrowsAsync<PermissionDeniedException>(async () => await dropBox.StatAsync(P("f")));
        await Assert.ThrowsAsync<PermissionDeniedException>(async () => await dropBox.StatAsync(P("missing")));

        rig.Permissions = Permissions.None;
        await using TransferSession nobody = await rig.LoginAsync();
        await Assert.ThrowsAsync<PermissionDeniedException>(async () => await nobody.DirectoryExistsAsync(P("d")));
        await Assert.ThrowsAsync<PermissionDeniedException>(async () => await nobody.GetSpaceAsync());
    }

    [Fact]
    public async Task DownloadsReportCompletionOnceAndAbandonmentNotAtAll()
    {
        var rig = new Rig();
        await rig.SeedAsync("alice/f", "0123456789");
        await using TransferSession session = await rig.LoginAsync();

        await using (FileDownload download = await session.OpenDownloadAsync(P("f")))
        {
            await using Stream part = await download.OpenReadAsync(new ByteRange(2, 3));
            Assert.Equal("234", await new StreamReader(part).ReadToEndAsync());
            await download.CompleteAsync();
            await download.CompleteAsync();
        }

        await using (await session.OpenDownloadAsync(P("f")))
        {
        }

        Assert.Equal(["download /f 3"], rig.EventsOf("download"));
        Assert.Single(rig.Audit, a => a is { Action: AuditAction.Download, Outcome: AuditOutcome.Aborted });
        await Assert.ThrowsAsync<PathNotFoundException>(async () => await session.OpenDownloadAsync(P("missing")));
    }

    [Fact]
    public async Task ARenameRaisesOneEventForAFileOrAWholeDirectory()
    {
        var rig = new Rig();
        await SeedTreeAsync(rig);
        await using TransferSession session = await rig.LoginAsync();

        await session.RenameAsync(P("f"), P("g"));
        await session.RenameAsync(P("d"), P("e"));

        Assert.Equal(["rename /f /g", "rename /d /e"], rig.EventsOf("rename"));
        Assert.Empty(rig.EventsOf("upload"));
        Assert.Empty(rig.EventsOf("delete"));
        Assert.Equal("two", await rig.ReadAsync("alice/e/sub/y"));
        Assert.False(await rig.ExistsAsync("alice/d"));
        Assert.False(await rig.ExistsAsync("alice/f"));
        await Assert.ThrowsAsync<PathConflictException>(async () => await session.RenameAsync(P("e"), P("e/sub/z")));
        await Assert.ThrowsAsync<PathConflictException>(async () => await session.RenameAsync(P("/"), P("x")));
        await Assert.ThrowsAsync<PathNotFoundException>(async () => await session.RenameAsync(P("g"), P("nowhere/g")));
        await UploadAsync(session, "h", "h");
        await Assert.ThrowsAsync<PathConflictException>(async () => await session.RenameAsync(P("g"), P("h")));
        await session.RenameAsync(P("g"), P("h"), overwrite: true);
        Assert.Equal("zero", await rig.ReadAsync("alice/h"));
    }

    [Fact]
    public async Task ListingPagesAndHidesTheUsersPrefix()
    {
        var rig = new Rig(new TransferLimits { MaxListPageSize = 7, MaxListEntries = 40 });
        for (int i = 0; i < 20; i++)
        {
            await rig.SeedAsync($"alice/f{i:D2}", "x");
            await rig.SeedAsync($"alice/d{i:D2}/inner", "x");
        }

        await using TransferSession session = await rig.LoginAsync();
        List<FileEntry> entries = [];
        int pages = 0;
        string? token = null;
        do
        {
            ListPage page = await session.ListAsync(VirtualPath.Root, new ListRequest { ContinuationToken = token, PageSize = 1000 });
            Assert.InRange(page.Entries.Count, 0, 7);
            entries.AddRange(page.Entries);
            token = page.ContinuationToken;
            pages++;
        }
        while (token is not null);

        Assert.Equal(6, pages);
        Assert.Equal(40, entries.Count);
        Assert.Equal(20, entries.Count(e => e.IsDirectory));
        Assert.Equal("/d00", entries[0].Path.Value);
        Assert.Equal(entries.Select(e => e.Path.Value + (e.IsDirectory ? "/" : "")).Order(StringComparer.Ordinal), entries.Select(e => e.Path.Value + (e.IsDirectory ? "/" : "")));

        Assert.Equal(40, await CountAsync(session, recursive: false));
        await rig.SeedAsync("alice/one-more", "x");
        await Assert.ThrowsAsync<LimitExceededException>(() => CountAsync(session, recursive: false));
        await Assert.ThrowsAsync<PathNotFoundException>(async () => await session.ListAsync(P("missing")));
        await Assert.ThrowsAsync<PathNotFoundException>(async () => await session.ListAsync(P("one-more")));
    }

    [Fact]
    public async Task DirectoriesBehaveLikeDirectoriesOverFlatKeys()
    {
        var rig = new Rig();
        await using TransferSession session = await rig.LoginAsync();
        Assert.Empty((await session.ListAsync(VirtualPath.Root)).Entries);
        await session.CreateDirectoryAsync(P("d"));
        Assert.True((await session.StatAsync(P("d")))!.IsDirectory);
        Assert.Empty((await session.ListAsync(P("d"))).Entries);
        await Assert.ThrowsAsync<PathConflictException>(async () => await session.CreateDirectoryAsync(P("d")));
        await Assert.ThrowsAsync<PathNotFoundException>(async () => await session.CreateDirectoryAsync(P("x/y")));
        await Assert.ThrowsAsync<PathNotFoundException>(() => UploadAsync(session, "x/y", "no parent"));
        await Assert.ThrowsAsync<PathConflictException>(() => UploadAsync(session, "d", "over a directory"));

        // A directory stays after its last file goes if it was made; one implied by a key does not.
        await UploadAsync(session, "d/f", "1");
        await UploadAsync(session, "k/l/m", "1", new UploadOptions { CreateParents = true });
        await Assert.ThrowsAsync<PathConflictException>(async () => await session.DeleteDirectoryAsync(P("d")));
        await Assert.ThrowsAsync<PathConflictException>(() => UploadAsync(session, "d/f/g", "under a file", new UploadOptions { CreateParents = true }));
        await Assert.ThrowsAsync<PathNotFoundException>(async () => await session.DeleteFileAsync(P("d")));
        await session.DeleteFileAsync(P("d/f"));
        await session.DeleteFileAsync(P("k/l/m"));
        Assert.True(await session.DirectoryExistsAsync(P("d")));
        Assert.False(await session.DirectoryExistsAsync(P("k")));
        await session.DeleteDirectoryAsync(P("d"));
        Assert.Equal(0, rig.Store.UsedBytes);
    }

    [Fact]
    public async Task RecursiveDeleteAndCopyCoverTheTree()
    {
        var rig = new Rig();
        await SeedTreeAsync(rig);
        await using TransferSession session = await rig.LoginAsync();
        await session.CreateDirectoryAsync(P("d/empty"));

        await session.CopyAsync(P("d"), P("c"));
        Assert.Equal("two", await rig.ReadAsync("alice/c/sub/y"));
        Assert.True(await rig.ExistsAsync("alice/c/empty"));

        await session.DeleteDirectoryAsync(P("d"), recursive: true);
        Assert.False(await rig.ExistsAsync("alice/d"));
        Assert.Equal(["delete /d"], rig.EventsOf("delete"));
        await Assert.ThrowsAsync<PathConflictException>(async () => await session.DeleteDirectoryAsync(VirtualPath.Root, recursive: true));
    }

    [Fact]
    public async Task ARecursiveDeleteOverTheLimitDestroysNothing()
    {
        var rig = new Rig(new TransferLimits { MaxListEntries = 1 });
        await SeedTreeAsync(rig);
        await using TransferSession session = await rig.LoginAsync();
        await Assert.ThrowsAsync<LimitExceededException>(async () => await session.DeleteDirectoryAsync(P("d"), recursive: true));
        Assert.True(await rig.ExistsAsync("alice/d/x"));
        Assert.True(await rig.ExistsAsync("alice/d/sub/y"));
    }

    [Fact]
    public async Task AppendRestartAndResumeContinueAFile()
    {
        var rig = new Rig();
        await using TransferSession session = await rig.LoginAsync();
        await UploadAsync(session, "f", "abc");
        await UploadAsync(session, "f", "def", new UploadOptions { Append = true });
        await UploadAsync(session, "f", "X", new UploadOptions { RestartAt = 2 });
        Assert.Equal("abX", await rig.ReadAsync("alice/f"));
        await Assert.ThrowsAsync<TransferProtocolException>(() => UploadAsync(session, "f", "X", new UploadOptions { RestartAt = 99 }));
        await Assert.ThrowsAsync<PathConflictException>(() => UploadAsync(session, "f", "X", new UploadOptions { Overwrite = false }));

        FileUpload interrupted = await session.OpenUploadAsync(P("g"));
        await interrupted.WriteAsync("first "u8.ToArray());
        await Assert.ThrowsAsync<TransferProtocolException>(async () => await interrupted.CopyFromAsync(new FailingStream()));
        await interrupted.SuspendAsync();
        Assert.False(await rig.ExistsAsync("alice/g"));
        Assert.Equal(6, await session.GetResumeLengthAsync(P("g")));

        await using (FileUpload resumed = (await session.ResumeUploadAsync(P("g")))!)
        {
            Assert.Equal(6, resumed.Length);
            await resumed.WriteAsync("second"u8.ToArray());
            await resumed.CompleteAsync();
        }

        Assert.Equal("first second", await rig.ReadAsync("alice/g"));
        Assert.Null(await session.ResumeUploadAsync(P("g")));
        Assert.Single(rig.EventsOf("upload"), "upload /g");
    }

    [Fact]
    public async Task AThrowingHandlerDoesNotFailTheUpload()
    {
        var errors = new List<Exception>();
        var host = new TransferHost(new TransferHostSettings
        {
            Authenticator = RecursiveAI.OneFileTransfer.Users.CallbackAuthenticator.Passwords((n, _) => new User(n, Storage.Memory())),
            Events = new() { OnUpload = (_, _) => throw new InvalidOperationException(), OnHandlerError = errors.Add },
        });
        await using TransferSession session = await host.LoginAsync(new RecursiveAI.OneFileTransfer.Users.PasswordCredential("a", "b"), Connection());
        FileEntry entry = await UploadAsync(session, "f", "x");
        Assert.Equal(1, entry.Length);
        Assert.Single(errors);
    }

    private static async Task<int> CountAsync(TransferSession session, bool recursive)
    {
        int count = 0;
        await foreach (FileEntry _ in session.EnumerateAsync(VirtualPath.Root, recursive))
        {
            count++;
        }

        return count;
    }

    private static async Task SeedTreeAsync(Rig rig)
    {
        await rig.SeedAsync("alice/f", "zero");
        await rig.SeedAsync("alice/d/x", "one");
        await rig.SeedAsync("alice/d/sub/y", "two");
        await rig.Store.CreateDirectoryAsync(P("alice/emptydir"));
    }

    private static async Task RunAsync(TransferSession session, string operation)
    {
        switch (operation)
        {
            case "download":
                await using (await session.OpenDownloadAsync(P("f")))
                {
                }

                break;
            case "upload":
                await UploadAsync(session, "new", "data");
                break;
            case "append":
                await UploadAsync(session, "f", "more", new UploadOptions { Append = true });
                break;
            case "delete":
                await session.DeleteFileAsync(P("f"));
                break;
            case "rmdir":
                await session.DeleteDirectoryAsync(P("emptydir"));
                break;
            case "list":
                await session.ListAsync(VirtualPath.Root);
                break;
            case "enumerate":
                await CountAsync(session, recursive: true);
                break;
            case "mkdir":
                await session.CreateDirectoryAsync(P("made"));
                break;
            case "rename":
                await session.RenameAsync(P("f"), P("renamed"));
                break;
            case "copy":
                await session.CopyAsync(P("f"), P("copied"));
                break;
            case "copydir":
                await session.CopyAsync(P("d"), P("copied"));
                break;
            case "mtime":
                await session.SetLastModifiedAsync(P("f"), DateTimeOffset.UnixEpoch);
                break;
            case "multipart":
                await session.CreateMultipartUploadAsync(P("m"));
                break;
            case "resumelength":
                await session.GetResumeLengthAsync(P("f"));
                break;
            default:
                throw new ArgumentOutOfRangeException(nameof(operation));
        }
    }

    private sealed class FailingStream : MemoryStream
    {
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            throw new IOException("connection reset");
    }
}
