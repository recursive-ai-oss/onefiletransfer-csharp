using System.Buffers.Binary;
using System.Diagnostics;
using System.Security.Cryptography;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Limits;
using RecursiveAI.OneFileTransfer.Sessions;
using RecursiveAI.OneFileTransfer.Stores;
using RecursiveAI.OneFileTransfer.Users;

namespace OneFileTransfer.Tests;

public sealed partial class LocalFileStoreTests : IDisposable
{
    private readonly string _base = Path.Join(Path.GetTempPath(), "oft-local-" + Guid.NewGuid().ToString("N"));
    private readonly string _root;
    private readonly string _outside;
    private readonly LocalFileStore _store;

    public LocalFileStoreTests()
    {
        _root = Path.Join(_base, "root");
        _outside = Path.Join(_base, "outside");
        Directory.CreateDirectory(_root);
        Directory.CreateDirectory(_outside);
        File.WriteAllText(Path.Join(_outside, "secret.txt"), "secret");
        _store = new LocalFileStore(_root);
    }

    public void Dispose()
    {
        // Links first, so that nothing is deleted through one.
        foreach (string link in Links(_base))
        {
            if (Directory.Exists(link))
            {
                Directory.Delete(link);
            }
            else
            {
                File.Delete(link);
            }
        }

        Directory.Delete(_base, recursive: true);
    }

    private static List<string> Links(string directory)
    {
        List<string> found = [];
        foreach (FileSystemInfo info in new DirectoryInfo(directory).EnumerateFileSystemInfos("*", new EnumerationOptions { AttributesToSkip = 0 }))
        {
            if ((info.Attributes & FileAttributes.ReparsePoint) != 0)
            {
                found.Add(info.FullName);
            }
            else if (info is DirectoryInfo)
            {
                found.AddRange(Links(info.FullName));
            }
        }

        return found;
    }

    private static VirtualPath P(string path) => VirtualPath.Parse(path);

    private static MemoryStream Bytes(string text) => new(Encoding.UTF8.GetBytes(text));

    private Task<FileEntry> PutAsync(string path, string content) => _store.UploadAsync(P(path), Bytes(content));

    private async Task<string> ReadAsync(string path, ByteRange range = default)
    {
        var buffer = new MemoryStream();
        await _store.DownloadAsync(P(path), buffer, range);
        return Encoding.UTF8.GetString(buffer.ToArray());
    }

    private async Task<IFileUpload> BeginAsync(string path, string content, bool overwrite = true)
    {
        IFileUpload upload = await _store.BeginWriteAsync(P(path), new FileWriteOptions { Overwrite = overwrite });
        await upload.WriteAsync(Encoding.UTF8.GetBytes(content));
        return upload;
    }

    private static async Task<List<string>> ListAsync(IFileStore store, string directory, bool recursive = false, int pageSize = 1000)
    {
        List<string> entries = [];
        string? token = null;
        do
        {
            ListPage page = await store.ListAsync(P(directory), new ListRequest { Recursive = recursive, PageSize = pageSize, ContinuationToken = token });
            entries.AddRange(page.Entries.Select(e => e.Path.Value + (e.IsDirectory ? "/" : "") + " " + e.Length));
            token = page.ContinuationToken;
        }
        while (token is not null);
        return entries;
    }

    private string[] Reserved() => Directory.GetFiles(_root, ".~oft-*", new EnumerationOptions { RecurseSubdirectories = true, AttributesToSkip = 0 });

    [Fact]
    public async Task CommitPublishesAndAbortLeavesNothing()
    {
        await using (IFileUpload upload = await BeginAsync("/a/b/new.txt", "hello"))
        {
            Assert.Null(await _store.StatAsync(P("/a")));
            Assert.Empty(await ListAsync(_store, "/", recursive: true));
            Assert.Single(Reserved());
            FileEntry entry = await upload.CommitAsync();
            Assert.Equal(5, entry.Length);
            Assert.Equal("/a/b/new.txt", entry.Path.Value);
        }

        Assert.Equal("hello", await ReadAsync("/a/b/new.txt"));
        await using (await BeginAsync("/a/b/new.txt", "replacement"))
        {
            Assert.Equal("hello", await ReadAsync("/a/b/new.txt"));
        }

        Assert.Equal("hello", await ReadAsync("/a/b/new.txt"));
        Assert.Empty(Reserved());
    }

    [Fact]
    public async Task StagedContentCanBeReadBeforeCommit()
    {
        await using IFileUpload upload = await _store.BeginWriteAsync(P("/s.txt"), new FileWriteOptions { Inspectable = true });
        await upload.WriteAsync("staged"u8.ToArray());
        await using (Stream staged = await upload.OpenStagedAsync())
        {
            Assert.Equal("staged", await new StreamReader(staged).ReadToEndAsync());
        }

        await Assert.ThrowsAsync<InvalidOperationException>(async () => await upload.WriteAsync("x"u8.ToArray()));
        Assert.Null(await _store.StatAsync(P("/s.txt")));
        await upload.CommitAsync();
        Assert.Equal("staged", await ReadAsync("/s.txt"));
    }

    [Fact]
    public async Task RangesAndDownloadsSurviveAReplacement()
    {
        await PutAsync("/r.txt", "0123456789");
        Assert.Equal("234", await ReadAsync("/r.txt", new ByteRange(2, 3)));
        Assert.Equal("89", await ReadAsync("/r.txt", new ByteRange(8, 100)));
        Assert.Equal("", await ReadAsync("/r.txt", new ByteRange(20)));
        await using Stream open = await _store.OpenReadAsync(P("/r.txt"));
        await PutAsync("/r.txt", "new");
        Assert.Equal("0123456789", await new StreamReader(open).ReadToEndAsync());
        Assert.Equal("new", await ReadAsync("/r.txt"));
        await Assert.ThrowsAsync<PathNotFoundException>(async () => await _store.OpenReadAsync(P("/none")));
        await Assert.ThrowsAsync<PathNotFoundException>(async () => await _store.OpenReadAsync(P("/")));
    }

    [Fact]
    public async Task NoOverwriteIsDecidedAtCommitAndOneOfManyWins()
    {
        List<IFileUpload> uploads = [];
        for (int i = 0; i < 32; i++)
        {
            uploads.Add(await BeginAsync("/race", i.ToString(System.Globalization.CultureInfo.InvariantCulture), overwrite: false));
        }

        // Each from its own store on the same directory, so a store's own lock cannot be what decides.
        for (int i = 0; i < 32; i++)
        {
            uploads.Add(await new LocalFileStore(_root).BeginWriteAsync(P("/race"), new FileWriteOptions { Overwrite = false }));
        }

        bool[] won = await Task.WhenAll(uploads.Select(upload => Task.Run(async () =>
        {
            try
            {
                await upload.CommitAsync();
                return true;
            }
            catch (PathConflictException)
            {
                return false;
            }
            finally
            {
                await upload.DisposeAsync();
            }
        })));

        Assert.Single(won, w => w);
        Assert.Empty(Reserved());
        await Assert.ThrowsAsync<PathConflictException>(async () => await BeginAsync("/race", "late", overwrite: false));
    }

    [Fact]
    public async Task SuspendedUploadsResumeOnceAndFollowTheirDirectory()
    {
        IResumableUpload upload = (IResumableUpload)await BeginAsync("/d/big.bin", "first ", overwrite: false);
        await upload.SuspendAsync("o");
        Assert.Equal(6, await _store.GetSuspendedLengthAsync(P("/d/big.bin"), "o"));
        Assert.Empty(await ListAsync(_store, "/", recursive: true));

        // The parent appears after the upload was set aside.
        await _store.CreateDirectoryAsync(P("/d"));
        Assert.Equal(6, await _store.GetSuspendedLengthAsync(P("/d/big.bin"), "o"));

        var restarted = new LocalFileStore(_root);
        await using (IResumableUpload resumed = (await restarted.ResumeWriteAsync(P("/d/big.bin"), "o"))!)
        {
            Assert.Null(await restarted.ResumeWriteAsync(P("/d/big.bin"), "o"));
            Assert.Equal(6, resumed.Length);
            await resumed.WriteAsync("second"u8.ToArray());
            await resumed.SuspendAsync("o");
        }

        await PutAsync("/d/keep", "k");
        await _store.MoveAsync(P("/d"), P("/e"), overwrite: false);
        await using (IResumableUpload again = (await _store.ResumeWriteAsync(P("/d/big.bin"), "o"))!)
        {
            await again.CommitAsync();
        }

        Assert.Equal("first second", await ReadAsync("/d/big.bin"));

        await using (var next = (IResumableUpload)await BeginAsync("/e/x", "abc"))
        {
            await next.SuspendAsync("o");
        }

        await _store.MoveAsync(P("/e"), P("/f"), overwrite: false);
        Assert.Equal(3, await _store.GetSuspendedLengthAsync(P("/f/x"), "o"));
        await _store.DiscardSuspendedAsync(P("/f/x"), "o");
        Assert.Null(await _store.GetSuspendedLengthAsync(P("/f/x"), "o"));
        Assert.Empty(Reserved());
    }

    [Fact]
    public async Task AbandonedFilesAreRemovedAndLiveOnesKept()
    {
        await _store.CreateDirectoryAsync(P("/d"));
        string crashed = Path.Join(_root, "d", ".~oft-t-" + new string('a', 32));
        string fresh = Path.Join(_root, "d", ".~oft-t-" + new string('b', 32));
        string foreign = Path.Join(_root, "d", ".~oft-notes");
        foreach (string path in (string[])[crashed, fresh, foreign])
        {
            File.WriteAllText(path, "x");
        }

        File.SetLastWriteTimeUtc(crashed, DateTime.UtcNow.AddHours(-2));
        File.SetLastWriteTimeUtc(foreign, DateTime.UtcNow.AddHours(-2));
        await using IFileUpload live = await BeginAsync("/d/live", "data");
        string liveFile = Assert.Single(Reserved(), f => f != crashed && f != fresh && f != foreign);
        if (!OperatingSystem.IsWindows())
        {
            // Stalled for hours but still held open.
            File.SetLastWriteTimeUtc(liveFile, DateTime.UtcNow.AddHours(-2));
        }

        Assert.Empty(await ListAsync(new LocalFileStore(_root), "/d"));
        Assert.False(File.Exists(crashed));
        Assert.True(File.Exists(fresh));
        Assert.True(File.Exists(foreign));
        Assert.True(File.Exists(liveFile));
        await live.CommitAsync();
        Assert.Equal("data", await ReadAsync("/d/live"));

        await using (var old = (IResumableUpload)await BeginAsync("/d/old", "x"))
        {
            await old.SuspendAsync("o");
        }

        var expired = new LocalFileStore(_root, TimeSpan.Zero);
        Assert.Null(await expired.GetSuspendedLengthAsync(P("/d/old"), "o"));
    }

    [Fact]
    public async Task ReservedNamesCannotBeAddressed()
    {
        await using IFileUpload live = await BeginAsync("/live", "data");
        string name = "/" + Path.GetFileName(Assert.Single(Reserved()));
        foreach (string path in (string[])[name, name.ToUpperInvariant(), ".~oft-anything/x", "/a/.~OFT-s"])
        {
            await Assert.ThrowsAsync<PermissionDeniedException>(async () => await _store.StatAsync(P(path)));
            await Assert.ThrowsAsync<PermissionDeniedException>(async () => await _store.OpenReadAsync(P(path)));
            await Assert.ThrowsAsync<PermissionDeniedException>(async () => await BeginAsync(path, "x"));
            await Assert.ThrowsAsync<PermissionDeniedException>(async () => await _store.DeleteFileAsync(P(path)));
            await Assert.ThrowsAsync<PermissionDeniedException>(async () => await _store.CreateDirectoryAsync(P(path)));
        }

        await live.CommitAsync();
    }

    [Fact]
    public async Task DirectoriesCopiesAndMoves()
    {
        await PutAsync("/a/f", "one");
        await PutAsync("/a/g", "two");
        await Assert.ThrowsAsync<PathConflictException>(async () => await _store.CreateDirectoryAsync(P("/a")));
        await Assert.ThrowsAsync<PathConflictException>(async () => await _store.CreateDirectoryAsync(P("/a/f/sub")));
        await Assert.ThrowsAsync<PathConflictException>(async () => await BeginAsync("/a", "x"));
        await Assert.ThrowsAsync<PathConflictException>(async () => await BeginAsync("/a/f/x", "x"));
        await Assert.ThrowsAsync<PathConflictException>(async () => await _store.DeleteDirectoryAsync(P("/a")));
        await Assert.ThrowsAsync<PathNotFoundException>(async () => await _store.DeleteFileAsync(P("/a")));
        await Assert.ThrowsAsync<PathNotFoundException>(async () => await _store.DeleteDirectoryAsync(P("/a/f")));

        await _store.CopyFileAsync(P("/a/f"), P("/b/c/f"), overwrite: false);
        Assert.Equal("one", await ReadAsync("/b/c/f"));
        await Assert.ThrowsAsync<PathConflictException>(async () => await _store.CopyFileAsync(P("/a/g"), P("/b/c/f"), overwrite: false));
        await _store.CopyFileAsync(P("/a/g"), P("/b/c/f"), overwrite: true);
        Assert.Equal("two", await ReadAsync("/b/c/f"));
        await Assert.ThrowsAsync<PathConflictException>(async () => await _store.CopyFileAsync(P("/a/f"), P("/a/f"), overwrite: true));
        await Assert.ThrowsAsync<PathNotFoundException>(async () => await _store.CopyFileAsync(P("/a"), P("/z"), overwrite: true));

        await Assert.ThrowsAsync<PathConflictException>(async () => await _store.MoveAsync(P("/a/f"), P("/a/g"), overwrite: false));
        await _store.MoveAsync(P("/a/f"), P("/a/g"), overwrite: true);
        Assert.Equal("one", await ReadAsync("/a/g"));
        Assert.Null(await _store.StatAsync(P("/a/f")));
        await Assert.ThrowsAsync<PathConflictException>(async () => await _store.MoveAsync(P("/a"), P("/a/inside"), overwrite: true));
        await Assert.ThrowsAsync<PathConflictException>(async () => await _store.MoveAsync(P("/a"), P("/b"), overwrite: true));
        await _store.MoveAsync(P("/a"), P("/moved/a"), overwrite: false);
        Assert.Equal("one", await ReadAsync("/moved/a/g"));
        await _store.DeleteFileAsync(P("/moved/a/g"));
        await _store.DeleteDirectoryAsync(P("/moved/a"));
        Assert.Null(await _store.StatAsync(P("/moved/a")));

        await _store.SetLastModifiedAsync(P("/b/c/f"), new DateTimeOffset(2001, 2, 3, 4, 5, 6, TimeSpan.Zero));
        Assert.Equal(2001, (await _store.StatAsync(P("/b/c/f")))!.LastModified!.Value.Year);
    }

    [Fact]
    public async Task ListingOrderAndPagingMatchTheMemoryStore()
    {
        var memory = new MemoryFileStore();
        string[] directories = ["/a", "/a/z", "/a-b", "/a0", "/empty", "/é", "/a/z/deep"];
        string[] files = ["/a.txt", "/a/1", "/a/z/2", "/a/z/deep/3", "/a-b/4", "/a0/5", "/B", "/é/6", "/z", "/\uFF01", "/\U0001F600"];
        foreach (IFileStore store in (IFileStore[])[memory, _store])
        {
            foreach (string directory in directories)
            {
                await store.CreateDirectoryAsync(P(directory));
            }

            foreach (string file in files)
            {
                await store.UploadAsync(P(file), Bytes(file));
            }
        }

        foreach (string directory in (string[])["/", "/a", "/a/z", "/empty"])
        {
            foreach (bool recursive in (bool[])[false, true])
            {
                foreach (int pageSize in (int[])[1, 2, 3, 7, 1000])
                {
                    Assert.Equal(await ListAsync(memory, directory, recursive, pageSize), await ListAsync(_store, directory, recursive, pageSize));
                }
            }
        }

        // A token stays good when what was already returned is gone.
        ListPage first = await _store.ListAsync(VirtualPath.Root, new ListRequest { PageSize = 3 });
        foreach (FileEntry entry in first.Entries.Where(e => !e.IsDirectory))
        {
            await _store.DeleteFileAsync(entry.Path);
        }

        ListPage second = await _store.ListAsync(VirtualPath.Root, new ListRequest { PageSize = 3, ContinuationToken = first.ContinuationToken });
        Assert.Equal((await memory.ListAsync(VirtualPath.Root, new ListRequest { PageSize = 3, ContinuationToken = first.ContinuationToken })).Entries.Select(e => e.Path), second.Entries.Select(e => e.Path));
        await Assert.ThrowsAsync<PathNotFoundException>(async () => await ListAsync(_store, "/nothing"));
        await Assert.ThrowsAsync<PathNotFoundException>(async () => await ListAsync(_store, "/z"));
        Assert.Empty(await ListAsync(new LocalFileStore(Path.Join(_base, "not-yet")), "/"));
    }

    [Fact]
    public async Task LinksAreNeverFollowed()
    {
        await PutAsync("/real/file", "inside");
        bool fileLinks = TryFileLink(Path.Join(_root, "file-out"), Path.Join(_outside, "secret.txt"));
        DirectoryLink(Path.Join(_root, "dir-out"), _outside);
        DirectoryLink(Path.Join(_root, "real", "middle"), _outside);
        DirectoryLink(Path.Join(_root, "dir-in"), Path.Join(_root, "real"));
        DirectoryLink(Path.Join(_root, "dangling"), Path.Join(_base, "gone"));
        if (fileLinks)
        {
            Assert.True(TryFileLink(Path.Join(_root, "dangling-file"), Path.Join(_outside, "created-through-link")));
            Assert.True(TryFileLink(Path.Join(_root, "file-in"), Path.Join(_root, "real", "file")));
        }

        List<string> paths = ["/dir-out", "/dir-out/secret.txt", "/dir-out/new", "/real/middle/secret.txt", "/real/middle/new/deeper", "/dir-in/file", "/dangling", "/dangling/x"];
        if (fileLinks)
        {
            paths.AddRange(["/file-out", "/file-in", "/dangling-file", "/file-out/x"]);
        }

        foreach (string path in paths)
        {
            await Refused(path, () => _store.StatAsync(P(path)).AsTask());
            await Refused(path, () => _store.OpenReadAsync(P(path)).AsTask());
            await Refused(path, () => ListAsync(_store, path));
            await Refused(path, () => BeginAsync(path, "x"));
            await Refused(path, () => _store.CreateDirectoryAsync(P(path)).AsTask());
            await Refused(path, () => _store.DeleteFileAsync(P(path)).AsTask());
            await Refused(path, () => _store.DeleteDirectoryAsync(P(path)).AsTask());
            await Refused(path, () => _store.CopyFileAsync(P(path), P("/copied"), true).AsTask());
            await Refused(path, () => _store.CopyFileAsync(P("/real/file"), P(path), true).AsTask());
            await Refused(path, () => _store.MoveAsync(P(path), P("/renamed"), true).AsTask());
            await Refused(path, () => _store.MoveAsync(P("/real/file"), P(path), true).AsTask());
            await Refused(path, () => _store.SetLastModifiedAsync(P(path), DateTimeOffset.UnixEpoch).AsTask());
            await Refused(path, () => _store.GetSuspendedLengthAsync(P(path), "o").AsTask());
        }

        TestContext.Current.TestOutputHelper!.WriteLine($"file links made: {fileLinks}; refused for 13 operations each: {string.Join(' ', paths)}");

        // Links are not listed, and keep their directory from counting as empty.
        Assert.Equal(["/real/ 0", "/real/file 6"], await ListAsync(_store, "/", recursive: true));
        await _store.DeleteFileAsync(P("/real/file"));
        await Assert.ThrowsAsync<PathConflictException>(async () => await _store.DeleteDirectoryAsync(P("/real")));
        Assert.Equal(["secret.txt"], Directory.GetFileSystemEntries(_outside).Select(Path.GetFileName));
        Assert.Equal("secret", File.ReadAllText(Path.Join(_outside, "secret.txt")));
        Assert.False(Directory.Exists(Path.Join(_base, "gone")));
    }

    [Fact]
    public async Task ALinkThatAppearsDuringAnUploadStopsTheCommit()
    {
        await _store.CreateDirectoryAsync(P("/d"));
        await using IFileUpload upload = await BeginAsync("/d/sub/f", "x");
        DirectoryLink(Path.Join(_root, "d", "sub"), _outside);
        await Assert.ThrowsAsync<PermissionDeniedException>(async () => await upload.CommitAsync());
        Assert.Equal(["secret.txt"], Directory.GetFileSystemEntries(_outside).Select(Path.GetFileName));
    }

    [Fact]
    public async Task ARootThatIsALinkIsFollowed()
    {
        await PutAsync("/f", "through");
        string link = Path.Join(_base, "root-link");
        DirectoryLink(link, _root);
        var store = new LocalFileStore(link);
        var buffer = new MemoryStream();
        await store.DownloadAsync(P("/f"), buffer);
        Assert.Equal("through", Encoding.UTF8.GetString(buffer.ToArray()));
        await store.UploadAsync(P("/g/h"), Bytes("written"));
        Assert.Equal("written", await ReadAsync("/g/h"));

        // Repointed, the store follows the new target.
        Directory.Delete(link);
        DirectoryLink(link, _outside);
        Assert.Equal(["/secret.txt 6"], await ListAsync(store, "/"));
        await using Stream secret = await store.OpenReadAsync(P("/secret.txt"));
        Assert.Equal(6, secret.Length);
    }

    [Fact]
    public async Task ASwapRacingReadsNeverGivesOutsideContent()
    {
        // Only Linux can check what was actually opened; elsewhere the window is documented.
        Assert.SkipUnless(OperatingSystem.IsLinux(), "Needs /proc.");
        await PutAsync("/d/secret.txt", "inside");
        string directory = Path.Join(_root, "d");
        string aside = Path.Join(_root, "aside");
        using var stop = new CancellationTokenSource();
        Task swapper = Task.Run(() =>
        {
            while (!stop.IsCancellationRequested)
            {
                Directory.Move(directory, aside);
                Directory.CreateSymbolicLink(directory, _outside);
                Directory.Delete(directory);
                Directory.Move(aside, directory);
            }
        });

        int served = 0;
        var clock = Stopwatch.StartNew();
        while (clock.Elapsed < TimeSpan.FromSeconds(2))
        {
            try
            {
                Assert.Equal("inside", await ReadAsync("/d/secret.txt"));
                served++;
            }
            catch (FileTransferException)
            {
            }
        }

        await stop.CancelAsync();
        await swapper;
        Assert.True(served > 0);
    }

    [Fact]
    public async Task TemplatesGiveEachUserADirectory()
    {
        foreach ((Storage storage, string expected) in ((Storage, string)[])
        [
            (Storage.Local(Path.Join(_base, "t1")), Path.Join(_base, "t1", "alice")),
            (Storage.Local(Path.Join(_base, "t2", "{user}", "inbox")), Path.Join(_base, "t2", "alice", "inbox")),
            (Storage.Local(Path.Join(_base, "t3", "home-{user}")), Path.Join(_base, "t3", "home-alice")),
            (Storage.Local(Path.Join(_base, "t4", "{user}"), "in"), Path.Join(_base, "t4", "alice", "in")),
            (Storage.Local(Path.Join(_base, "t5"), ""), Path.Join(_base, "t5")),
        ])
        {
            StorageLocation location = storage.Resolve("alice");
            await location.Store.UploadAsync(location.Root.Append("f"), Bytes("x"));
            Assert.True(File.Exists(Path.Join(expected, "f")), expected);
            Assert.Same(location.Store, storage.Resolve("bob").Store);
        }

        Assert.Throws<PermissionDeniedException>(() => Storage.Local(Path.Join(_base, "{user}")).Resolve(".."));
    }

    [Fact]
    public async Task UsersDifferingOnlyInCaseNeverShareADirectory()
    {
        Storage storage = Storage.Local(Path.Join(_base, "users", "{user}", "inbox"));
        await using var host = new HostUnderTest(storage);
        await using TransferSession lower = await host.LoginAsync("alice");
        await Rig.UploadAsync(lower, "/mine", "alice's");
        await using TransferSession upper = await host.LoginAsync("Alice");
        bool insensitive = Directory.Exists(Path.Join(_base, "USERS"));
        if (!insensitive)
        {
            Assert.Empty((await upper.ListAsync(VirtualPath.Root)).Entries);
            await Rig.UploadAsync(upper, "/mine", "Alice's");
            Assert.Equal("alice's", File.ReadAllText(Path.Join(_base, "users", "alice", "inbox", "mine")));
            return;
        }

        Assert.Empty((await upper.ListAsync(VirtualPath.Root)).Entries);
        await Assert.ThrowsAsync<PathNotFoundException>(async () => await upper.OpenDownloadAsync(P("/mine")));
        await Assert.ThrowsAsync<PathNotFoundException>(async () => await upper.DeleteFileAsync(P("/mine")));
        await Assert.ThrowsAsync<PathConflictException>(async () => await Rig.UploadAsync(upper, "/mine", "Alice's"));
        await Assert.ThrowsAsync<PathConflictException>(async () => await upper.CreateDirectoryAsync(P("/d")));
        Assert.Equal("alice's", File.ReadAllText(Path.Join(_base, "users", "alice", "inbox", "mine")));
    }

    [Fact]
    public async Task ARenameMayChangeOnlyTheSpelling()
    {
        await PutAsync("/dir/name", "x");
        await _store.MoveAsync(P("/dir/name"), P("/dir/Name"), overwrite: false);
        await _store.MoveAsync(P("/dir"), P("/Dir"), overwrite: false);
        Assert.Equal(["/Dir/ 0", "/Dir/Name 1"], await ListAsync(_store, "/", recursive: true));
    }

    [Fact]
    public async Task OtherSpellingsOfAnExistingNameReachNothing()
    {
        await PutAsync("/Long Directory Name/Long File Name.text", "mine");
        Assert.SkipUnless(Directory.Exists(Path.Join(_root, "LONG DIRECTORY NAME")), "The file system tells these names apart.");
        List<string> aliases = ["/LONG DIRECTORY NAME/Long File Name.text", "/Long Directory Name/long file name.TEXT"];
        if (OperatingSystem.IsWindows())
        {
            string shortName = ShortName(Path.Join(_root, "Long Directory Name", "Long File Name.text"));
            TestContext.Current.TestOutputHelper!.WriteLine("short form: " + shortName);
            string[] parts = shortName.Split('\\');
            if (parts[^1].Contains('~', StringComparison.Ordinal))
            {
                aliases.AddRange([$"/{parts[^2]}/{parts[^1]}", $"/{parts[^2]}/Long File Name.text", $"/Long Directory Name/{parts[^1]}"]);
            }
        }

        foreach (string alias in aliases)
        {
            TestContext.Current.TestOutputHelper!.WriteLine("tried " + alias);
            Assert.Null(await _store.StatAsync(P(alias)));
            await Assert.ThrowsAsync<PathNotFoundException>(async () => await _store.OpenReadAsync(P(alias)));
            await Assert.ThrowsAsync<PathNotFoundException>(async () => await _store.DeleteFileAsync(P(alias)));
            await Assert.ThrowsAsync<PathConflictException>(async () => await BeginAsync(alias, "theirs"));
            await Assert.ThrowsAsync<PathConflictException>(async () => await _store.CopyFileAsync(P("/Long Directory Name/Long File Name.text"), P(alias), overwrite: true));
        }

        await using IFileUpload first = await BeginAsync("/race", "a");
        await using IFileUpload second = await BeginAsync("/RACE", "b");
        await first.CommitAsync();
        await Assert.ThrowsAsync<PathConflictException>(async () => await second.CommitAsync());
        Assert.Equal("mine", await ReadAsync("/Long Directory Name/Long File Name.text"));
    }

    // A name in another Unicode form, or in the other case outside ASCII, is another name wherever the file system would
    // take it for the same one.
    [Fact]
    public async Task AnotherUnicodeFormOfANameReachesNothing()
    {
        await PutAsync("/d/caf\u00e9 menu", "mine");
        foreach (string alias in (string[])["/d/cafe\u0301 menu", "/d/CAF\u00c9 MENU"])
        {
            Assert.Null(await _store.StatAsync(P(alias)));
            await Assert.ThrowsAsync<PathNotFoundException>(async () => await _store.DeleteFileAsync(P(alias)));
        }

        Assert.Equal("mine", await ReadAsync("/d/caf\u00e9 menu"));
    }

    [Fact]
    public async Task LongPathsWork()
    {
        string path = string.Concat(Enumerable.Repeat("/" + new string('n', 200), 8)) + "/file";
        if (!FileSystemHoldsPathsAsLongAs(path + "3"))
        {
            // The file system's own limit (1024 bytes on macOS): a typed refusal, and nothing stored under any name.
            await Assert.ThrowsAsync<PermissionDeniedException>(() => PutAsync(path, "deep"));
            await Assert.ThrowsAsync<PermissionDeniedException>(async () => await _store.StatAsync(P(path)));
            Assert.Empty(Directory.GetFiles(_root, "*", new EnumerationOptions { RecurseSubdirectories = true, AttributesToSkip = 0 }));
            return;
        }

        await PutAsync(path, "deep");
        Assert.Equal("deep", await ReadAsync(path));
        await _store.CopyFileAsync(P(path), P(path + "2"), overwrite: false);
        await _store.MoveAsync(P(path + "2"), P(path + "3"), overwrite: false);
        Assert.Equal(10, (await ListAsync(_store, "/", recursive: true)).Count);
        await _store.DeleteFileAsync(P(path + "3"));
    }

    [Fact]
    public async Task ANameLongerThanTheFileSystemAllowsIsRefusedAndNothingIsStored()
    {
        // Every common file system stops a name at 255.
        string name = "/" + new string('n', 300);
        await Assert.ThrowsAsync<PermissionDeniedException>(() => PutAsync(name, "x"));
        await Assert.ThrowsAsync<PermissionDeniedException>(() => PutAsync(name + "/file", "x"));
        await Assert.ThrowsAsync<PermissionDeniedException>(async () => await _store.CreateDirectoryAsync(P(name)));
        await PutAsync("/kept", "kept");
        await Assert.ThrowsAsync<PermissionDeniedException>(async () => await _store.MoveAsync(P("/kept"), P(name), overwrite: false));
        await Assert.ThrowsAsync<PermissionDeniedException>(async () => await _store.CopyFileAsync(P("/kept"), P(name), overwrite: false));
        Assert.Equal(["kept"], Directory.GetFileSystemEntries(_root).Select(Path.GetFileName));
    }

    private bool FileSystemHoldsPathsAsLongAs(string virtualPath)
    {
        string probe = Path.Join(_base, "probe", virtualPath);
        try
        {
            Directory.CreateDirectory(probe);
            return true;
        }
        catch (PathTooLongException)
        {
            return false;
        }
    }

    [Fact]
    public async Task CharactersWindowsCannotHold()
    {
        foreach (char c in "<>\"|?*")
        {
            string path = $"/a{c}b";
            if (OperatingSystem.IsWindows())
            {
                await Assert.ThrowsAsync<PermissionDeniedException>(async () => await _store.StatAsync(P(path)));
                await Assert.ThrowsAsync<PermissionDeniedException>(async () => await BeginAsync(path, "x"));
            }
            else
            {
                await PutAsync(path, "x");
                Assert.Equal("x", await ReadAsync(path));
            }
        }
    }

    [Fact]
    public async Task FourGibibytesStreamInBoundedMemory()
    {
        Assert.SkipUnless(Environment.GetEnvironmentVariable("ONEFILETRANSFER_LARGE_TESTS") == "1", "Set ONEFILETRANSFER_LARGE_TESTS=1; needs 4 GiB of disk.");
        const long Size = 4L * 1024 * 1024 * 1024;
        await using var host = new HostUnderTest(Storage.Local(_root), new TransferLimits { MaxFileBytes = Size });
        await using TransferSession session = await host.LoginAsync("alice");
        byte[] block = new byte[128 * 1024];
        using var sent = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        using var received = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        var clock = Stopwatch.StartNew();
        await using (FileUpload upload = await session.OpenUploadAsync(P("/big")))
        {
            for (long written = 0; written < Size; written += block.Length)
            {
                BinaryPrimitives.WriteInt64LittleEndian(block, written);
                sent.AppendData(block);
                await upload.WriteAsync(block);
            }

            Assert.Equal(Size, (await upload.CompleteAsync()).Length);
        }

        TimeSpan uploaded = clock.Elapsed;
        long total = 0;
        LocalFileStore store = new(Path.Join(_root, "alice"));
        await using (Stream download = await store.OpenReadAsync(P("/big")))
        {
            int read;
            while ((read = await download.ReadAsync(block)) > 0)
            {
                received.AppendData(block, 0, read);
                total += read;
            }
        }

        Assert.Equal(Size, total);
        Assert.Equal(sent.GetHashAndReset(), received.GetHashAndReset());
        using var process = Process.GetCurrentProcess();
        long peak = process.PeakWorkingSet64;
        if (OperatingSystem.IsLinux())
        {
            // .NET leaves the peak at zero here; the kernel keeps it.
            string line = File.ReadLines("/proc/self/status").First(l => l.StartsWith("VmHWM:", StringComparison.Ordinal));
            peak = long.Parse(line.AsSpan(6, line.Length - 8).Trim(), System.Globalization.CultureInfo.InvariantCulture) * 1024;
        }

        TestContext.Current.TestOutputHelper!.WriteLine($"peak working set {peak / (1024 * 1024)} MiB; upload {uploaded.TotalSeconds:F1} s, download {(clock.Elapsed - uploaded).TotalSeconds:F1} s");
        Assert.True(peak < 512L * 1024 * 1024, $"peak {peak}");
    }

    private static string ShortName(string path)
    {
        using var cmd = Process.Start(new ProcessStartInfo("cmd.exe", $"/c for %I in (\"{path}\") do @echo %~sI") { RedirectStandardOutput = true })!;
        string output = cmd.StandardOutput.ReadToEnd().Trim();
        cmd.WaitForExit();
        return output;
    }

    private static async Task Refused(string path, Func<Task> operation)
    {
        Exception? thrown = await Record.ExceptionAsync(operation);
        Assert.True(thrown is PermissionDeniedException, $"{path}: {thrown?.GetType().Name ?? "allowed"}");
    }

    private static bool TryFileLink(string link, string target)
    {
        try
        {
            File.CreateSymbolicLink(link, target);
            return true;
        }
        catch (IOException) when (OperatingSystem.IsWindows())
        {
            return false;
        }
    }

    // A symbolic link, or on Windows a junction, which needs no privilege.
    internal static void DirectoryLink(string link, string target)
    {
        if (!OperatingSystem.IsWindows())
        {
            Directory.CreateSymbolicLink(link, target);
            return;
        }

        using var mklink = Process.Start(new ProcessStartInfo("cmd.exe", ["/c", "mklink", "/J", link, target]) { RedirectStandardOutput = true })!;
        mklink.StandardOutput.ReadToEnd();
        mklink.WaitForExit();
        Assert.Equal(0, mklink.ExitCode);
    }

    private sealed class HostUnderTest(Storage storage, TransferLimits? limits = null, long? quota = null) : IAsyncDisposable
    {
        private readonly TransferHost _host = new(new TransferHostSettings
        {
            Authenticator = CallbackAuthenticator.Passwords((name, _) => new User(name, storage) { QuotaBytes = quota }),
            Limits = limits ?? new TransferLimits(),
        });

        public async Task<TransferSession> LoginAsync(string user) => await _host.LoginAsync(new PasswordCredential(user, Rig.Password), Rig.Connection());

        public ValueTask DisposeAsync() => default;
    }
}
