using System.Buffers.Binary;
using System.Diagnostics;
using System.Security.Cryptography;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Events;
using RecursiveAI.OneFileTransfer.Limits;
using RecursiveAI.OneFileTransfer.Sessions;
using RecursiveAI.OneFileTransfer.Stores;
using RecursiveAI.OneFileTransfer.Users;

namespace OneFileTransfer.Tests;

public sealed partial class LocalFileStoreTests
{
    private static Task<UploadPart> PartAsync(LocalFileStore store, string path, string id, int number, string content) =>
        store.UploadPartAsync(P(path), id, number, Bytes(content)).AsTask();

    private Task<string> CreateAsync(string path, bool overwrite = true) =>
        _store.CreateMultipartUploadAsync(P(path), new FileWriteOptions { Overwrite = overwrite }).AsTask();

    private static async Task CompleteAsync(LocalFileStore store, string path, string id, params UploadPart[] parts)
    {
        await using IFileUpload upload = await store.AssembleAsync(P(path), id, parts);
        await upload.CommitAsync();
    }

    private string[] UploadDirectories() =>
        Directory.GetDirectories(_root, ".~oft-m-*", new EnumerationOptions { RecurseSubdirectories = true, AttributesToSkip = 0 });

    [Fact]
    public async Task PartsArriveInAnyOrderAndInParallelAndCanBeSentAgain()
    {
        string id = await CreateAsync("/d/big");
        UploadPart[] parts = await Task.WhenAll(Enumerable.Range(1, 16).Reverse().Select(n => Task.Run(() => PartAsync(_store, "/d/big", id, n, $"part{n};"))));
        Array.Sort(parts, (a, b) => a.Number.CompareTo(b.Number));
        UploadPart old = parts[2];
        parts[2] = await PartAsync(_store, "/d/big", id, 3, "replaced;");
        await Task.WhenAll(Enumerable.Range(0, 8).Select(_ => Task.Run(() => PartAsync(_store, "/d/big", id, 17, "same"))));

        IReadOnlyList<UploadPart> listed = await _store.ListPartsAsync(P("/d/big"), id);
        Assert.Equal(Enumerable.Range(1, 17), listed.Select(p => p.Number));
        Assert.Equal(parts, listed.Take(16));
        Assert.Equal(32, parts[2].ETag.Length);
        Assert.NotEqual(old.ETag, parts[2].ETag);
        Assert.Empty(await ListAsync(_store, "/", recursive: true));
        Assert.Null(await _store.StatAsync(P("/d")));

        foreach (UploadPart[] wrong in (UploadPart[][])
        [
            [],
            [old],
            [parts[1], parts[0]],
            [parts[0], parts[0]],
            [parts[0], new UploadPart(99, 1, parts[0].ETag)],
            [new UploadPart(1, 1, "../../../../outside/secret.txt....")],
        ])
        {
            await Assert.ThrowsAsync<TransferProtocolException>(async () => await _store.AssembleAsync(P("/d/big"), id, wrong));
        }

        await Assert.ThrowsAsync<TransferProtocolException>(async () => await PartAsync(_store, "/d/big", id, 0, "x"));
        await Assert.ThrowsAsync<TransferProtocolException>(async () => await PartAsync(_store, "/d/big", id, 100_000, "x"));

        // A list may leave parts out.
        await using (IFileUpload upload = await _store.AssembleAsync(P("/d/big"), id, [.. parts.Skip(1)]))
        {
            await Assert.ThrowsAsync<InvalidOperationException>(async () => await upload.WriteAsync("x"u8.ToArray()));
            await using (Stream staged = await upload.OpenStagedAsync())
            {
                Assert.StartsWith("part2;replaced;part4;", await new StreamReader(staged).ReadToEndAsync());
            }

            Assert.Null(await _store.StatAsync(P("/d/big")));
            await upload.CommitAsync();
        }

        Assert.Equal("part2;replaced;" + string.Concat(Enumerable.Range(4, 13).Select(n => $"part{n};")), await ReadAsync("/d/big"));
        Assert.Empty(Reserved());
        Assert.Empty(UploadDirectories());
        await Assert.ThrowsAsync<PathNotFoundException>(async () => await _store.ListPartsAsync(P("/d/big"), id));
    }

    [Fact]
    public async Task AnUploadOfOnePartIsRenamedIntoPlace()
    {
        string id = await CreateAsync("/one");
        UploadPart part = await PartAsync(_store, "/one", id, 1, "whole");
        await (await _store.AssembleAsync(P("/one"), id, [part])).DisposeAsync();
        Assert.Single(await _store.ListPartsAsync(P("/one"), id));

        await using (IFileUpload stale = await _store.AssembleAsync(P("/one"), id, [part]))
        {
            part = await PartAsync(_store, "/one", id, 1, "newer");
            await Assert.ThrowsAsync<PathNotFoundException>(async () => await stale.CommitAsync());
        }

        await using (IFileUpload upload = await _store.AssembleAsync(P("/one"), id, [part]))
        {
            Assert.Equal(5, upload.Length);
            await using Stream staged = await upload.OpenStagedAsync();
            // The same content again while the part is open for reading.
            Assert.Equal(part, await PartAsync(_store, "/one", id, 1, "newer"));
            Assert.Equal(5, (await upload.CommitAsync()).Length);
        }

        Assert.Equal("newer", await ReadAsync("/one"));
        Assert.Empty(UploadDirectories());
        Assert.Empty(Reserved());
    }

    [Fact]
    public async Task PendingUploadsSurviveARestartAndFollowTheirDirectory()
    {
        // Created before the directory exists, continued after.
        string id = await CreateAsync("/d/f");
        UploadPart one = await PartAsync(_store, "/d/f", id, 1, "first ");
        await PutAsync("/d/other", "o");
        var restarted = new LocalFileStore(_root);
        UploadPart two = await PartAsync(restarted, "/d/f", id, 2, "second");
        Assert.Equal([one, two], await restarted.ListPartsAsync(P("/d/f"), id));
        await CompleteAsync(restarted, "/d/f", id, one, two);
        Assert.Equal("first second", await ReadAsync("/d/f"));

        string moved = await CreateAsync("/d/g");
        UploadPart part = await PartAsync(_store, "/d/g", moved, 1, "m");
        await _store.MoveAsync(P("/d"), P("/e"), overwrite: false);
        await CompleteAsync(new LocalFileStore(_root), "/e/g", moved, part);
        Assert.Equal("m", await ReadAsync("/e/g"));
    }

    [Fact]
    public async Task AbortAndAGuessedNameOrIdReachNothing()
    {
        string id = await CreateAsync("/a");
        UploadPart part = await PartAsync(_store, "/a", id, 1, "secret");
        string directory = "/" + Path.GetFileName(Assert.Single(UploadDirectories()));
        string file = directory + "/" + Path.GetFileName(Assert.Single(Directory.GetFiles(UploadDirectories()[0])));
        foreach (string path in (string[])[directory, file, directory.ToUpperInvariant() + "/x"])
        {
            await Refused(path, () => _store.StatAsync(P(path)).AsTask());
            await Refused(path, () => _store.OpenReadAsync(P(path)).AsTask());
            await Refused(path, () => ListAsync(_store, path));
            await Refused(path, () => BeginAsync(path, "x"));
            await Refused(path, () => _store.DeleteFileAsync(P(path)).AsTask());
            await Refused(path, () => _store.DeleteDirectoryAsync(P(path)).AsTask());
            await Refused(path, () => _store.MoveAsync(P(path), P("/stolen"), true).AsTask());
            await Refused(path, () => CreateAsync(path));
        }

        foreach ((string path, string guess) in ((string, string)[])[("/b", id), ("/A", id), ("/d/a", id), ("/a", id.ToUpperInvariant()), ("/a", new string('0', 32)), ("/a", "../" + id), ("/a", "*"), ("/a", "")])
        {
            await Assert.ThrowsAsync<PathNotFoundException>(async () => await _store.ListPartsAsync(P(path), guess));
            await Assert.ThrowsAsync<PathNotFoundException>(async () => await PartAsync(_store, path, guess, 1, "x"));
            await Assert.ThrowsAsync<PathNotFoundException>(async () => await _store.AssembleAsync(P(path), guess, [part]));
            await Assert.ThrowsAsync<PathNotFoundException>(async () => await _store.AbortMultipartUploadAsync(P(path), guess));
        }

        await Assert.ThrowsAsync<PathConflictException>(async () => await _store.DeleteDirectoryAsync(P("/")));
        IFileUpload assembled = await _store.AssembleAsync(P("/a"), id, [part]);
        await _store.AbortMultipartUploadAsync(P("/a"), id);
        await Assert.ThrowsAsync<PathNotFoundException>(async () => await assembled.CommitAsync());
        await Assert.ThrowsAsync<PathNotFoundException>(async () => await _store.ListPartsAsync(P("/a"), id));
        Assert.Empty(UploadDirectories());
        Assert.Empty(Reserved());

        // Aborted while a part is arriving: the part goes nowhere.
        string late = await CreateAsync("/late");
        var slow = new GatedStream();
        Task<UploadPart> arriving = _store.UploadPartAsync(P("/late"), late, 1, slow).AsTask();
        await slow.Started.Task;
        await _store.AbortMultipartUploadAsync(P("/late"), late);
        slow.Release.SetResult();
        await Assert.ThrowsAsync<PathNotFoundException>(() => arriving);
        Assert.Empty(UploadDirectories());
        Assert.Empty(Reserved());
    }

    [Fact]
    public async Task NoOverwriteIsDecidedWhenAssembledUploadsCommit()
    {
        List<IFileUpload> assembled = [];
        for (int i = 0; i < 32; i++)
        {
            var store = new LocalFileStore(_root);
            string id = await store.CreateMultipartUploadAsync(P("/race"), new FileWriteOptions { Overwrite = false });
            List<UploadPart> parts = [await PartAsync(store, "/race", id, 1, "a")];
            if (i % 2 == 0)
            {
                parts.Add(await PartAsync(store, "/race", id, 2, "b"));
            }

            assembled.Add(await store.AssembleAsync(P("/race"), id, parts));
        }

        bool[] won = await Task.WhenAll(assembled.Select(upload => Task.Run(async () =>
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
        Assert.Equal(31, UploadDirectories().Length);
        await Assert.ThrowsAsync<PathConflictException>(async () => await CreateAsync("/race", overwrite: false));
    }

    [Fact]
    public async Task AbandonedUploadsAreRemovedAndLiveOnesKept()
    {
        await _store.CreateDirectoryAsync(P("/d"));
        string abandoned = await CreateAsync("/d/abandoned");
        await PartAsync(_store, "/d/abandoned", abandoned, 1, "x");
        string directory = Assert.Single(UploadDirectories());
        string live = await CreateAsync("/d/live");
        UploadPart part = await PartAsync(_store, "/d/live", live, 1, "kept");
        Directory.SetLastWriteTimeUtc(directory, DateTime.UtcNow - LocalFileStore.DefaultMultipartLifetime - TimeSpan.FromHours(1));

        // Six of its seven days old, and receiving a part: the arrival renews it.
        string stalled = UploadDirectories().Single(d => d != directory);
        Directory.SetLastWriteTimeUtc(stalled, DateTime.UtcNow.AddDays(-6));
        var slow = new GatedStream();
        Task<UploadPart> arriving = _store.UploadPartAsync(P("/d/live"), live, 2, slow).AsTask();
        await slow.Started.Task;
        Assert.True(DateTime.UtcNow - Directory.GetLastWriteTimeUtc(stalled) < TimeSpan.FromHours(1));

        Assert.Empty(await ListAsync(new LocalFileStore(_root), "/d"));
        Assert.False(Directory.Exists(directory));
        Assert.True(Directory.Exists(stalled));
        slow.Release.SetResult();
        UploadPart second = await arriving;
        await Assert.ThrowsAsync<PathConflictException>(async () => await _store.DeleteDirectoryAsync(P("/d")));
        await CompleteAsync(_store, "/d/live", live, part, second);
        Assert.Equal("keptslow", await ReadAsync("/d/live"));

        await CreateAsync("/d/more");
        await _store.DeleteFileAsync(P("/d/live"));
        await new LocalFileStore(_root, multipartLifetime: TimeSpan.Zero).DeleteDirectoryAsync(P("/d"));
        Assert.False(Directory.Exists(Path.Join(_root, "d")));
    }

    [Fact]
    public async Task LinksAmongPartsAreNeverFollowed()
    {
        await _store.CreateDirectoryAsync(P("/d"));
        string id = await CreateAsync("/d/f");
        UploadPart one = await PartAsync(_store, "/d/f", id, 1, "one");
        UploadPart two = await PartAsync(_store, "/d/f", id, 2, "two");
        string directory = Assert.Single(UploadDirectories());

        // A link wearing a part's name.
        var forged = new UploadPart(3, 6, new string('a', 32));
        if (TryFileLink(Path.Join(directory, "p00003-" + forged.ETag), Path.Join(_outside, "secret.txt")))
        {
            Assert.Equal([one, two], await _store.ListPartsAsync(P("/d/f"), id));
            await Assert.ThrowsAsync<TransferProtocolException>(async () => await _store.AssembleAsync(P("/d/f"), id, [one, forged]));
            await Assert.ThrowsAsync<TransferProtocolException>(async () => await _store.AssembleAsync(P("/d/f"), id, [forged]));
            File.Delete(Path.Join(directory, "p00003-" + forged.ETag));
        }

        // The upload's directory swapped for a link, before and after assembly.
        string elsewhere = Path.Join(_outside, "upload");
        Directory.CreateDirectory(elsewhere);
        foreach (string name in Directory.GetFiles(directory).Select(f => Path.GetFileName(f)))
        {
            File.WriteAllText(Path.Join(elsewhere, name), "bad");
        }

        IFileUpload single = await _store.AssembleAsync(P("/d/f"), id, [one]);
        Directory.Move(directory, Path.Join(_root, "d", ".~oft-aside"));
        DirectoryLink(directory, elsewhere);
        await Assert.ThrowsAsync<PathNotFoundException>(async () => await single.CommitAsync());
        await Assert.ThrowsAsync<PathNotFoundException>(async () => await single.OpenStagedAsync());
        await Assert.ThrowsAsync<PathNotFoundException>(async () => await _store.ListPartsAsync(P("/d/f"), id));
        await Assert.ThrowsAsync<PathNotFoundException>(async () => await PartAsync(_store, "/d/f", id, 1, "x"));
        await Assert.ThrowsAsync<PathNotFoundException>(async () => await _store.AbortMultipartUploadAsync(P("/d/f"), id));
        Assert.Empty(await ListAsync(new LocalFileStore(_root, multipartLifetime: TimeSpan.Zero), "/d"));
        Assert.Equal(2, Directory.GetFiles(elsewhere).Length);
        Directory.Delete(directory);
        Directory.Move(Path.Join(_root, "d", ".~oft-aside"), directory);

        // The destination's directory swapped for a link while the upload is pending.
        Directory.Move(Path.Join(_root, "d"), Path.Join(_root, "aside"));
        DirectoryLink(Path.Join(_root, "d"), _outside);
        await Assert.ThrowsAsync<PermissionDeniedException>(async () => await PartAsync(_store, "/d/f", id, 1, "x"));
        await Assert.ThrowsAsync<PermissionDeniedException>(async () => await _store.AssembleAsync(P("/d/f"), id, [one, two]));
        await Assert.ThrowsAsync<PermissionDeniedException>(async () => await CreateAsync("/d/g"));
        Assert.False(File.Exists(Path.Join(_outside, "f")));
        Assert.Equal(2, Directory.GetFileSystemEntries(_outside).Length);
    }

    [Fact]
    public async Task OtherSpellingsReachNoUpload()
    {
        await _store.CreateDirectoryAsync(P("/Long Directory Name"));
        string id = await CreateAsync("/Long Directory Name/f");
        UploadPart part = await PartAsync(_store, "/Long Directory Name/f", id, 1, "x");
        Assert.SkipUnless(Directory.Exists(Path.Join(_root, "LONG DIRECTORY NAME")), "The file system tells these names apart.");
        await Assert.ThrowsAsync<PathNotFoundException>(async () => await _store.ListPartsAsync(P("/LONG DIRECTORY NAME/f"), id));
        await Assert.ThrowsAsync<PathNotFoundException>(async () => await _store.ListPartsAsync(P("/Long Directory Name/F"), id));
        await Assert.ThrowsAsync<PathConflictException>(async () => await CreateAsync("/LONG DIRECTORY NAME/f"));
        if (OperatingSystem.IsWindows())
        {
            string shortName = ShortName(Assert.Single(UploadDirectories()));
            string alias = "/Long Directory Name/" + shortName[(shortName.LastIndexOf('\\') + 1)..];
            TestContext.Current.TestOutputHelper!.WriteLine("short form of the upload directory: " + alias);
            if (alias.Contains(".~oft-", StringComparison.OrdinalIgnoreCase))
            {
                await Refused(alias, () => _store.StatAsync(P(alias)).AsTask());
            }
            else
            {
                Assert.Null(await _store.StatAsync(P(alias)));
                await Assert.ThrowsAsync<PathNotFoundException>(async () => await ListAsync(_store, alias));
                await Assert.ThrowsAsync<PathConflictException>(async () => await BeginAsync(alias + "/x", "x"));
            }
        }

        await CompleteAsync(_store, "/Long Directory Name/f", id, part);
    }

    [Fact]
    public async Task AMultipartUploadThroughASessionIsHeldToQuotaAndTheHookAndRaisesOneEvent()
    {
        bool accept = true;
        List<string> events = [];
        long seen = 0;
        Storage storage = Storage.Local(Path.Join(_base, "session"));
        var host = new TransferHost(new TransferHostSettings
        {
            Authenticator = CallbackAuthenticator.Passwords((name, _) => new User(name, storage) { QuotaBytes = 100 }),
            Events = new TransferEvents
            {
                PreCommit = async (e, token) =>
                {
                    await using Stream content = await e.OpenReadAsync(token);
                    seen = (await new StreamReader(content).ReadToEndAsync(token)).Length;
                    return accept;
                },
                OnUpload = (e, _) =>
                {
                    events.Add(e.Path.Value);
                    return default;
                },
            },
        });
        await using TransferSession session = await host.LoginAsync(new PasswordCredential("alice", Rig.Password), Rig.Connection());
        Assert.True(session.SupportsMultipart);
        string id = await session.CreateMultipartUploadAsync(P("/m"));
        UploadPart two = await session.UploadPartAsync(P("/m"), id, 2, Bytes("world"));
        UploadPart one = await session.UploadPartAsync(P("/m"), id, 1, Bytes("hello "));
        await Assert.ThrowsAsync<QuotaExceededException>(async () => await session.UploadPartAsync(P("/m"), id, 3, Bytes(new string('x', 90))));
        await session.CompleteMultipartUploadAsync(P("/m"), id, [one, two]);
        Assert.Equal(11, seen);
        Assert.Equal(["/m"], events);
        Assert.Equal(11, (await session.GetSpaceAsync()).UsedBytes);

        // All reservations are gone.
        await Rig.UploadAsync(session, "/rest", new string('r', 89));
        await session.DeleteFileAsync(P("/rest"));

        accept = false;
        foreach (int count in (int[])[1, 2])
        {
            string rejected = await session.CreateMultipartUploadAsync(P("/n"));
            List<UploadPart> parts = [];
            for (int number = 1; number <= count; number++)
            {
                parts.Add(await session.UploadPartAsync(P("/n"), rejected, number, Bytes("abc")));
            }

            await Assert.ThrowsAsync<UploadRejectedException>(async () => await session.CompleteMultipartUploadAsync(P("/n"), rejected, parts));
            Assert.Equal(3 * count, seen);
        }

        Assert.False(File.Exists(Path.Join(_base, "session", "alice", "n")));
        Assert.Equal(["/m", "/rest"], events);
        Assert.Empty(Directory.GetFileSystemEntries(Path.Join(_base, "session", "alice"), ".~oft-*"));
        Assert.Equal(11, (await session.GetSpaceAsync()).UsedBytes);
    }

    [Fact]
    public async Task TwoTargetsOnOneDirectoryShareOneQuotaCount()
    {
        string directory = Path.Join(_base, "shared");
        Storage first = Storage.Local(directory);
        Storage second = Storage.Local(Path.Join(directory, "{user}"));
        await using var one = new HostUnderTest(first, quota: 10);
        await using var two = new HostUnderTest(second, quota: 10);
        await using TransferSession a = await one.LoginAsync("alice");
        await using TransferSession b = await two.LoginAsync("alice");

        // Both have counted before either writes, so only a shared figure can refuse the second.
        Assert.Equal(0, (await a.GetSpaceAsync()).UsedBytes);
        Assert.Equal(0, (await b.GetSpaceAsync()).UsedBytes);
        await Rig.UploadAsync(a, "/a", "123456");
        Assert.Equal(6, (await b.GetSpaceAsync()).UsedBytes);
        await Assert.ThrowsAsync<QuotaExceededException>(async () => await Rig.UploadAsync(b, "/b", "12345"));

        await using TransferSession other = await two.LoginAsync("bob");
        Assert.Equal(0, (await other.GetSpaceAsync()).UsedBytes);
    }

    [Fact]
    public async Task FourGibibytesAssembleInBoundedMemory()
    {
        Assert.SkipUnless(Environment.GetEnvironmentVariable("ONEFILETRANSFER_LARGE_TESTS") == "1", "Set ONEFILETRANSFER_LARGE_TESTS=1; needs 8 GiB of disk.");
        const int Parts = 64;
        const int PartBytes = 64 * 1024 * 1024;
        string id = await CreateAsync("/big");
        List<UploadPart> parts = [];
        using var sent = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        byte[] part = new byte[PartBytes];
        for (int number = 1; number <= Parts; number++)
        {
            BinaryPrimitives.WriteInt32LittleEndian(part, number);
            sent.AppendData(part);
            parts.Add(await _store.UploadPartAsync(P("/big"), id, number, new MemoryStream(part)));
        }

        var clock = Stopwatch.StartNew();
        await CompleteAsync(_store, "/big", id, [.. parts]);
        TimeSpan assembled = clock.Elapsed;
        long peak = PeakWorkingSet();
        using var received = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        await using (Stream download = await _store.OpenReadAsync(P("/big")))
        {
            int read;
            while ((read = await download.ReadAsync(part)) > 0)
            {
                received.AppendData(part, 0, read);
            }
        }

        Assert.Equal(sent.GetHashAndReset(), received.GetHashAndReset());
        TestContext.Current.TestOutputHelper!.WriteLine($"peak working set {peak / (1024 * 1024)} MiB, including the test's one {PartBytes >> 20} MiB part buffer; assembly and commit {assembled.TotalSeconds:F1} s");
        Assert.True(peak < 512L * 1024 * 1024, $"peak {peak}");
    }

    private static long PeakWorkingSet()
    {
        using var process = Process.GetCurrentProcess();
        if (!OperatingSystem.IsLinux())
        {
            return process.PeakWorkingSet64;
        }

        // .NET leaves the peak at zero here; the kernel keeps it.
        string line = File.ReadLines("/proc/self/status").First(l => l.StartsWith("VmHWM:", StringComparison.Ordinal));
        return long.Parse(line.AsSpan(6, line.Length - 8).Trim(), System.Globalization.CultureInfo.InvariantCulture) * 1024;
    }

    // Gives four bytes, and only once released.
    private sealed class GatedStream : MemoryStream
    {
        public GatedStream()
            : base("slow"u8.ToArray())
        {
        }

        public TaskCompletionSource Started { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public TaskCompletionSource Release { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            Started.TrySetResult();
            await Release.Task;
            return await base.ReadAsync(buffer, cancellationToken);
        }
    }
}
