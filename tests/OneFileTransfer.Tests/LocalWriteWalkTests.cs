using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Stores;

namespace OneFileTransfer.Tests;

/// <summary>
/// Writes on local disk when another process changes the tree around them. The store is told to check by walking only, as
/// it has to on systems that cannot say what a handle opened.
/// </summary>
public sealed class LocalWriteWalkTests : IDisposable
{
    private readonly string _base = Directory.CreateTempSubdirectory("walk-").FullName;
    private readonly string _root;
    private readonly string _outside;
    private readonly LocalFileStore _store;

    public LocalWriteWalkTests()
    {
        _root = Directory.CreateDirectory(Path.Join(_base, "root")).FullName;
        _outside = Directory.CreateDirectory(Path.Join(_base, "outside")).FullName;
        _store = new LocalFileStore(_root) { CheckOpenedByWalkOnly = true };
        Directory.CreateDirectory(Path.Join(_root, "d"));
    }

    public void Dispose() => Directory.Delete(_base, recursive: true);

    private static VirtualPath P(string path) => VirtualPath.Parse(path);

    private void SwapDirectoryForALink()
    {
        Directory.Move(Path.Join(_root, "d"), Path.Join(_base, "aside"));
        LocalFileStoreTests.DirectoryLink(Path.Join(_root, "d"), _outside);
    }

    private void SwapBack()
    {
        Directory.Delete(Path.Join(_root, "d"));
        Directory.Move(Path.Join(_base, "aside"), Path.Join(_root, "d"));
    }

    private static void NeedsLinks() => Assert.SkipWhen(OperatingSystem.IsWindows(), "needs a symbolic link to a file");

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task NothingIsWrittenThroughADirectorySwappedBeforeTheOpen(bool undone)
    {
        _store.BeforeOpen = _ => SwapDirectoryForALink();
        if (undone)
        {
            _store.AfterOpen = _ => SwapBack();
        }

        await Assert.ThrowsAsync<PermissionDeniedException>(async () => await _store.BeginWriteAsync(P("/d/f"), new FileWriteOptions()));

        // At most the empty file the open made is left where the link led, and only when the swap was undone.
        Assert.All(Directory.GetFiles(_outside), file => Assert.Equal(0, new FileInfo(file).Length));
        Assert.Equal(undone ? 1 : 0, Directory.GetFiles(_outside).Length);
    }

    [Fact]
    public async Task ALinkPutInPlaceOfAnUploadIsNotPublished()
    {
        NeedsLinks();
        string other = Path.Join(_outside, "other");
        await File.WriteAllTextAsync(other, "theirs");
        await using IFileUpload upload = await _store.BeginWriteAsync(P("/d/f"), new FileWriteOptions());
        await upload.WriteAsync("mine"u8.ToArray());
        string temporary = Assert.Single(Directory.GetFiles(Path.Join(_root, "d")));
        File.Delete(temporary);
        File.CreateSymbolicLink(temporary, other);

        await Assert.ThrowsAsync<PermissionDeniedException>(async () => await upload.CommitAsync());

        Assert.False(Path.Exists(Path.Join(_root, "d", "f")));
        Assert.Equal("theirs", await File.ReadAllTextAsync(other));
    }

    [Fact]
    public async Task AKeptUploadSwappedForALinkIsNotCarriedOn()
    {
        NeedsLinks();
        string other = Path.Join(_outside, "other");
        await File.WriteAllTextAsync(other, "theirs");
        DateTime written = new(2001, 1, 1, 0, 0, 0, DateTimeKind.Utc);
        File.SetLastWriteTimeUtc(other, written);
        var upload = (IResumableUpload)await _store.BeginWriteAsync(P("/d/f"), new FileWriteOptions());
        await upload.WriteAsync("mine"u8.ToArray());
        await upload.SuspendAsync("alice");
        _store.BeforeOpen = temporary =>
        {
            File.Delete(temporary);
            File.CreateSymbolicLink(temporary, other);
        };

        await Assert.ThrowsAsync<PermissionDeniedException>(async () => await _store.ResumeWriteAsync(P("/d/f"), "alice"));

        Assert.Equal(written, File.GetLastWriteTimeUtc(other));
    }

    [Theory]
    [InlineData("newer file")]
    [InlineData("directory")]
    public async Task ALinkAtARecordsNameIsReplacedByTheRecord(string target)
    {
        Assert.SkipWhen(OperatingSystem.IsWindows() && target != "directory", "needs a symbolic link to a file");
        await _store.RecordLostUploadAsync(P("/f"));
        string record = Assert.Single(Directory.GetFiles(_root));
        File.Delete(record);
        string other = Path.Join(_outside, "other");
        if (target == "directory")
        {
            LocalFileStoreTests.DirectoryLink(record, _outside);
        }
        else
        {
            await File.WriteAllTextAsync(other, "theirs");
            File.SetLastWriteTimeUtc(other, DateTime.UtcNow + TimeSpan.FromDays(1));
            File.CreateSymbolicLink(record, other);
        }

        await _store.RecordLostUploadAsync(P("/f"));

        Assert.Null(new FileInfo(record).LinkTarget);
        Assert.True(File.Exists(record));
        Assert.Equal(target == "directory" ? 0 : 1, Directory.GetFileSystemEntries(_outside).Length);
    }
}
