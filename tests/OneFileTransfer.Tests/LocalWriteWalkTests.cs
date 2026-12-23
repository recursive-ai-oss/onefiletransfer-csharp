using System.Security.Cryptography;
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

    public void Dispose()
    {
        // For a user who is not elevated, the runtime's recursive delete on Windows reports "access denied" for a junction
        // below, so each link is removed by itself first.
        RemoveLinks(new DirectoryInfo(_base));
        Directory.Delete(_base, recursive: true);
    }

    private static void RemoveLinks(DirectoryInfo directory)
    {
        foreach (DirectoryInfo child in directory.GetDirectories("*", new EnumerationOptions { AttributesToSkip = 0 }))
        {
            if ((child.Attributes & FileAttributes.ReparsePoint) != 0)
            {
                child.Delete();
            }
            else
            {
                RemoveLinks(child);
            }
        }
    }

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

    private static void NeedsLinks() => Assert.SkipUnless(CanLinkFiles, "needs a symbolic link to a file");

    // Windows lets only an elevated user, or anyone in developer mode, make one.
    internal static bool CanLinkFiles { get; } = ProbeFileLinks();

    private static bool ProbeFileLinks()
    {
        string directory = Directory.CreateTempSubdirectory("link-").FullName;
        try
        {
            File.CreateSymbolicLink(Path.Join(directory, "link"), Path.Join(directory, "target"));
            return true;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return false;
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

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
        Assert.SkipWhen(OperatingSystem.IsWindows(), "Windows does not let go of the name of an open file; see the next test");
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
    public async Task OnWindowsAnUploadInProgressCannotBeSwapped()
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "elsewhere an open file can be replaced; see the test before");
        await using IFileUpload upload = await _store.BeginWriteAsync(P("/d/f"), new FileWriteOptions());
        await upload.WriteAsync("mine"u8.ToArray());
        string temporary = Assert.Single(Directory.GetFiles(Path.Join(_root, "d")));

        Assert.Throws<IOException>(() => File.Delete(temporary));
        Assert.Throws<IOException>(() => File.Move(temporary, Path.Join(_outside, "aside")));
        await upload.CommitAsync();

        Assert.Equal("mine", await File.ReadAllTextAsync(Path.Join(_root, "d", "f")));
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
        if (target != "directory")
        {
            NeedsLinks();
        }

        await _store.RecordLostUploadAsync(P("/f"));
        string record = Assert.Single(Directory.GetFiles(_root));
        File.Delete(record);
        string other = Path.Join(_outside, "other");
        if (target == "directory")
        {
            await File.WriteAllTextAsync(other, "theirs");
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
        AssertOutsideUntouched();
    }

    [Fact]
    public async Task ADirectoryAtARecordsNameIsKeptAndTheRecordFails()
    {
        await _store.RecordLostUploadAsync(P("/f"));
        string record = Assert.Single(Directory.GetFiles(_root));
        File.Delete(record);
        Directory.CreateDirectory(record);
        string inside = Path.Join(record, "inside");
        await File.WriteAllTextAsync(inside, "theirs");

        await Assert.ThrowsAnyAsync<FileTransferException>(async () => await _store.RecordLostUploadAsync(P("/f")));

        Assert.Equal("theirs", await File.ReadAllTextAsync(inside));
        Assert.Equal([record], Directory.GetFileSystemEntries(_root).Where(e => e != Path.Join(_root, "d")));
    }

    [Fact]
    public async Task ALinkAtAKeptUploadsNameIsReplacedByTheUpload()
    {
        var first = (IResumableUpload)await _store.BeginWriteAsync(P("/d/f"), new FileWriteOptions());
        await first.SuspendAsync("alice");
        string kept = Assert.Single(Directory.GetFiles(Path.Join(_root, "d")));
        File.Delete(kept);
        await LinkToOutsideAsync(kept);

        var second = (IResumableUpload)await _store.BeginWriteAsync(P("/d/f"), new FileWriteOptions());
        await second.WriteAsync("mine"u8.ToArray());
        await second.SuspendAsync("alice");

        Assert.Equal(4, await _store.GetSuspendedLengthAsync(P("/d/f"), "alice"));
        AssertOutsideUntouched();
    }

    [Theory]
    [InlineData("part")]
    [InlineData("part note")]
    [InlineData("upload note")]
    public async Task ALinkAtAMultipartNameIsReplacedAndGoesWithTheUpload(string name)
    {
        byte[] content = "mine"u8.ToArray();
#pragma warning disable CA5351 // The store names a part for the MD5 of its content, as S3 clients expect of its tag.
        string tag = Convert.ToHexStringLower(MD5.HashData(content));
#pragma warning restore CA5351
        string id = await _store.CreateMultipartUploadAsync(P("/d/f"), new FileWriteOptions());
        string directory = Assert.Single(Directory.GetDirectories(Path.Join(_root, "d")));
        string at = Path.Join(directory, name switch { "part" => "p00001-" + tag, "part note" => "n00001-" + tag, _ => "n" });
        await LinkToOutsideAsync(at);
        // And one that nothing is renamed onto.
        LocalFileStoreTests.DirectoryLink(Path.Join(directory, "p00002-" + tag), _outside);

        UploadPart part = await _store.UploadPartAsync(P("/d/f"), id, 1, new MemoryStream(content));
        await _store.SetMultipartNoteAsync(P("/d/f"), id, part, [1]);
        await _store.SetMultipartNoteAsync(P("/d/f"), id, null, [2]);

        Assert.Equal([part], await _store.ListPartsAsync(P("/d/f"), id));
        MultipartNotes notes = (await _store.GetMultipartNotesAsync(P("/d/f"), id))!;
        Assert.Equal([2], notes.Upload);
        Assert.Equal([1], Assert.Single(notes.Parts).Note);
        await _store.AbortMultipartUploadAsync(P("/d/f"), id);
        Assert.False(Path.Exists(directory));
        AssertOutsideUntouched();
    }

    private async Task LinkToOutsideAsync(string link)
    {
        await File.WriteAllTextAsync(Path.Join(_outside, "other"), "theirs");
        LocalFileStoreTests.DirectoryLink(link, _outside);
    }

    private void AssertOutsideUntouched()
    {
        string only = Assert.Single(Directory.GetFileSystemEntries(_outside));
        Assert.Equal("theirs", File.ReadAllText(only));
    }
}
