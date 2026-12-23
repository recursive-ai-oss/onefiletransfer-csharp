using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Stores;

namespace OneFileTransfer.Tests;

public sealed class LocalPlantedRecordTests : IDisposable
{
    private readonly string _base = Path.Join(Path.GetTempPath(), "oft-planted-" + Guid.NewGuid().ToString("N"));

    public LocalPlantedRecordTests() => Directory.CreateDirectory(_base);

    public void Dispose() => Directory.Delete(_base, recursive: true);

    // The name of the record of a cut upload follows from the file's name, so another process that can write below the root
    // can put a link there before the store writes it.
    [Fact]
    public async Task ALinkAtTheNameOfALostUploadRecordIsNotWrittenThrough()
    {
        if (OperatingSystem.IsWindows())
        {
            Assert.Skip("needs a symbolic link");
        }

        string root = Directory.CreateDirectory(Path.Join(_base, "root")).FullName;
        string outside = Path.Join(Directory.CreateDirectory(Path.Join(_base, "outside")).FullName, "created-by-the-server");
        var store = new LocalFileStore(root);
        VirtualPath file = VirtualPath.Parse("/report.csv");

        await store.RecordLostUploadAsync(file);
        string record = Assert.Single(Directory.GetFiles(root));
        File.Delete(record);
        File.CreateSymbolicLink(record, outside);

        try
        {
            await store.RecordLostUploadAsync(file);
        }
        catch (FileTransferException)
        {
            // Refusing is as good as replacing the link.
        }

        Assert.False(File.Exists(outside), "a file was created outside the root");
    }
}
