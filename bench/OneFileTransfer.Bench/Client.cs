using System.Threading.Tasks;

namespace OneFileTransfer.Bench;

/// <summary>What a row asks of a client. Paths are below the directory the side keeps its files in, separated by '/'.</summary>
internal interface IBenchClient : IAsyncDisposable
{
    Task UploadAsync(string path, ReadOnlyMemory<byte> content);

    /// <summary>Reads a file into <paramref name="into"/> and gives its length.</summary>
    Task<int> DownloadAsync(string path, byte[] into);

    /// <summary>Lists a directory and gives the number of entries in it.</summary>
    Task<int> ListAsync(string path);
}

/// <summary>The files a server has, reached without the protocol under test, to set rows up and check them.</summary>
internal interface IBenchStore
{
    Task WriteAsync(string path, ReadOnlyMemory<byte> content);

    /// <summary>Removes a directory or file, and leaves an empty directory in its place when asked.</summary>
    Task ResetAsync(string path, bool asDirectory);

    Task<byte[]> ReadAsync(string path);
}

internal sealed class DiskStore(string root) : IBenchStore
{
    public async Task WriteAsync(string path, ReadOnlyMemory<byte> content)
    {
        string full = Path.Combine(root, path);
        Directory.CreateDirectory(Path.GetDirectoryName(full)!);
        await File.WriteAllBytesAsync(full, content);
    }

    public Task ResetAsync(string path, bool asDirectory)
    {
        string full = Path.Combine(root, path);
        if (Directory.Exists(full))
        {
            Directory.Delete(full, recursive: true);
        }
        else
        {
            File.Delete(full);
        }

        if (asDirectory)
        {
            Directory.CreateDirectory(full);
        }

        return Task.CompletedTask;
    }

    public Task<byte[]> ReadAsync(string path) => File.ReadAllBytesAsync(Path.Combine(root, path));
}
