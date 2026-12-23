using System;
using System.Collections.Generic;
using System.IO;
using System.Threading.Tasks;
using RecursiveAI.OneFileTransfer.Stores;

namespace RecursiveAI.OneFileTransfer.Interop;

// The storage a check runs on, chosen by the environment, and the means to look at what it holds.
//   OFT_TARGET           local (default), minio, seaweedfs, azure or gcs
//   OFT_TARGET_ENDPOINT  the stand-in's address, on the loopback interface (tests/Interop/target.sh starts one)
//   OFT_TARGET_BUCKET    the bucket or container, which exists already
// Only stand-ins with test credentials: an address that is not on this machine is refused.
internal static class InteropTarget
{
    public static string Name { get; } = Environment.GetEnvironmentVariable("OFT_TARGET") is { Length: > 0 } name ? name : "local";

    public static bool IsLocal => Name == "local";

    // The given storage for local disk; otherwise the chosen target, below the given prefix.
    public static Storage Create(Storage local, string prefix = "{user}")
    {
        if (IsLocal)
        {
            return local;
        }

        var endpoint = new Uri(Required("OFT_TARGET_ENDPOINT"));
        if (!endpoint.IsLoopback)
        {
            throw new InvalidOperationException("OFT_TARGET_ENDPOINT has to be a server on this machine.");
        }

        string bucket = Required("OFT_TARGET_BUCKET");
        return Name switch
        {
            "minio" or "seaweedfs" => Storage.S3(bucket, prefix, new S3ClientSettings
            {
                Endpoint = endpoint,
                Region = "us-east-1",
                Credentials = AwsCredentialProviders.Static("test-access-key", "test-secret-key-not-a-real-one"),
                AllowInsecureHttp = true,
            }),

            // The development account Azurite documents, whose key the library holds.
            "azure" => Storage.AzureBlob(bucket, prefix, new AzureBlobClientSettings
            {
                ConnectionString = "UseDevelopmentStorage=true",
                Endpoint = new Uri(endpoint, "devstoreaccount1"),
                AllowInsecureHttp = true,
                EnvironmentVariables = _ => null,
            }),
            "gcs" => Storage.Gcs(bucket, prefix, new GcsClientSettings
            {
                Endpoint = endpoint,
                Credentials = GoogleCredentialProviders.Anonymous(),
                AllowInsecureHttp = true,
            }),
            _ => throw new InvalidOperationException("OFT_TARGET is not one of local, minio, seaweedfs, azure, gcs: " + Name),
        };
    }

    private static string Required(string variable) =>
        Environment.GetEnvironmentVariable(variable) is { Length: > 0 } value
            ? value
            : throw new InvalidOperationException(variable + " is not set; see tests/Interop/README.md.");
}

// One user's files as the storage holds them, read and changed without going through a protocol. Paths are relative to the
// user's root; "" is the root itself.
internal sealed class StoredFiles(Storage storage, string user)
{
    private readonly StorageLocation _location = storage.Resolve(user);

    public ValueTask<FileEntry?> StatAsync(string path) => _location.Store.StatAsync(At(path));

    public async Task<byte[]?> ReadAsync(string path)
    {
        if (await StatAsync(path) is not { IsDirectory: false })
        {
            return null;
        }

        var content = new MemoryStream();
        await _location.Store.DownloadAsync(At(path), content);
        return content.ToArray();
    }

    public async Task<bool> HoldsAsync(string path, byte[] expected) => await ReadAsync(path) is { } found && found.AsSpan().SequenceEqual(expected);

    public async Task WriteAsync(string path, Stream content)
    {
        VirtualPath target = At(path);
        await CreateDirectoriesAsync(target.Parent);
        await _location.Store.UploadAsync(target, content);
    }

    public async Task CreateDirectoryAsync(string path) => await CreateDirectoriesAsync(At(path));

    // A file, or a directory with everything in it; nothing when there is nothing.
    public async Task DeleteAsync(string path)
    {
        if (await StatAsync(path) is not { } entry)
        {
            return;
        }

        if (!entry.IsDirectory)
        {
            await _location.Store.DeleteFileAsync(At(path));
            return;
        }

        foreach ((string name, FileEntry child) in await ListAsync(path, recursive: false))
        {
            await DeleteAsync(path.Length == 0 ? name : path + "/" + name);
        }

        if (path.Length > 0)
        {
            await _location.Store.DeleteDirectoryAsync(At(path));
        }
    }

    // Names relative to the directory, in ordinal order.
    public async Task<SortedDictionary<string, FileEntry>> ListAsync(string directory, bool recursive = true)
    {
        var found = new SortedDictionary<string, FileEntry>(StringComparer.Ordinal);
        await ListInto(At(directory), "", recursive, found);
        return found;
    }

    private async Task ListInto(VirtualPath directory, string prefix, bool recursive, SortedDictionary<string, FileEntry> found)
    {
        string? token = null;
        do
        {
            ListPage page = await _location.Store.ListAsync(directory, new ListRequest { ContinuationToken = token });
            foreach (FileEntry entry in page.Entries)
            {
                found[prefix + entry.Name] = entry;
                if (recursive && entry.IsDirectory)
                {
                    await ListInto(entry.Path, prefix + entry.Name + "/", recursive, found);
                }
            }

            token = page.ContinuationToken;
        }
        while (token is not null);
    }

    private async Task CreateDirectoriesAsync(VirtualPath directory)
    {
        if (directory.Name.Length == 0 || await _location.Store.StatAsync(directory) is not null)
        {
            return;
        }

        await CreateDirectoriesAsync(directory.Parent);
        await _location.Store.CreateDirectoryAsync(directory);
    }

    private VirtualPath At(string path) => path.Length == 0 ? _location.Root : _location.Root.Combine(VirtualPath.ParseRelative(path));
}
