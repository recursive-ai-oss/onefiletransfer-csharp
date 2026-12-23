using System.Buffers;
using System.Globalization;
using System.Linq;
using System.Security.Cryptography;
using Microsoft.Win32.SafeHandles;

namespace RecursiveAI.OneFileTransfer.Stores;

// Multipart uploads. Each is a directory under a reserved name in the deepest existing directory of its destination, so
// it is on the same file system, follows that directory when it is renamed, and is found again after a restart. The name
// holds the upload id and a hash of the destination. A part is one file, named for its number and the MD5 of its content,
// and is never changed once it has that name: sending it again makes a new file and removes the old one.
public sealed partial class LocalFileStore
{
    /// <summary>How long a multipart upload that receives nothing is kept by default: 7 days.</summary>
    public static readonly TimeSpan DefaultMultipartLifetime = TimeSpan.FromDays(7);

    private const string MultipartPrefix = Reserved + "m-";
    private const int MaxPartNumber = 99_999;

    // Held around every change to a multipart directory. Shared by all instances, since two may serve one directory.
    private static readonly Lock MultipartLock = new();

    /// <inheritdoc/>
    public ValueTask<string> CreateMultipartUploadAsync(VirtualPath path, FileWriteOptions options, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(options);
        return Run(() =>
        {
            Location at = Locate(path);
            CheckCanHoldFile(path, at, options.Overwrite);
            Directory.CreateDirectory(_root);
            string id = RandomNumberGenerator.GetHexString(32, lowercase: true);
            string[] names = NamesOf(path);
            lock (MultipartLock)
            {
                Directory.CreateDirectory(Path.Join(at.Existing, MultipartName(names.Skip(DepthOf(at.Existing)), id, options.Overwrite)));
            }

            return id;
        }, cancellationToken);
    }

    /// <inheritdoc/>
    public async ValueTask<UploadPart> UploadPartAsync(VirtualPath path, string uploadId, int partNumber, Stream content, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(content);
        if (partNumber is < 1 or > MaxPartNumber)
        {
            throw new TransferProtocolException("The part number is out of range.");
        }

        // The part arrives beside the upload's directory, where an abandoned one is cleaned up like any other upload.
        string temp = "";
        SafeFileHandle handle = await Run(() =>
        {
            string upload = FindMultipart(path, uploadId).Directory;
            Directory.SetLastWriteTimeUtc(upload, DateTime.UtcNow);
            temp = NewTempPath(Path.GetDirectoryName(upload)!);
            return OpenNewTemp(temp);
        }, cancellationToken).ConfigureAwait(false);
        try
        {
            using var hash = IncrementalHash.CreateHash(HashAlgorithmName.MD5);
            byte[] buffer = ArrayPool<byte>.Shared.Rent(FileStoreExtensions.CopyBufferBytes);
            long length = 0;
            try
            {
                int read;
                while ((read = await content.ReadAsync(buffer, cancellationToken).ConfigureAwait(false)) > 0)
                {
                    hash.AppendData(buffer, 0, read);
                    await WriteFileAsync(handle, buffer.AsMemory(0, read), length, cancellationToken).ConfigureAwait(false);
                    length += read;
                }
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(buffer);
            }

            // MD5 is the content tag S3 clients compare a part with. It protects nothing.
            string etag = Convert.ToHexStringLower(hash.GetHashAndReset());
            return await Run(() =>
            {
                lock (MultipartLock)
                {
                    string upload = FindMultipart(path, uploadId).Directory;
                    File.SetLastWriteTimeUtc(handle, DateTime.UtcNow);
                    handle.Dispose();
                    RequireWalked(temp);
                    string name = PartName(partNumber, etag);
                    // One with this name already holds this content, and may be open for assembly, which on Windows cannot be
                    // renamed over.
                    string published = Path.Join(upload, name);
                    if (AttributesOf(published) is not { } present || (present & (FileAttributes.ReparsePoint | FileAttributes.Directory)) != 0)
                    {
                        MoveOntoOwnName(temp, published);
                    }

                    foreach (string other in Directory.EnumerateFiles(upload, name[..7] + "*", AllEntries))
                    {
                        if (Path.GetFileName(other) != name)
                        {
                            File.Delete(other);
                        }
                    }

                    return new UploadPart(partNumber, length, etag);
                }
            }, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            handle.Dispose();
            TryDelete(temp);
        }
    }

    /// <inheritdoc/>
    public ValueTask<IReadOnlyList<UploadPart>> ListPartsAsync(VirtualPath path, string uploadId, CancellationToken cancellationToken = default) => Run<IReadOnlyList<UploadPart>>(() =>
    {
        SortedDictionary<int, (UploadPart Part, DateTime Written)> parts = [];
        lock (MultipartLock)
        {
            foreach (FileSystemInfo info in new DirectoryInfo(FindMultipart(path, uploadId).Directory).EnumerateFileSystemInfos("p*", AllEntries))
            {
                if (info is FileInfo file && !IsLink(file) && ReadPartName(file.Name) is var (number, etag)
                    && (!parts.TryGetValue(number, out var other) || other.Written < file.LastWriteTimeUtc))
                {
                    parts[number] = (new UploadPart(number, file.Length, etag), file.LastWriteTimeUtc);
                }
            }
        }

        return [.. parts.Values.Select(item => item.Part)];
    }, cancellationToken);

    /// <inheritdoc/>
    public async ValueTask<IFileUpload> AssembleAsync(VirtualPath path, string uploadId, IReadOnlyList<UploadPart> parts, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(parts);
        (string directory, bool overwrite, List<string> files) = await Run(() =>
        {
            (string directory, bool overwrite) = FindMultipart(path, uploadId);
            List<string> files = [];
            int previous = 0;
            foreach (UploadPart part in parts)
            {
                string? file = part.Number > previous && part.Number <= MaxPartNumber && part.ETag is { Length: 32 } && IsHex(part.ETag, 32)
                    ? Path.Join(directory, PartName(part.Number, part.ETag))
                    : null;
                if (file is null || AttributesOf(file) is not { } attributes || (attributes & (FileAttributes.ReparsePoint | FileAttributes.Directory)) != 0)
                {
                    throw new TransferProtocolException("The part list does not match the uploaded parts.");
                }

                files.Add(file);
                previous = part.Number;
            }

            if (files.Count == 0)
            {
                throw new TransferProtocolException("The part list is empty.");
            }

            CheckCanHoldFile(path, Locate(path), overwrite);
            Directory.SetLastWriteTimeUtc(directory, DateTime.UtcNow);
            return (directory, overwrite, files);
        }, cancellationToken).ConfigureAwait(false);

        // One part is the whole file already: commit renames it, and nothing is copied.
        if (files.Count == 1)
        {
            return new SinglePart(this, path, directory, files[0], overwrite);
        }

        IFileUpload upload = await BeginWriteAsync(path, new FileWriteOptions { Overwrite = overwrite }, cancellationToken).ConfigureAwait(false);
        byte[] buffer = ArrayPool<byte>.Shared.Rent(FileStoreExtensions.CopyBufferBytes);
        try
        {
            foreach (string file in files)
            {
                using SafeFileHandle part = await Run(() => OpenPart(directory, file), cancellationToken).ConfigureAwait(false);
                using var content = new HandleStream(part, 0, RandomAccess.GetLength(part), ownsHandle: false);
                int read;
                while ((read = await content.ReadAsync(buffer, cancellationToken).ConfigureAwait(false)) > 0)
                {
                    await upload.WriteAsync(buffer.AsMemory(0, read), cancellationToken).ConfigureAwait(false);
                }
            }
        }
        catch
        {
            await upload.DisposeAsync().ConfigureAwait(false);
            throw;
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }

        ((Upload)upload).CompletesMultipart(directory);
        return upload;
    }

    /// <inheritdoc/>
    public ValueTask AbortMultipartUploadAsync(VirtualPath path, string uploadId, CancellationToken cancellationToken = default) => Run(() =>
    {
        lock (MultipartLock)
        {
            string directory = FindMultipart(path, uploadId).Directory;
            if (!TryRemoveMultipart(directory))
            {
                throw new RemoteStorageException("The upload could not be removed completely.");
            }
        }
    }, cancellationToken);

    private static string MultipartName(IEnumerable<string> names, string id, bool overwrite) =>
        $"{MultipartPrefix}{PathHash(names)}-{id}-{(overwrite ? 'o' : 'n')}";

    private static bool IsMultipart(string name) =>
        name.Length == MultipartPrefix.Length + 67 && name.StartsWith(MultipartPrefix, StringComparison.Ordinal)
        && IsHex(name.AsSpan(MultipartPrefix.Length, 32), 32) && name[^35] == '-' && IsHex(name.AsSpan(name.Length - 34, 32), 32)
        && name[^2] == '-' && name[^1] is 'o' or 'n';

    private static string PartName(int number, string etag) => string.Create(CultureInfo.InvariantCulture, $"p{number:d5}-{etag}");

    private static (int Number, string ETag)? ReadPartName(string name) =>
        name.Length == 39 && name[0] == 'p' && name[6] == '-' && IsHex(name.AsSpan(7), 32)
        && int.TryParse(name.AsSpan(1, 5), NumberStyles.None, CultureInfo.InvariantCulture, out int number) && number > 0
            ? (number, name[7..])
            : null;

    // The directory of a pending upload, which only the path it was made for and its id together can find.
    private (string Directory, bool Overwrite) FindMultipart(VirtualPath path, string uploadId)
    {
        ArgumentNullException.ThrowIfNull(uploadId);
        if (IsHex(uploadId, 32))
        {
            foreach ((string holder, IEnumerable<string> names) in Holders(path))
            {
                foreach (bool overwrite in (ReadOnlySpan<bool>)[true, false])
                {
                    string directory = Path.Join(holder, MultipartName(names, uploadId, overwrite));
                    if (AttributesOf(directory) is { } attributes && (attributes & FileAttributes.ReparsePoint) == 0
                        && (attributes & FileAttributes.Directory) != 0)
                    {
                        return (directory, overwrite);
                    }
                }
            }
        }

        throw new PathNotFoundException("No such upload.");
    }

    // A part, and the upload's directory, must be what they were: present and not links.
    private static void RequirePart(string directory, string file)
    {
        if (AttributesOf(directory) is not { } holder || (holder & FileAttributes.ReparsePoint) != 0
            || AttributesOf(file) is not { } part || (part & FileAttributes.ReparsePoint) != 0)
        {
            throw new PathNotFoundException("No such upload.");
        }
    }

    private SafeFileHandle OpenPart(string directory, string file)
    {
        RequirePart(directory, file);
        SafeFileHandle handle = File.OpenHandle(file, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete, FileOptions.Asynchronous | FileOptions.SequentialScan);
        try
        {
            // Either may have been replaced between the check and the open.
            VerifyOpened(handle, Path.GetRelativePath(_root, file));
            RequirePart(directory, file);
            return handle;
        }
        catch
        {
            handle.Dispose();
            throw;
        }
    }

    // Removes what the target itself put there, and the directory if that empties it. Callers hold the multipart lock.
    private static bool TryRemoveMultipart(string directory)
    {
        try
        {
            var info = new DirectoryInfo(directory);
            if (!info.Exists || IsLink(info))
            {
                return true;
            }

            // A link at one of these names goes too, by itself. A real directory is not the store's and keeps the upload's there.
            foreach (FileSystemInfo entry in info.EnumerateFileSystemInfos("*", AllEntries))
            {
                if ((entry is FileInfo || IsLink(entry))
                    && (entry.Name == "n" || ReadPartName(entry.Name) is not null || ReadPartNoteName(entry.Name) is not null))
                {
                    entry.Delete();
                }
            }

            info.Delete(recursive: false);
            return true;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    // Removes an upload that has received nothing for its whole lifetime. A part arriving or published renews it.
    private bool TryRemoveExpiredMultipart(FileSystemInfo info)
    {
        lock (MultipartLock)
        {
            info.Refresh();
            return info.Exists && DateTime.UtcNow - info.LastWriteTimeUtc >= _multipartLifetime && TryRemoveMultipart(info.FullName);
        }
    }

    // The staged form of a multipart upload of one part.
    private sealed class SinglePart(LocalFileStore store, VirtualPath path, string directory, string file, bool overwrite) : IFileUpload
    {
        private bool _done;

        public long Length { get; } = new FileInfo(file).Length;

        public ValueTask WriteAsync(ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default) =>
            throw new InvalidOperationException("The upload is closed for writing.");

        public ValueTask<Stream> OpenStagedAsync(CancellationToken cancellationToken = default)
        {
            ObjectDisposedException.ThrowIf(_done, this);
            return Run<Stream>(() =>
            {
                SafeFileHandle handle = store.OpenPart(directory, file);
                return new HandleStream(handle, 0, Length, ownsHandle: true);
            }, cancellationToken);
        }

        public ValueTask<FileEntry> CommitAsync(CancellationToken cancellationToken = default) => Run(() =>
        {
            ObjectDisposedException.ThrowIf(_done, this);
            lock (store._lock)
            {
                lock (MultipartLock)
                {
                    // Gone if the upload was aborted, or the part sent again, since it was assembled.
                    RequirePart(directory, file);
                    File.SetLastWriteTimeUtc(file, DateTime.UtcNow);
                    FileEntry entry = store.Publish(path, file, overwrite, held: null);
                    _done = true;
                    TryRemoveMultipart(directory);
                    return entry;
                }
            }
        }, cancellationToken);

        // The part stays until the multipart upload itself is aborted.
        public ValueTask AbortAsync(CancellationToken cancellationToken = default)
        {
            _done = true;
            return default;
        }

        public ValueTask DisposeAsync() => AbortAsync();
    }
}
