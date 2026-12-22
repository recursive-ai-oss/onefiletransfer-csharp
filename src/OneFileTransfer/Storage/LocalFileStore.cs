using System.Buffers;
using System.IO.Enumeration;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace RecursiveAI.OneFileTransfer.Stores;

/// <summary>
/// A directory on a local or mounted file system. Links are never followed: a symbolic link, junction or other reparse point
/// below the root is refused wherever a path goes through it or names it, wherever it points, and is left out of listings. A name
/// must be spelled exactly as it is on disk, so a case-insensitive file system or a Windows short name cannot give one file a
/// second name. Uploads are written beside their destination under a reserved name starting <c>.~oft-</c>, which no path may
/// use, and renamed into place on commit. The root directory is created on first write.
/// </summary>
/// <remarks>
/// Someone who can change the directory by other means can still defeat parts of this; the documentation on storage targets says
/// how. Content types and metadata are not kept. Files are not flushed to the device before the commit rename.
/// </remarks>
public sealed partial class LocalFileStore : IResumableFileStore
{
    /// <summary>How long a suspended upload is kept by default: 24 hours.</summary>
    public static readonly TimeSpan DefaultSuspendedLifetime = TimeSpan.FromHours(24);

    private const string Reserved = ".~oft-";
    private const string TempPrefix = Reserved + "t-";
    private const string SuspendedPrefix = Reserved + "s-";

    // An unfinished upload nobody holds open is removed once it has also been untouched this long, so a file system
    // without locking does not lose a live upload that merely stalled.
    private static readonly TimeSpan AbandonedAfter = TimeSpan.FromHours(1);

    private static readonly SearchValues<char> HexDigits = SearchValues.Create("0123456789abcdef");

    // VirtualPath already refuses the rest of what Windows cannot hold.
    private static readonly SearchValues<char> NotOnWindows = SearchValues.Create("<>\"|?*");

    private static readonly EnumerationOptions AllEntries = new()
    {
        AttributesToSkip = 0,
        IgnoreInaccessible = false,
        MatchType = MatchType.Simple,
        MatchCasing = MatchCasing.CaseInsensitive,
    };

    private readonly Lock _lock = new();
    private readonly string _root;
    private readonly TimeSpan _suspendedLifetime;
    private string? _realRoot;

    /// <summary>Serves the files under a directory.</summary>
    /// <param name="rootDirectory">
    /// The directory, relative to the current directory if not absolute. It is trusted: links in this path itself are followed.
    /// </param>
    /// <param name="suspendedLifetime">How long suspended uploads are kept; <see cref="DefaultSuspendedLifetime"/> if null.</param>
    public LocalFileStore(string rootDirectory, TimeSpan? suspendedLifetime = null)
    {
        ArgumentException.ThrowIfNullOrEmpty(rootDirectory);
        _root = Path.TrimEndingDirectorySeparator(Path.GetFullPath(rootDirectory));
        _suspendedLifetime = suspendedLifetime ?? DefaultSuspendedLifetime;
        ArgumentOutOfRangeException.ThrowIfLessThan(_suspendedLifetime, TimeSpan.Zero, nameof(suspendedLifetime));
    }

    private enum Found
    {
        Missing,
        File,
        Directory,

        // The name reaches something that is spelled differently on disk.
        Alias,

        // A file is where a directory is needed.
        Blocked,
    }

    /// <inheritdoc/>
    public ValueTask<FileEntry?> StatAsync(VirtualPath path, CancellationToken cancellationToken = default) => Run(() =>
    {
        if (path.IsRoot)
        {
            return new FileEntry(path, FileEntryKind.Directory, 0, null);
        }

        Location at = Locate(path);
        return at.Found switch
        {
            Found.File => Entry(path, new FileInfo(at.FullPath)),
            Found.Directory => Entry(path, new DirectoryInfo(at.FullPath)),
            _ => null,
        };
    }, cancellationToken);

    /// <inheritdoc/>
    public ValueTask<ListPage> ListAsync(VirtualPath directory, ListRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentOutOfRangeException.ThrowIfLessThan(request.PageSize, 1, nameof(request));
        return Run(() =>
        {
            Location at = Locate(directory);
            if (at.Found != Found.Directory)
            {
                return directory.IsRoot && at.Found == Found.Missing ? new ListPage([], null) : throw new PathNotFoundException();
            }

            List<(string Key, FileEntry Entry)> found = [];
            string prefix = directory.IsRoot ? "" : directory.Value[1..] + "/";
            Collect(at.FullPath, prefix, request, found, cancellationToken);

            // A directory swapped for a link while it was being read must not be reported.
            if (Locate(directory).Found != Found.Directory)
            {
                throw new PathNotFoundException();
            }

            string? token = null;
            if (found.Count > request.PageSize)
            {
                found.RemoveAt(found.Count - 1);
                token = found[^1].Key;
            }

            return new ListPage([.. found.Select(item => item.Entry)], token);
        }, cancellationToken);
    }

    /// <inheritdoc/>
    public ValueTask<Stream> OpenReadAsync(VirtualPath path, ByteRange range = default, CancellationToken cancellationToken = default)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(range.Offset, nameof(range));
        if (range.Length is { } length)
        {
            ArgumentOutOfRangeException.ThrowIfNegative(length, nameof(range));
        }

        return Run<Stream>(() =>
        {
            SafeFileHandle handle = OpenVerified(path);
            try
            {
                long size = RandomAccess.GetLength(handle);
                long start = Math.Min(range.Offset, size);
                return new HandleStream(handle, start, Math.Min(range.Length ?? long.MaxValue, size - start), ownsHandle: true);
            }
            catch
            {
                handle.Dispose();
                throw;
            }
        }, cancellationToken);
    }

    /// <inheritdoc/>
    public ValueTask CreateDirectoryAsync(VirtualPath path, CancellationToken cancellationToken = default) => Run(() =>
    {
        lock (_lock)
        {
            if (path.IsRoot || Locate(path).Found is Found.File or Found.Directory or Found.Alias)
            {
                throw new PathConflictException("Something with that name already exists.");
            }

            CreateDirectories(path);
        }
    }, cancellationToken);

    /// <inheritdoc/>
    public ValueTask DeleteFileAsync(VirtualPath path, CancellationToken cancellationToken = default) => Run(() =>
    {
        lock (_lock)
        {
            Location at = Locate(path);
            if (at.Found != Found.File)
            {
                throw new PathNotFoundException();
            }

            File.Delete(at.FullPath);
        }
    }, cancellationToken);

    /// <inheritdoc/>
    public ValueTask DeleteDirectoryAsync(VirtualPath path, CancellationToken cancellationToken = default) => Run(() =>
    {
        if (path.IsRoot)
        {
            throw new PathConflictException("The root cannot be deleted.");
        }

        lock (_lock)
        {
            Location at = Locate(path);
            if (at.Found != Found.Directory)
            {
                throw new PathNotFoundException();
            }

            // Abandoned and suspended uploads do not keep a directory alive; anything else, listed or not, does.
            List<FileSystemInfo> content = [.. new DirectoryInfo(at.FullPath).EnumerateFileSystemInfos("*", AllEntries)];
            content.RemoveAll(info => !IsLink(info) && IsTemp(info.Name) && TryRemove(info.FullName, info, AbandonedAfter));
            if (content.Any(info => IsLink(info) || info is not FileInfo || !IsSuspended(info.Name)))
            {
                throw new PathConflictException("The directory is not empty.");
            }

            foreach (FileSystemInfo suspended in content)
            {
                File.Delete(suspended.FullName);
            }

            Directory.Delete(at.FullPath, recursive: false);
        }
    }, cancellationToken);

    /// <inheritdoc/>
    public async ValueTask CopyFileAsync(VirtualPath source, VirtualPath destination, bool overwrite, CancellationToken cancellationToken = default)
    {
        Stream content = await OpenReadAsync(source, default, cancellationToken).ConfigureAwait(false);
        await using (content.ConfigureAwait(false))
        {
            if (source == destination)
            {
                throw new PathConflictException("The source and destination are the same.");
            }

            IFileUpload upload = await BeginWriteAsync(destination, new FileWriteOptions { Overwrite = overwrite }, cancellationToken).ConfigureAwait(false);
            await using (upload.ConfigureAwait(false))
            {
                byte[] buffer = ArrayPool<byte>.Shared.Rent(FileStoreExtensions.CopyBufferBytes);
                try
                {
                    int read;
                    while ((read = await content.ReadAsync(buffer, cancellationToken).ConfigureAwait(false)) > 0)
                    {
                        await upload.WriteAsync(buffer.AsMemory(0, read), cancellationToken).ConfigureAwait(false);
                    }
                }
                finally
                {
                    ArrayPool<byte>.Shared.Return(buffer);
                }

                await upload.CommitAsync(cancellationToken).ConfigureAwait(false);
            }
        }
    }

    /// <inheritdoc/>
    public ValueTask MoveAsync(VirtualPath source, VirtualPath destination, bool overwrite, CancellationToken cancellationToken = default) => Run(() =>
    {
        lock (_lock)
        {
            Location from = Locate(source);
            if (from.Found is not (Found.File or Found.Directory))
            {
                throw new PathNotFoundException();
            }

            if (source == destination)
            {
                return;
            }

            if (source.IsRoot || destination.IsRoot || destination.IsWithin(source))
            {
                throw new PathConflictException("The root cannot be moved, and a directory cannot be moved into itself.");
            }

            Location to = Locate(destination);
            bool isFile = from.Found == Found.File;

            // Changing only the spelling of a name, on a file system that treats both spellings as one.
            bool respelling = to.Found == Found.Alias && source.Parent == destination.Parent
                && to.Existing == Path.GetDirectoryName(from.FullPath)
                && string.Equals(source.Name.Normalize(), destination.Name.Normalize(), StringComparison.OrdinalIgnoreCase);
            if (!respelling)
            {
                bool replaceable = to.Found == Found.Missing || (to.Found == Found.File && isFile && overwrite);
                if (!replaceable)
                {
                    throw new PathConflictException("The destination cannot be replaced.");
                }

                CreateDirectories(destination.Parent);
            }

            string target = FullPathOf(destination);
            try
            {
                if (isFile && (overwrite || respelling))
                {
                    File.Move(from.FullPath, target, overwrite: true);
                }
                else if (isFile)
                {
                    MoveNew(from.FullPath, target);
                }
                else
                {
                    Directory.Move(from.FullPath, target);
                }
            }
            catch (IOException e) when (File.Exists(target) || Directory.Exists(target))
            {
                throw new PathConflictException("The destination cannot be replaced.", e);
            }
        }
    }, cancellationToken);

    /// <inheritdoc/>
    public ValueTask SetLastModifiedAsync(VirtualPath path, DateTimeOffset lastModified, CancellationToken cancellationToken = default) => Run(() =>
    {
        lock (_lock)
        {
            Location at = Locate(path);
            if (at.Found != Found.File)
            {
                throw new PathNotFoundException();
            }

            File.SetLastWriteTimeUtc(at.FullPath, lastModified.UtcDateTime);
        }
    }, cancellationToken);

    // Renames a file only if nothing has the new name. Outside Windows, File.Move looks first and renames after, so two
    // processes can both succeed; creating the name exclusively is what only one can do. The empty file made that way is
    // there for the instant before the rename replaces it.
    private static void MoveNew(string source, string destination)
    {
        if (OperatingSystem.IsWindows())
        {
            File.Move(source, destination, overwrite: false);
            return;
        }

        File.OpenHandle(destination, FileMode.CreateNew, FileAccess.Write).Dispose();
        try
        {
            File.Move(source, destination, overwrite: true);
        }
        catch
        {
            File.Delete(destination);
            throw;
        }
    }

    // Every file system failure leaves as one of the library's types. Their messages carry no host paths.
    private static FileTransferException? Translate(Exception e) => e switch
    {
        FileNotFoundException or DirectoryNotFoundException => new PathNotFoundException(innerException: e),
        UnauthorizedAccessException => new PermissionDeniedException(innerException: e),
        IOException => new RemoteStorageException(innerException: e),
        _ => null,
    };

    private static ValueTask<T> Run<T>(Func<T> operation, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        try
        {
            return new(operation());
        }
        catch (Exception e) when (Translate(e) is { } typed)
        {
            throw typed;
        }
    }

    private static ValueTask Run(Action operation, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        try
        {
            operation();
            return default;
        }
        catch (Exception e) when (Translate(e) is { } typed)
        {
            throw typed;
        }
    }

    // Null when there is nothing there. A link is reported as itself, never as what it points at.
    private static FileAttributes? AttributesOf(string fullPath)
    {
        FileAttributes attributes = new FileInfo(fullPath).Attributes;
        return attributes == (FileAttributes)(-1) ? null : attributes;
    }

    private static bool IsLink(FileSystemInfo info) => (info.Attributes & FileAttributes.ReparsePoint) != 0;

    private static bool IsTemp(string name) => name.StartsWith(TempPrefix, StringComparison.Ordinal) && IsHex(name.AsSpan(TempPrefix.Length), 32);

    private static bool IsSuspended(string name) =>
        name.Length == SuspendedPrefix.Length + 34 && name.StartsWith(SuspendedPrefix, StringComparison.Ordinal)
        && IsHex(name.AsSpan(SuspendedPrefix.Length, 32), 32) && name[^2] == '-' && name[^1] is 'o' or 'n';

    private static bool IsHex(ReadOnlySpan<char> text, int length) => text.Length == length && !text.ContainsAnyExcept(HexDigits);

    private static bool IsUsableName(string name) =>
        !name.StartsWith(Reserved, StringComparison.OrdinalIgnoreCase)
        && !(OperatingSystem.IsWindows() && name.AsSpan().ContainsAny(NotOnWindows));

    // The names under the root that a path goes through, refusing those this target cannot hold.
    private static string[] NamesOf(VirtualPath path)
    {
        string[] names = path.IsRoot ? [] : path.Value[1..].Split('/');
        return names.All(IsUsableName) ? names : throw new PermissionDeniedException("The path is not allowed on this storage target.");
    }

    private static bool IsSpelledOnDisk(string directory, string name)
    {
        // Where the same name in the other case does not exist, the file system is telling them apart and there is nothing
        // more to check. This spares reading the directory for most names outside Windows.
        if (!OperatingSystem.IsWindows() && Ascii.IsValid(name) && name.Any(char.IsAsciiLetter))
        {
            string swapped = string.Create(name.Length, name, static (chars, from) =>
            {
                for (int i = 0; i < chars.Length; i++)
                {
                    chars[i] = char.IsAsciiLetterLower(from[i]) ? char.ToUpperInvariant(from[i]) : char.ToLowerInvariant(from[i]);
                }
            });
            if (AttributesOf(Path.Join(directory, swapped)) is null)
            {
                return true;
            }
        }

        var matches = new FileSystemEnumerable<bool>(directory, static (ref FileSystemEntry _) => true, AllEntries)
        {
            ShouldIncludePredicate = (ref FileSystemEntry entry) => entry.FileName.SequenceEqual(name),
        };
        return matches.Any();
    }

    private static FileEntry Entry(VirtualPath path, FileSystemInfo info)
    {
        DateTimeOffset modified = new(info.LastWriteTimeUtc, TimeSpan.Zero);
        return info is FileInfo file
            ? new FileEntry(path, FileEntryKind.File, file.Length, modified) { ETag = $"{modified.UtcTicks:x}-{file.Length:x}" }
            : new FileEntry(path, FileEntryKind.Directory, 0, modified);
    }

    private string FullPathOf(VirtualPath path) => path.IsRoot ? _root : Path.Join(_root, Path.Join(NamesOf(path)));

    // Walks the path one name at a time, so that no link and no second spelling is ever passed through.
    private Location Locate(VirtualPath path)
    {
        string[] names = NamesOf(path);
        string current = _root;
        if (names.Length == 0)
        {
            return new(Directory.Exists(_root) ? Found.Directory : Found.Missing, _root, _root, 0);
        }

        string full = FullPathOf(path);
        for (int i = 0; i < names.Length; i++)
        {
            string next = Path.Join(current, names[i]);
            if (AttributesOf(next) is not { } attributes)
            {
                return new(Found.Missing, full, current, i);
            }

            if ((attributes & FileAttributes.ReparsePoint) != 0)
            {
                throw new PermissionDeniedException("The path goes through a link.");
            }

            if (!IsSpelledOnDisk(current, names[i]))
            {
                return new(Found.Alias, full, current, i);
            }

            bool isDirectory = (attributes & FileAttributes.Directory) != 0;
            if (i == names.Length - 1)
            {
                return new(isDirectory ? Found.Directory : Found.File, full, current, i);
            }

            if (!isDirectory)
            {
                return new(Found.Blocked, full, current, i);
            }

            current = next;
        }

        throw new InvalidOperationException();
    }

    // Callers hold the lock. Each new directory is checked after creation, since another process may have made
    // the same name in another spelling first.
    private void CreateDirectories(VirtualPath directory)
    {
        Directory.CreateDirectory(_root);
        string current = _root;
        foreach (string name in NamesOf(directory))
        {
            string next = Path.Join(current, name);
            if (AttributesOf(next) is null)
            {
                Directory.CreateDirectory(next);
            }

            FileAttributes attributes = AttributesOf(next) ?? throw new PathNotFoundException();
            if ((attributes & FileAttributes.ReparsePoint) != 0)
            {
                throw new PermissionDeniedException("The path goes through a link.");
            }

            if ((attributes & FileAttributes.Directory) == 0 || !IsSpelledOnDisk(current, name))
            {
                throw new PathConflictException("A file, or a name spelled differently, is where a directory is needed.");
            }

            current = next;
        }
    }

    // Adds, in key order, what follows the continuation token, up to one more than a page.
    private void Collect(string directory, string prefix, ListRequest request, List<(string Key, FileEntry Entry)> found, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        List<(string Key, FileSystemInfo Info)> children = [];
        foreach (FileSystemInfo info in new DirectoryInfo(directory).EnumerateFileSystemInfos("*", AllEntries))
        {
            if (IsLink(info))
            {
                continue;
            }

            if (info.Name.StartsWith(Reserved, StringComparison.OrdinalIgnoreCase))
            {
                if (info is FileInfo && (IsTemp(info.Name) || IsSuspended(info.Name)))
                {
                    TryRemove(info.FullName, info, IsTemp(info.Name) ? AbandonedAfter : _suspendedLifetime);
                }

                continue;
            }

            if (VirtualPath.IsValidName(info.Name) && IsUsableName(info.Name))
            {
                children.Add((info is DirectoryInfo ? prefix + info.Name + "/" : prefix + info.Name, info));
            }
        }

        children.Sort(static (x, y) => ObjectFileStore.KeyOrder.Compare(x.Key, y.Key));
        string? after = request.ContinuationToken;
        foreach ((string key, FileSystemInfo info) in children)
        {
            if (found.Count > request.PageSize)
            {
                return;
            }

            bool isNew = after is null || ObjectFileStore.KeyOrder.Compare(key, after) > 0;
            bool descend = request.Recursive && info is DirectoryInfo && (isNew || after!.StartsWith(key, StringComparison.Ordinal));
            if (!VirtualPath.TryParseRelative(key, out VirtualPath path))
            {
                continue;
            }

            try
            {
                if (isNew)
                {
                    found.Add((key, Entry(path, info)));
                }

                if (descend && found.Count <= request.PageSize && AttributesOf(info.FullName) is { } now && (now & FileAttributes.ReparsePoint) == 0)
                {
                    Collect(info.FullName, key, request, found, cancellationToken);
                }
            }
            catch (Exception e) when (e is FileNotFoundException or DirectoryNotFoundException or UnauthorizedAccessException)
            {
                // Removed while listing, or closed to this process: not part of the listing.
            }
        }
    }

    // Removes a reserved file that nobody holds open and that has been untouched for long enough.
    private static bool TryRemove(string fullPath, FileSystemInfo info, TimeSpan age)
    {
        try
        {
            if (DateTime.UtcNow - info.LastWriteTimeUtc < age)
            {
                return false;
            }

            // Opening without sharing fails while an upload holds the file, in this process or another.
            File.OpenHandle(fullPath, FileMode.Open, FileAccess.Read, FileShare.None, FileOptions.DeleteOnClose).Dispose();
            return true;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    private SafeFileHandle OpenVerified(VirtualPath path)
    {
        Location at = Locate(path);
        if (at.Found != Found.File)
        {
            throw new PathNotFoundException();
        }

        SafeFileHandle handle = File.OpenHandle(at.FullPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, FileOptions.Asynchronous | FileOptions.SequentialScan);
        try
        {
            // The path may have been changed between the walk and the open.
            VerifyOpened(handle, path.Value[1..]);
            if (Locate(path).Found != Found.File)
            {
                throw new PathNotFoundException();
            }

            return handle;
        }
        catch
        {
            handle.Dispose();
            throw;
        }
    }

    // Linux can say what a handle really opened, which a second look at the path cannot.
    private void VerifyOpened(SafeFileHandle handle, string relativePath)
    {
        if (!OperatingSystem.IsLinux())
        {
            return;
        }

        string? actual = new FileInfo($"/proc/self/fd/{(int)handle.DangerousGetHandle()}").LinkTarget;
        if (actual is null)
        {
            return;
        }

        // A file replaced or removed since it was opened is marked so.
        const string Deleted = " (deleted)";
        if (actual.EndsWith(Deleted, StringComparison.Ordinal))
        {
            actual = actual[..^Deleted.Length];
        }

        string Expected() => Path.Join(_realRoot, relativePath);
        if (_realRoot is null || actual != Expected())
        {
            // The root itself may be, or have become, a link.
            _realRoot = RealPath(_root);
            if (actual != Expected())
            {
                throw new PermissionDeniedException("The path changed while it was being opened.");
            }
        }
    }

    private static string RealPath(string fullPath)
    {
        string resolved = "/";
        var pending = new Stack<string>(fullPath.Split('/', StringSplitOptions.RemoveEmptyEntries).Reverse());
        int links = 0;
        while (pending.TryPop(out string? name))
        {
            if (name == ".")
            {
                continue;
            }

            if (name == "..")
            {
                resolved = Path.GetDirectoryName(resolved) ?? "/";
                continue;
            }

            string next = Path.Join(resolved, name);
            if (new FileInfo(next).LinkTarget is not { } target)
            {
                resolved = next;
                continue;
            }

            if (++links > 40)
            {
                throw new RemoteStorageException("The storage root is a loop of links.");
            }

            if (target.StartsWith('/'))
            {
                resolved = "/";
            }

            foreach (string part in target.Split('/', StringSplitOptions.RemoveEmptyEntries).Reverse())
            {
                pending.Push(part);
            }
        }

        return resolved;
    }

    private readonly record struct Location(Found Found, string FullPath, string Existing, int Depth);
}
