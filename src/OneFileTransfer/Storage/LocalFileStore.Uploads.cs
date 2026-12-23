using System.Linq;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace RecursiveAI.OneFileTransfer.Stores;

// Uploads. The temporary file sits in the deepest directory of the destination that already exists, so that the commit is a
// rename within one file system and nothing new is visible before it.
public sealed partial class LocalFileStore
{
    /// <inheritdoc/>
    public ValueTask<IFileUpload> BeginWriteAsync(VirtualPath path, FileWriteOptions options, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(options);
        return Run<IFileUpload>(() =>
        {
            Location at = Locate(path);
            CheckCanHoldFile(path, at, options.Overwrite);
            Directory.CreateDirectory(_root);
            string temp = NewUploadPath(at.Existing, path);
            return new Upload(this, path, temp, OpenNewTemp(temp), options.Overwrite, 0);
        }, cancellationToken);
    }

    /// <inheritdoc/>
    public ValueTask<long?> GetSuspendedLengthAsync(VirtualPath path, string owner, CancellationToken cancellationToken = default) => Run<long?>(() =>
    {
        lock (_lock)
        {
            return FindSuspended(path, owner).FirstOrDefault()?.Length;
        }
    }, cancellationToken);

    /// <inheritdoc/>
    public ValueTask<IResumableUpload?> ResumeWriteAsync(VirtualPath path, string owner, CancellationToken cancellationToken = default) => Run<IResumableUpload?>(() =>
    {
        lock (_lock)
        {
            if (FindSuspended(path, owner).FirstOrDefault() is not { } kept)
            {
                return null;
            }

            // The rename succeeds for one caller only, so the upload is handed out once.
            string temp = NewUploadPath(kept.DirectoryName!, path);
            File.Move(kept.FullName, temp, overwrite: true);
            BeforeOpen?.Invoke(temp);
            SafeFileHandle handle = File.OpenHandle(temp, FileMode.Open, FileAccess.ReadWrite, FileShare.None, FileOptions.Asynchronous);
            try
            {
                VerifyWritten(handle, temp);
                File.SetLastWriteTimeUtc(handle, DateTime.UtcNow);
            }
            catch
            {
                handle.Dispose();
                throw;
            }

            return new Upload(this, path, temp, handle, kept.Name.EndsWith('o'), RandomAccess.GetLength(handle));
        }
    }, cancellationToken);

    /// <inheritdoc/>
    public ValueTask DiscardSuspendedAsync(VirtualPath path, string owner, CancellationToken cancellationToken = default) => Run(() =>
    {
        lock (_lock)
        {
            foreach (FileInfo kept in FindSuspended(path, owner))
            {
                kept.Delete();
            }
        }
    }, cancellationToken);

    /// <inheritdoc/>
    public ValueTask<bool> HasLostUploadAsync(VirtualPath path, CancellationToken cancellationToken = default) => Run(() =>
    {
        lock (_lock)
        {
            Location at = Locate(path);
            if (at.Found != Found.File)
            {
                return false;
            }

            // What was cut before the file was last written whole no longer says anything about it, so nothing has to be
            // cleared when a file is published.
            DateTime written = File.GetLastWriteTimeUtc(at.FullPath);
            foreach ((string directory, IEnumerable<string> names) in Holders(path))
            {
                foreach (FileInfo info in new DirectoryInfo(directory).EnumerateFiles(Reserved + "?-" + PathHash(names) + "*"))
                {
                    if (info.LastWriteTimeUtc >= written && !IsLink(info) && IsOfALostUpload(info))
                    {
                        return true;
                    }
                }
            }

            return false;
        }
    }, cancellationToken);

    /// <inheritdoc/>
    public ValueTask RecordLostUploadAsync(VirtualPath path, CancellationToken cancellationToken = default) => Run(() =>
    {
        lock (_lock)
        {
            foreach ((string directory, IEnumerable<string> names) in Holders(path))
            {
                RecordLost(directory, PathHash(names), DateTime.UtcNow);
                break;
            }
        }
    }, cancellationToken);

    // Before a file's time is changed: a record older than the file is settled, and would count again if the time were put
    // back behind it. Only the records have names that can be looked up directly. A killed or expired upload that no listing
    // or lookup has turned into a record yet is left, since finding it means reading the directory on every change of time.
    private void SettleLostRecords(VirtualPath path, DateTime written)
    {
        foreach ((string directory, IEnumerable<string> names) in Holders(path))
        {
            var record = new FileInfo(Path.Join(directory, LostPrefix + PathHash(names)));
            if (record.Exists && !IsLink(record) && record.LastWriteTimeUtc < written)
            {
                record.Delete();
            }
        }
    }

    // A record of a lost upload, what a killed process left of one, or a suspended one past its time.
    private bool IsOfALostUpload(FileInfo info)
    {
        if (IsLostRecord(info.Name))
        {
            return true;
        }

        if (IsSuspended(info.Name))
        {
            return DateTime.UtcNow - info.LastWriteTimeUtc >= _suspendedLifetime;
        }

        if (!IsTemp(info.Name))
        {
            return false;
        }

        try
        {
            // An upload that is still running holds its file unshared.
            File.OpenHandle(info.FullName, FileMode.Open, FileAccess.Read, FileShare.None).Dispose();
            return true;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    // Renames a file onto one of the store's own names, which can be worked out in advance, so another process may have put a
    // link there. A rename replaces a link to a file, but Windows will not rename over a link to a directory: that one is
    // removed first, by itself, and nothing behind it is touched. A real directory there is left as it is and the rename fails.
    private static void MoveOntoOwnName(string source, string destination)
    {
        const FileAttributes LinkToDirectory = FileAttributes.ReparsePoint | FileAttributes.Directory;
        if (AttributesOf(destination) is { } attributes && (attributes & LinkToDirectory) == LinkToDirectory)
        {
            Directory.Delete(destination, recursive: false);
        }

        File.Move(source, destination, overwrite: true);
    }

    // An empty file whose time is that of the upload it stands for. The record's name can be worked out in advance, so it is
    // never opened: a new file is renamed onto it, which replaces whatever is there and follows nothing.
    private void RecordLost(string directory, string pathHash, DateTime cut)
    {
        string record = Path.Join(directory, LostPrefix + pathHash);
        var present = new FileInfo(record);
        if (present.Exists && !IsLink(present) && present.LastWriteTimeUtc >= cut)
        {
            return;
        }

        string temp = NewTempPath(directory);
        try
        {
            using (SafeFileHandle handle = OpenNewTemp(temp))
            {
                File.SetLastWriteTimeUtc(handle, cut);
            }

            MoveOntoOwnName(temp, record);
        }
        finally
        {
            TryDelete(temp);
        }
    }

    private SafeFileHandle OpenNewTemp(string temp)
    {
        BeforeOpen?.Invoke(temp);
        SafeFileHandle handle = File.OpenHandle(temp, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None, FileOptions.Asynchronous);
        try
        {
            VerifyWritten(handle, temp);
            return handle;
        }
        catch
        {
            handle.Dispose();
            TryDelete(temp);
            throw;
        }
    }

    // Between the walk that chose a file's place and the call that opened it, a directory can have become a link. So before
    // anything is written the handle is checked where the system can say what it opened, and everywhere the path is walked
    // once more.
    private void VerifyWritten(SafeFileHandle handle, string file)
    {
        AfterOpen?.Invoke(file);
        VerifyOpened(handle, Path.GetRelativePath(_root, file));
        RequireWalked(file);
    }

    // Every name from the root to a file of this store's own: no link on the way, and a file at the end.
    private void RequireWalked(string file)
    {
        string[] names = Path.GetRelativePath(_root, file).Split(Path.DirectorySeparatorChar);
        string current = _root;
        for (int i = 0; i < names.Length; i++)
        {
            current = Path.Join(current, names[i]);
            if (AttributesOf(current) is not { } attributes || (attributes & FileAttributes.ReparsePoint) != 0
                || ((attributes & FileAttributes.Directory) != 0) == (i == names.Length - 1))
            {
                throw new PermissionDeniedException("The path changed while it was being written.");
            }
        }
    }

    private static async ValueTask WriteFileAsync(SafeFileHandle handle, ReadOnlyMemory<byte> data, long offset, CancellationToken cancellationToken)
    {
        try
        {
            await RandomAccess.WriteAsync(handle, data, offset, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception e) when (Translate(e) is { } typed)
        {
            throw typed;
        }
    }

    private static void TryDelete(string file)
    {
        try
        {
            File.Delete(file);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            // Left for the cleanup of abandoned uploads.
        }
    }

    // Renames a finished file to its destination. The caller holds the store's lock; a handle given is closed first.
    private FileEntry Publish(VirtualPath path, string source, bool overwrite, SafeFileHandle? held)
    {
        Location at = Locate(path);
        CheckCanHoldFile(path, at, overwrite);
        CreateDirectories(path.Parent);
        RequireWalked(source);
        held?.Dispose();
        try
        {
            Replace(source, at.FullPath, overwrite);
        }
        catch (IOException e) when (File.Exists(at.FullPath) || Directory.Exists(at.FullPath))
        {
            throw new PathConflictException("The destination cannot be replaced.", e);
        }

        return Entry(path, new FileInfo(at.FullPath));
    }

    private static void Replace(string source, string destination, bool overwrite)
    {
        if (!overwrite)
        {
            MoveNew(source, destination);
            return;
        }

        try
        {
            File.Move(source, destination, overwrite: true);
        }
        catch (UnauthorizedAccessException) when (OperatingSystem.IsWindows() && File.Exists(destination))
        {
            // Windows will not rename over a file that is open for reading; replacing it is allowed.
            File.Replace(source, destination, destinationBackupFileName: null);
        }
    }

    // How many names lie between the root and a directory under it.
    private int DepthOf(string directory) =>
        directory.Length <= _root.Length ? 0 : Path.GetRelativePath(_root, directory).Split(Path.DirectorySeparatorChar).Length;

    // The directories that may hold something kept for a path, deepest first, each with the path's names below it. One made
    // before a parent directory existed sits higher up.
    private IEnumerable<(string Directory, IEnumerable<string> Names)> Holders(VirtualPath path)
    {
        if (path.IsRoot)
        {
            yield break;
        }

        string[] names = NamesOf(path);
        Location at = Locate(path);
        int deepest = at.Found is Found.Alias or Found.Blocked ? at.Depth : Math.Min(at.Depth, names.Length - 1);
        for (int depth = deepest; depth >= 0; depth--)
        {
            yield return (Path.Join(_root, Path.Join(names.AsSpan(0, depth))), names.Skip(depth));
        }
    }

    private static string PathHash(IEnumerable<string> names) =>
        Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(string.Join('/', names))).AsSpan(0, 16));

    private static string NewTempPath(string directory) => Path.Join(directory, TempPrefix + RandomNumberGenerator.GetHexString(32, lowercase: true));

    // An upload's temporary file is named for its destination too, so that one left by a killed process is known for what it is.
    private string NewUploadPath(string directory, VirtualPath path) => Path.Join(
        directory,
        UploadPrefix + PathHash(NamesOf(path).Skip(DepthOf(directory))) + "-" + RandomNumberGenerator.GetHexString(32, lowercase: true));

    // Named for the path below the directory holding it, so that it follows that directory when it is renamed, and for its
    // owner, so that it is still theirs after a restart.
    private static string SuspendedName(IEnumerable<string> names, string owner, bool overwrite) =>
        SuspendedPrefix + PathHash(names) + "-" + PathHash([owner]) + (overwrite ? "-o" : "-n");

    private static void CheckCanHoldFile(VirtualPath path, Location at, bool overwrite)
    {
        string? problem = at.Found switch
        {
            _ when path.IsRoot => "A directory has that name.",
            Found.Directory => "A directory has that name.",
            Found.File when !overwrite => "The file already exists.",
            Found.Blocked => "A file is where a directory is needed.",
            Found.Alias => "The name differs only in spelling from one that exists.",
            _ => null,
        };
        if (problem is not null)
        {
            throw new PathConflictException(problem);
        }
    }

    // The suspended uploads of one owner for a path, the deepest first. One made before a parent directory existed sits higher up.
    private List<FileInfo> FindSuspended(VirtualPath path, string owner)
    {
        List<FileInfo> found = [];
        foreach ((string directory, IEnumerable<string> names) in Holders(path))
        {
            foreach (bool overwrite in (ReadOnlySpan<bool>)[true, false])
            {
                var file = new FileInfo(Path.Join(directory, SuspendedName(names, owner, overwrite)));
                if (file.Exists && !IsLink(file) && !Expire(file, _suspendedLifetime))
                {
                    found.Add(file);
                }
            }
        }

        return found;
    }

    // The one handle stays open, unshared, from creation to commit: that is the lock that tells a live upload from an
    // abandoned one.
    private sealed class Upload(LocalFileStore store, VirtualPath path, string temp, SafeFileHandle handle, bool overwrite, long length) : IResumableUpload
    {
        private bool _staged;
        private bool _done;
        private string? _multipart;

        public long Length { get; private set; } = length;

        // The content is that of a multipart upload, which ends when this commits.
        public void CompletesMultipart(string directory)
        {
            _multipart = directory;
            _staged = true;
        }

        public async ValueTask WriteAsync(ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default)
        {
            RequireWriting();
            await WriteFileAsync(handle, data, Length, cancellationToken).ConfigureAwait(false);

            Length += data.Length;
        }

        public ValueTask<Stream> OpenStagedAsync(CancellationToken cancellationToken = default)
        {
            ObjectDisposedException.ThrowIf(_done, this);
            cancellationToken.ThrowIfCancellationRequested();
            _staged = true;
            return new(new HandleStream(handle, 0, Length, ownsHandle: false));
        }

        public ValueTask<FileEntry> CommitAsync(CancellationToken cancellationToken = default) => Run(() =>
        {
            ObjectDisposedException.ThrowIf(_done, this);
            lock (store._lock)
            {
                if (!File.Exists(temp))
                {
                    throw new PathNotFoundException("The directory was moved or removed during the upload.");
                }

                File.SetLastWriteTimeUtc(handle, DateTime.UtcNow);
                if (_multipart is null)
                {
                    FileEntry entry = store.Publish(path, temp, overwrite, handle);
                    _done = true;
                    return entry;
                }

                lock (MultipartLock)
                {
                    if (!Directory.Exists(_multipart))
                    {
                        throw new PathNotFoundException("No such upload.");
                    }

                    FileEntry entry = store.Publish(path, temp, overwrite, handle);
                    _done = true;
                    TryRemoveMultipart(_multipart);
                    return entry;
                }
            }
        }, cancellationToken);

        public ValueTask SuspendAsync(string owner, CancellationToken cancellationToken = default)
        {
            RequireWriting();
            return Run(() =>
            {
                lock (store._lock)
                {
                    foreach (FileInfo previous in store.FindSuspended(path, owner))
                    {
                        previous.Delete();
                    }

                    File.SetLastWriteTimeUtc(handle, DateTime.UtcNow);
                    handle.Dispose();
                    string directory = Path.GetDirectoryName(temp)!;
                    MoveOntoOwnName(temp, Path.Join(directory, SuspendedName(NamesOf(path).Skip(store.DepthOf(directory)), owner, overwrite)));
                    _done = true;
                }
            }, cancellationToken);
        }

        public ValueTask AbortAsync(CancellationToken cancellationToken = default)
        {
            if (!_done)
            {
                _done = true;
                handle.Dispose();
                TryDelete(temp);
            }

            return default;
        }

        public ValueTask DisposeAsync() => AbortAsync();

        private void RequireWriting()
        {
            ObjectDisposedException.ThrowIf(_done, this);
            if (_staged)
            {
                throw new InvalidOperationException("The upload is closed for writing.");
            }
        }
    }
}
