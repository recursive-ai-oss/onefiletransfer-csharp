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
            string temp = NewTempPath(at.Existing);
            SafeFileHandle handle = File.OpenHandle(temp, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None, FileOptions.Asynchronous);
            try
            {
                VerifyOpened(handle, Path.GetRelativePath(_root, temp));
            }
            catch
            {
                handle.Dispose();
                File.Delete(temp);
                throw;
            }

            return new Upload(this, path, temp, handle, options.Overwrite, 0);
        }, cancellationToken);
    }

    /// <inheritdoc/>
    public ValueTask<long?> GetSuspendedLengthAsync(VirtualPath path, CancellationToken cancellationToken = default) => Run<long?>(() =>
    {
        lock (_lock)
        {
            return FindSuspended(path).FirstOrDefault()?.Length;
        }
    }, cancellationToken);

    /// <inheritdoc/>
    public ValueTask<IResumableUpload?> ResumeWriteAsync(VirtualPath path, CancellationToken cancellationToken = default) => Run<IResumableUpload?>(() =>
    {
        lock (_lock)
        {
            if (FindSuspended(path).FirstOrDefault() is not { } kept)
            {
                return null;
            }

            // The rename succeeds for one caller only, so the upload is handed out once.
            string temp = NewTempPath(kept.DirectoryName!);
            File.Move(kept.FullName, temp, overwrite: true);
            SafeFileHandle handle = File.OpenHandle(temp, FileMode.Open, FileAccess.ReadWrite, FileShare.None, FileOptions.Asynchronous);
            try
            {
                VerifyOpened(handle, Path.GetRelativePath(_root, temp));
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
    public ValueTask DiscardSuspendedAsync(VirtualPath path, CancellationToken cancellationToken = default) => Run(() =>
    {
        lock (_lock)
        {
            foreach (FileInfo kept in FindSuspended(path))
            {
                kept.Delete();
            }
        }
    }, cancellationToken);

    private static string NewTempPath(string directory) => Path.Join(directory, TempPrefix + RandomNumberGenerator.GetHexString(32, lowercase: true));

    // Named for the path below the directory holding it, so that it follows that directory when it is renamed.
    private static string SuspendedName(IEnumerable<string> names, bool overwrite) =>
        SuspendedPrefix + Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(string.Join('/', names))).AsSpan(0, 16)) + (overwrite ? "-o" : "-n");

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

    // The suspended uploads for a path, the deepest first. One made before a parent directory existed sits higher up.
    private List<FileInfo> FindSuspended(VirtualPath path)
    {
        List<FileInfo> found = [];
        if (path.IsRoot)
        {
            return found;
        }

        string[] names = NamesOf(path);
        Location at = Locate(path);
        int deepest = at.Found is Found.Alias or Found.Blocked ? at.Depth : Math.Min(at.Depth, names.Length - 1);
        for (int depth = deepest; depth >= 0; depth--)
        {
            string directory = Path.Join(_root, Path.Join(names.AsSpan(0, depth)));
            foreach (bool overwrite in (ReadOnlySpan<bool>)[true, false])
            {
                var file = new FileInfo(Path.Join(directory, SuspendedName(names.Skip(depth), overwrite)));
                if (file.Exists && !IsLink(file) && !TryRemove(file.FullName, file, _suspendedLifetime))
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

        public long Length { get; private set; } = length;

        public async ValueTask WriteAsync(ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default)
        {
            RequireWriting();
            try
            {
                await RandomAccess.WriteAsync(handle, data, Length, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception e) when (Translate(e) is { } typed)
            {
                throw typed;
            }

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
                Location at = store.Locate(path);
                CheckCanHoldFile(path, at, overwrite);
                if (!File.Exists(temp))
                {
                    throw new PathNotFoundException("The directory was moved or removed during the upload.");
                }

                store.CreateDirectories(path.Parent);
                File.SetLastWriteTimeUtc(handle, DateTime.UtcNow);
                handle.Dispose();
                try
                {
                    Replace(temp, at.FullPath, overwrite);
                }
                catch (IOException e) when (File.Exists(at.FullPath) || Directory.Exists(at.FullPath))
                {
                    throw new PathConflictException("The destination cannot be replaced.", e);
                }

                _done = true;
                return Entry(path, new FileInfo(at.FullPath));
            }
        }, cancellationToken);

        public ValueTask SuspendAsync(CancellationToken cancellationToken = default)
        {
            RequireWriting();
            return Run(() =>
            {
                lock (store._lock)
                {
                    foreach (FileInfo previous in store.FindSuspended(path))
                    {
                        previous.Delete();
                    }

                    File.SetLastWriteTimeUtc(handle, DateTime.UtcNow);
                    handle.Dispose();
                    string directory = Path.GetDirectoryName(temp)!;
                    int depth = directory.Length <= store._root.Length ? 0 : Path.GetRelativePath(store._root, directory).Split(Path.DirectorySeparatorChar).Length;
                    File.Move(temp, Path.Join(directory, SuspendedName(NamesOf(path).Skip(depth), overwrite)), overwrite: true);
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
                try
                {
                    File.Delete(temp);
                }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException)
                {
                    // Left for the cleanup of abandoned uploads.
                }
            }

            return default;
        }

        public ValueTask DisposeAsync() => AbortAsync();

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
