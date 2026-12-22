using RecursiveAI.OneFileTransfer.Clients;

namespace RecursiveAI.OneFileTransfer.Sftp;

// Names, attributes and directories.
public sealed partial class SftpClient
{
    /// <summary>The server's canonical form of a path; an empty path is the directory it starts in.</summary>
    public async Task<string> ResolvePathAsync(string path = "", CancellationToken cancellationToken = default)
    {
        Reply reply = await PathRequestAsync(PacketType.RealPath, path, cancellationToken).ConfigureAwait(false);
        PacketReader reader = reply.Expect(PacketType.Name);
        return reader.UInt32() == 1 ? reader.Text() : throw new TransferProtocolException("The server sent no name.");
    }

    /// <summary>One file or directory, or null if there is none at the path. A symbolic link is reported as what it points at.</summary>
    public async Task<RemoteEntry?> GetEntryAsync(string path, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(path);
        Reply reply = await PathRequestAsync(PacketType.Stat, path, cancellationToken).ConfigureAwait(false);
        if (reply.Type == PacketType.Status && reply.Status == StatusCode.NoSuchFile)
        {
            return null;
        }

        var attributes = Attributes.Read(reply.Expect(PacketType.Attrs), 3);
        string trimmed = path.TrimEnd('/');
        return Entry(trimmed[(trimmed.LastIndexOf('/') + 1)..], path, attributes);
    }

    /// <summary>The entries of a directory, the start directory by default, without <c>.</c> and <c>..</c>, in the server's order.</summary>
    /// <exception cref="PathNotFoundException">There is no such directory.</exception>
    /// <exception cref="PermissionDeniedException">The server listed a name that is not a single name, such as <c>../x</c>.</exception>
    /// <exception cref="LimitExceededException">The listing is larger than the settings allow.</exception>
    public async Task<IReadOnlyList<RemoteEntry>> ListAsync(string directory = "", CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(directory);
        Reply opened = await PathRequestAsync(PacketType.OpenDir, directory, cancellationToken).ConfigureAwait(false);
        byte[] handle = opened.Expect(PacketType.Handle).Bytes().ToArray();
        List<RemoteEntry> entries = [];
        long bytes = 0;
        long names = 0;
        try
        {
            while (true)
            {
                Reply reply = await RequestAsync(id => Request(PacketType.ReadDir, id).Bytes(handle), cancellationToken).ConfigureAwait(false);
                if (reply.Type == PacketType.Status && reply.Status == StatusCode.Eof)
                {
                    return entries;
                }

                PacketReader reader = reply.Expect(PacketType.Name);
                uint count = reader.UInt32();
                if (count == 0)
                {
                    throw new TransferProtocolException("The server sent an empty list of names.");
                }

                bytes += reader.Remaining;
                if (bytes > _settings.MaxListingBytes)
                {
                    throw new LimitExceededException("The listing is too large.");
                }

                for (; count > 0; count--)
                {
                    string name = reader.Text();
                    reader.Bytes(); // the long name is for people
                    var attributes = Attributes.Read(reader, 3);

                    // Room for the two entries that are dropped; a server repeating them must not go on for ever.
                    if (++names > _settings.MaxListingEntries + 2L)
                    {
                        throw new LimitExceededException("The listing has too many entries.");
                    }

                    if (name is "." or "..")
                    {
                        continue;
                    }

                    // U+FFFD stands for bytes that were not UTF-8, so the name would not lead back to the file.
                    if (name.Length == 0 || name.Contains('/', StringComparison.Ordinal) || name.Contains('\uFFFD', StringComparison.Ordinal)
                        || name.Any(char.IsControl))
                    {
                        throw new PermissionDeniedException("The server listed a name that is not a single well-formed name.");
                    }

                    if (entries.Count >= _settings.MaxListingEntries)
                    {
                        throw new LimitExceededException("The listing has too many entries.");
                    }

                    entries.Add(Entry(name, ClientPaths.Join(directory, name), attributes));
                }
            }
        }
        finally
        {
            await CloseQuietlyAsync(handle, cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>Creates a directory. Its parent must exist.</summary>
    /// <exception cref="PathConflictException">Something is already there.</exception>
    public async Task CreateDirectoryAsync(string path, CancellationToken cancellationToken = default)
    {
        CheckPath(path);
        Reply reply = await RequestAsync(id => Request(PacketType.MkDir, id).String(path).UInt32(0), cancellationToken).ConfigureAwait(false);
        await EnsureDoneAsync(reply, Refused.Create, path, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Deletes a file.</summary>
    /// <exception cref="PathNotFoundException">There is no such file.</exception>
    /// <exception cref="PathConflictException">It is a directory.</exception>
    public async Task DeleteFileAsync(string path, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);
        Reply reply = await PathRequestAsync(PacketType.Remove, path, cancellationToken).ConfigureAwait(false);
        await EnsureDoneAsync(reply, Refused.Delete, path, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Deletes an empty directory.</summary>
    /// <exception cref="PathNotFoundException">There is no such directory.</exception>
    /// <exception cref="PathConflictException">It is not empty, or not a directory.</exception>
    public async Task DeleteDirectoryAsync(string path, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);
        Reply reply = await PathRequestAsync(PacketType.RmDir, path, cancellationToken).ConfigureAwait(false);
        await EnsureDoneAsync(reply, Refused.RemoveDirectory, path, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Renames or moves a file or directory. An existing target is not replaced.</summary>
    /// <exception cref="PathConflictException">Something is already at the new path.</exception>
    public Task RenameAsync(string path, string newPath, CancellationToken cancellationToken = default) =>
        RenameAsync(path, newPath, overwrite: false, cancellationToken);

    /// <summary>
    /// Renames or moves a file or directory. Unlike FTP, where replacing is the server's choice, SFTP lets the caller choose.
    /// </summary>
    /// <param name="path">What to rename.</param>
    /// <param name="newPath">The new path.</param>
    /// <param name="overwrite">Replace a file at the new path. Needs the server's POSIX rename extension.</param>
    /// <param name="cancellationToken">Cancels.</param>
    /// <exception cref="OperationNotSupportedException">Overwriting was asked for and the server cannot.</exception>
    /// <exception cref="PathConflictException">Something is at the new path and was not to be replaced.</exception>
    public async Task RenameAsync(string path, string newPath, bool overwrite, CancellationToken cancellationToken = default)
    {
        CheckPath(path);
        CheckPath(newPath);
        if (overwrite && !_extensions.ContainsKey(Extensions.PosixRename))
        {
            throw new OperationNotSupportedException("The server cannot rename over an existing file.");
        }

        Reply reply = await RequestAsync(
            id => (overwrite ? Extended(id, Extensions.PosixRename) : Request(PacketType.Rename, id)).String(path).String(newPath),
            cancellationToken).ConfigureAwait(false);
        if (overwrite)
        {
            reply.EnsureOk();
        }
        else
        {
            await EnsureDoneAsync(reply, Refused.Create, newPath, cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>Sets the POSIX mode bits, such as <c>0x1A4</c> for 0644. A server may accept this and keep no modes.</summary>
    public Task SetPermissionsAsync(string path, int permissions, CancellationToken cancellationToken = default) =>
        SetAttributesAsync(path, new Attributes { Permissions = (uint)permissions }, cancellationToken);

    /// <summary>Sets the modification (and access) time, to the second. A server may accept this and keep its own times.</summary>
    public Task SetLastModifiedAsync(string path, DateTimeOffset lastModified, CancellationToken cancellationToken = default) =>
        SetAttributesAsync(path, new Attributes { Modified = lastModified }, cancellationToken);

    /// <summary>The room at a path.</summary>
    /// <exception cref="OperationNotSupportedException">The server does not report it.</exception>
    public async Task<SftpSpace> GetSpaceAsync(string path = "", CancellationToken cancellationToken = default)
    {
        if (!_extensions.ContainsKey(Extensions.StatVfs))
        {
            throw new OperationNotSupportedException("The server does not report free space.");
        }

        string remote = Dot(path);
        Reply reply = await RequestAsync(id => Extended(id, Extensions.StatVfs).String(remote), cancellationToken).ConfigureAwait(false);
        PacketReader reader = reply.Expect(PacketType.ExtendedReply);
        reader.UInt64(); // block size
        ulong unit = reader.UInt64();
        ulong blocks = reader.UInt64();
        reader.UInt64(); // free to the superuser
        ulong available = reader.UInt64();
        return new SftpSpace(Bytes(blocks, unit), Bytes(available, unit));

        static long Bytes(ulong count, ulong unit) =>
            unit != 0 && count > long.MaxValue / unit ? long.MaxValue : (long)(count * unit);
    }

    private static void CheckPath(string path)
    {
        ArgumentNullException.ThrowIfNull(path);

        // A server written in C would read the name only up to the NUL and act on another file.
        if (path.Contains('\0', StringComparison.Ordinal))
        {
            throw new PermissionDeniedException("The path holds a NUL character.");
        }
    }

    private static string Dot(string path)
    {
        CheckPath(path);
        return path.Length == 0 ? "." : path;
    }

    // Version 3 has one general failure status for most refusals, and some servers answer "no such file" for a directory
    // used as a file. The path is then looked at, to give the class of error the other clients give: something already there
    // (create), a directory in place of a file, or a directory that is not empty or not one (remove) is a conflict.
    private async Task<FileTransferException> ExplainAsync(FileTransferException error, Refused what, string path, CancellationToken cancellationToken)
    {
        bool general = error is RemoteStorageException { ReplyCode: (int)StatusCode.Failure };
        if (!general && (what == Refused.Create || error is not PathNotFoundException))
        {
            return error;
        }

        bool conflict;
        try
        {
            conflict = await GetEntryAsync(path, cancellationToken).ConfigureAwait(false) is { } entry && what switch
            {
                Refused.Create => true,
                Refused.RemoveDirectory => !entry.IsDirectory || (general && (await ListAsync(path, cancellationToken).ConfigureAwait(false)).Count > 0),
                _ => entry.IsDirectory,
            };
        }
        catch (FileTransferException)
        {
            conflict = false;
        }

        return conflict ? new PathConflictException(error.Message, error) { ReplyCode = error.ReplyCode } : error;
    }

    private async Task EnsureDoneAsync(Reply reply, Refused what, string path, CancellationToken cancellationToken)
    {
        if (reply.Error() is { } error)
        {
            throw await ExplainAsync(error, what, path, cancellationToken).ConfigureAwait(false);
        }
    }

    private enum Refused
    {
        Create,
        Open,
        Delete,
        RemoveDirectory,
    }

    private async Task SetAttributesAsync(string path, Attributes attributes, CancellationToken cancellationToken)
    {
        string remote = Dot(path);
        Reply reply = await RequestAsync(
            id =>
            {
                PacketWriter packet = Request(PacketType.SetStat, id).String(remote);
                attributes.Write(packet, 3);
                return packet;
            },
            cancellationToken).ConfigureAwait(false);
        reply.EnsureOk();
    }

    private ValueTask<Reply> PathRequestAsync(PacketType type, string path, CancellationToken cancellationToken)
    {
        string remote = Dot(path);
        return RequestAsync(id => Request(type, id).String(remote), cancellationToken);
    }

    // For tidying up: the outcome of the work already done is what matters. The handle is asked to be closed even after a
    // cancellation, but a server that does not answer is then not waited for.
    private async ValueTask CloseQuietlyAsync(byte[] handle, CancellationToken cancellationToken)
    {
        try
        {
            Task<Reply> reply = await SendAsync(id => Request(PacketType.Close, id).Bytes(handle), CancellationToken.None).ConfigureAwait(false);
            await reply.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (Exception e) when (e is FileTransferException or ObjectDisposedException or OperationCanceledException)
        {
        }
    }

    private static RemoteEntry Entry(string name, string path, Attributes attributes)
    {
        RemoteEntryKind kind = attributes.Type switch
        {
            FileType.Directory => RemoteEntryKind.Directory,
            FileType.SymLink => RemoteEntryKind.Link,
            FileType.Special => RemoteEntryKind.Other,
            _ => RemoteEntryKind.File,
        };
        long? length = attributes.Size is { } size && size <= long.MaxValue ? (long)size : null;
        return new RemoteEntry(name, path, kind, length, attributes.Modified) { Permissions = (int?)(attributes.Permissions & 0xFFF) };
    }
}
