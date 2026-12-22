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

    /// <summary>The entry at a path, or null if there is none. A symbolic link is reported as what it points at.</summary>
    public async Task<SftpEntry?> GetEntryAsync(string path, CancellationToken cancellationToken = default)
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

    /// <summary>The entries of a directory, without <c>.</c> and <c>..</c>, in the server's order.</summary>
    /// <exception cref="LimitExceededException">There are more than <see cref="SftpClientSettings.MaxListEntries"/>.</exception>
    /// <exception cref="TransferProtocolException">The server listed something that is not a single name.</exception>
    public async Task<IReadOnlyList<SftpEntry>> ListAsync(string directory = "", CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(directory);
        Reply opened = await PathRequestAsync(PacketType.OpenDir, directory, cancellationToken).ConfigureAwait(false);
        byte[] handle = opened.Expect(PacketType.Handle).Bytes().ToArray();
        string prefix = directory.Length == 0 || directory.EndsWith('/') ? directory : directory + "/";
        List<SftpEntry> entries = [];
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

                for (; count > 0; count--)
                {
                    string name = reader.Text();
                    reader.Bytes(); // the long name is for people
                    var attributes = Attributes.Read(reader, 3);
                    if (name is "." or "..")
                    {
                        continue;
                    }

                    if (name.Length == 0 || name.Contains('/', StringComparison.Ordinal) || name.Any(char.IsControl))
                    {
                        throw new TransferProtocolException("The server listed an unusable name.");
                    }

                    if (entries.Count >= _settings.MaxListEntries)
                    {
                        throw new LimitExceededException("The directory has too many entries.");
                    }

                    entries.Add(Entry(name, prefix + name, attributes));
                }
            }
        }
        finally
        {
            await CloseQuietlyAsync(handle).ConfigureAwait(false);
        }
    }

    /// <summary>Creates a directory.</summary>
    public async Task CreateDirectoryAsync(string path, CancellationToken cancellationToken = default) =>
        (await RequestAsync(id => Request(PacketType.MkDir, id).String(path).UInt32(0), cancellationToken).ConfigureAwait(false)).EnsureOk();

    /// <summary>Deletes a file.</summary>
    public async Task DeleteFileAsync(string path, CancellationToken cancellationToken = default) =>
        (await PathRequestAsync(PacketType.Remove, path, cancellationToken).ConfigureAwait(false)).EnsureOk();

    /// <summary>Deletes an empty directory.</summary>
    public async Task DeleteDirectoryAsync(string path, CancellationToken cancellationToken = default) =>
        (await PathRequestAsync(PacketType.RmDir, path, cancellationToken).ConfigureAwait(false)).EnsureOk();

    /// <summary>Renames or moves a file or directory.</summary>
    /// <param name="path">What to rename.</param>
    /// <param name="newPath">The new path.</param>
    /// <param name="overwrite">Replace a file at the new path. Needs the server's POSIX rename extension.</param>
    /// <param name="cancellationToken">Cancels.</param>
    /// <exception cref="OperationNotSupportedException">Overwriting was asked for and the server cannot.</exception>
    public async Task RenameAsync(string path, string newPath, bool overwrite = false, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(path);
        ArgumentNullException.ThrowIfNull(newPath);
        if (overwrite && !_extensions.ContainsKey(Extensions.PosixRename))
        {
            throw new OperationNotSupportedException("The server cannot rename over an existing file.");
        }

        Reply reply = await RequestAsync(
            id => (overwrite ? Extended(id, Extensions.PosixRename) : Request(PacketType.Rename, id)).String(path).String(newPath),
            cancellationToken).ConfigureAwait(false);
        reply.EnsureOk();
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

        Reply reply = await RequestAsync(id => Extended(id, Extensions.StatVfs).String(Dot(path)), cancellationToken).ConfigureAwait(false);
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

    private static string Dot(string path) => path.Length == 0 ? "." : path;

    private async Task SetAttributesAsync(string path, Attributes attributes, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(path);
        Reply reply = await RequestAsync(
            id =>
            {
                PacketWriter packet = Request(PacketType.SetStat, id).String(Dot(path));
                attributes.Write(packet, 3);
                return packet;
            },
            cancellationToken).ConfigureAwait(false);
        reply.EnsureOk();
    }

    private ValueTask<Reply> PathRequestAsync(PacketType type, string path, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(path);
        return RequestAsync(id => Request(type, id).String(Dot(path)), cancellationToken);
    }

    // For tidying up: the outcome of the work already done is what matters.
    private async ValueTask CloseQuietlyAsync(byte[] handle)
    {
        try
        {
            await RequestAsync(id => Request(PacketType.Close, id).Bytes(handle), CancellationToken.None).ConfigureAwait(false);
        }
        catch (Exception e) when (e is FileTransferException or ObjectDisposedException)
        {
        }
    }

    private static SftpEntry Entry(string name, string path, Attributes attributes)
    {
        SftpEntryKind kind = attributes.Type switch
        {
            FileType.Directory => SftpEntryKind.Directory,
            FileType.SymLink => SftpEntryKind.Link,
            FileType.Special => SftpEntryKind.Other,
            _ => SftpEntryKind.File,
        };
        long? length = attributes.Size is { } size && size <= long.MaxValue ? (long)size : null;
        return new SftpEntry(name, path, kind, length, attributes.Modified) { Permissions = (int?)(attributes.Permissions & 0xFFF) };
    }
}
