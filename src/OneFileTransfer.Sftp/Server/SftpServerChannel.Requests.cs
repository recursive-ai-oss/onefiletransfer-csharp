using System.Diagnostics;
using System.Buffers;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using RecursiveAI.OneFileTransfer.Stores;

namespace RecursiveAI.OneFileTransfer.Sftp;

// Scheduling and the requests themselves. A request on a handle waits for the earlier ones on that handle; a request that
// names a path waits for everything before it, and everything after waits for it. Different handles proceed side by side.
internal sealed partial class ServerChannel
{
    private const int MaxNamesPerReply = 100;
    private const int BlockBytes = 4096;

    private Task Schedule(byte[] buffer, int length, Task barrier)
    {
        var reader = new PacketReader(buffer.AsMemory(0, length));
        var type = (PacketType)reader.Byte();
        uint id = reader.UInt32();

        Handle? first = null;
        Handle? second = null;
        bool handleRequest = false;

        // The whole array is held, which the pool may have made larger than the packet.
        long cost = buffer.Length;
        try
        {
            var peek = new PacketReader(buffer.AsMemory(5, length - 5));
            if (type is PacketType.Close or PacketType.Read or PacketType.Write or PacketType.FStat or PacketType.FSetStat or PacketType.ReadDir)
            {
                handleRequest = true;
                first = Find(peek.Bytes());
                if (type == PacketType.Read)
                {
                    peek.UInt64();
                    cost += Math.Min(peek.UInt32(), (uint)_settings.MaxDataBytes);
                }
            }
            else if (type == PacketType.Extended)
            {
                string name = peek.Text();
                if (name == Extensions.FStatVfs)
                {
                    handleRequest = true;
                    first = Find(peek.Bytes());
                }
                else if (name == Extensions.CopyData)
                {
                    handleRequest = true;
                    first = Find(peek.Bytes());
                    peek.UInt64();
                    peek.UInt64();
                    second = Find(peek.Bytes());
                }
            }
        }
        catch (TransferProtocolException)
        {
            // A truncated request is answered when it runs.
        }

        Task before;
        if (handleRequest)
        {
            before = Task.WhenAll(barrier, first?.Tail ?? Task.CompletedTask, second?.Tail ?? Task.CompletedTask);
        }
        else
        {
            List<Task> tails = [barrier];
            lock (_lock)
            {
                tails.AddRange(_handles.Values.Select(handle => handle.Tail));
            }

            before = Task.WhenAll(tails);
        }

        Interlocked.Increment(ref _pending);
        Hold(cost);
        Task run = RunRequestAsync(before, type, id, reader, buffer, cost);
        if (!handleRequest)
        {
            return run;
        }

        if (first is not null)
        {
            first.Tail = run;
        }

        if (second is not null)
        {
            second.Tail = run;
        }

        return barrier;
    }

    // Never fails: whatever happens to one request is its status reply, not the end of the channel.
    private async Task RunRequestAsync(Task before, PacketType type, uint id, PacketReader reader, byte[] buffer, long cost)
    {
        await before.ConfigureAwait(ConfigureAwaitOptions.ForceYielding);
        try
        {
            if (_abort.IsCancellationRequested)
            {
                return;
            }

            PacketWriter reply;
            try
            {
                reply = await HandleRequestAsync(type, id, reader, _abort.Token).ConfigureAwait(false);
            }
            catch (InvalidHandleException)
            {
                reply = Status(id, _version >= 4 ? StatusCode.InvalidHandle : StatusCode.Failure, "The handle is not open.");
            }
            catch (FileTransferException e)
            {
                reply = Status(id, CodeFor(type, e), e is RemoteStorageException ? "Failure." : e.Message);
            }
            catch (OperationCanceledException) when (_abort.IsCancellationRequested)
            {
                return;
            }
            catch (Exception e)
            {
                // Not one of the library's failures. Nothing about it is sent to the client.
                _session.Host.ReportHandlerError(e);
                reply = Status(id, StatusCode.Failure, "Failure.");
            }

            await SendAsync(reply).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
            Hold(-cost);
            Volatile.Write(ref _activity, System.Diagnostics.Stopwatch.GetTimestamp());
            Interlocked.Decrement(ref _pending);
            _slots.Release();
        }
    }

    private async ValueTask<PacketWriter> HandleRequestAsync(PacketType type, uint id, PacketReader reader, CancellationToken cancellationToken)
    {
        switch (type)
        {
            case PacketType.Open:
                return await OpenAsync(id, reader, cancellationToken).ConfigureAwait(false);
            case PacketType.Close:
                return await CloseAsync(id, reader, cancellationToken).ConfigureAwait(false);
            case PacketType.Read:
                return await ReadAsync(id, reader, cancellationToken).ConfigureAwait(false);
            case PacketType.Write:
                {
                    var handle = Get<WriteHandle>(reader.Bytes());
                    long offset = Offset(reader.UInt64());
                    ReadOnlyMemory<byte> data = reader.Bytes();
                    if (data.Length > _settings.MaxDataBytes)
                    {
                        throw new LimitExceededException("The write is too large.");
                    }

                    await handle.WriteAsync(offset, data, cancellationToken).ConfigureAwait(false);
                    return Ok(id);
                }

            case PacketType.Stat or PacketType.LStat:
                {
                    VirtualPath path = Resolve(FileName(reader));
                    FileEntry entry = await StatAsync(path, cancellationToken).ConfigureAwait(false);
                    return AttributesReply(id, AttributesOf(entry));
                }

            case PacketType.FStat:
                {
                    Handle handle = Get<Handle>(reader.Bytes());
                    Attributes attributes = handle switch
                    {
                        ReadHandle read => AttributesOf(read.Entry),
                        WriteHandle write => AttributesOf(new FileEntry(write.Path, FileEntryKind.File, write.Length, write.Modified)),
                        _ => AttributesOf(new FileEntry(handle.Path, FileEntryKind.Directory, 0, null)),
                    };
                    return AttributesReply(id, attributes);
                }

            case PacketType.SetStat:
                {
                    VirtualPath path = Resolve(FileName(reader));
                    await SetAttributesAsync(path, Attributes.Read(reader, _version), cancellationToken).ConfigureAwait(false);
                    return Ok(id);
                }

            case PacketType.FSetStat:
                {
                    Handle handle = Get<Handle>(reader.Bytes());
                    Attributes attributes = Attributes.Read(reader, _version);
                    if (handle is WriteHandle write)
                    {
                        if (attributes.Size is { } size && size != (ulong)write.Length)
                        {
                            throw new OperationNotSupportedException("This server cannot change the size of a file.");
                        }

                        write.Modified = attributes.Modified ?? write.Modified;
                    }
                    else
                    {
                        await SetAttributesAsync(handle.Path, attributes, cancellationToken).ConfigureAwait(false);
                    }

                    return Ok(id);
                }

            case PacketType.OpenDir:
                {
                    VirtualPath path = Resolve(FileName(reader));
                    RequireHandleRoom();
                    ListPage page = await _session.ListAsync(path, cancellationToken: cancellationToken).ConfigureAwait(false);
                    return HandleReply(id, new DirectoryHandle(path, page));
                }

            case PacketType.ReadDir:
                return await ReadDirectoryAsync(id, Get<DirectoryHandle>(reader.Bytes()), cancellationToken).ConfigureAwait(false);
            case PacketType.Remove:
                await _session.DeleteFileAsync(Resolve(FileName(reader)), cancellationToken).ConfigureAwait(false);
                return Ok(id);
            case PacketType.MkDir:
                // The attributes that follow are permissions, which storage targets do not have.
                await _session.CreateDirectoryAsync(Resolve(FileName(reader)), cancellationToken).ConfigureAwait(false);
                return Ok(id);
            case PacketType.RmDir:
                await _session.DeleteDirectoryAsync(Resolve(FileName(reader)), recursive: false, cancellationToken).ConfigureAwait(false);
                return Ok(id);
            case PacketType.RealPath:
                return await RealPathAsync(id, reader, cancellationToken).ConfigureAwait(false);
            case PacketType.Rename:
                {
                    VirtualPath source = Resolve(FileName(reader));
                    VirtualPath destination = Resolve(FileName(reader));

                    // Versions 5 and 6 add flags: overwrite (1), atomic (2) and native (4). Atomic implies overwrite.
                    uint flags = _version >= 5 && reader.Remaining > 0 ? reader.UInt32() : 0;
                    if ((flags & 2) != 0 && _session.User.Store is not (LocalFileStore or MemoryFileStore))
                    {
                        throw new OperationNotSupportedException("This storage target cannot rename atomically.");
                    }

                    await _session.RenameAsync(source, destination, (flags & 3) != 0, cancellationToken).ConfigureAwait(false);
                    return Ok(id);
                }

            case PacketType.ReadLink or PacketType.SymLink:
                throw new OperationNotSupportedException("Symbolic links are not supported.");
            case PacketType.Extended:
                return await ExtendedAsync(id, reader, cancellationToken).ConfigureAwait(false);
            default:
                throw new OperationNotSupportedException("This request is not supported.");
        }
    }

    private async ValueTask<PacketWriter> OpenAsync(uint id, PacketReader reader, CancellationToken cancellationToken)
    {
        VirtualPath path = Resolve(FileName(reader));
        bool read;
        bool write;
        bool create;
        bool exclusive;
        bool truncate;
        bool append;
        if (_version <= 4)
        {
            var flags = (OpenFlags)reader.UInt32();
            read = (flags & OpenFlags.Read) != 0;
            write = (flags & (OpenFlags.Write | OpenFlags.Append)) != 0;
            create = (flags & OpenFlags.Create) != 0;
            exclusive = create && (flags & OpenFlags.Exclusive) != 0;
            truncate = create && (flags & OpenFlags.Truncate) != 0;
            append = (flags & OpenFlags.Append) != 0;
        }
        else
        {
            // Versions 5 and 6: the access wanted (read 1, write 2, append 4), then a disposition and further flags.
            uint access = reader.UInt32();
            uint flags = reader.UInt32();
            if ((flags & (0x40 | 0x80 | 0x100 | 0x800)) != 0 && (flags & 0x200) == 0)
            {
                throw new OperationNotSupportedException("File locks and delete-on-close are not supported.");
            }

            uint disposition = flags & 7;
            read = (access & 1) != 0;
            write = (access & 6) != 0;
            create = disposition is 0 or 1 or 3;
            exclusive = disposition == 0;
            truncate = disposition is 1 or 4;
            append = (flags & (0x8 | 0x10)) != 0;
            if (disposition > 4 || (truncate && !write))
            {
                throw new TransferProtocolException("The open flags make no sense.");
            }
        }

        RequireHandleRoom();
        if (write)
        {
            WriteHandle handle = await WriteHandle.OpenAsync(
                _session, _settings, _reorder, path, create, exclusive, truncate, append, cancellationToken).ConfigureAwait(false);
            return HandleReply(id, handle);
        }

        if (!read || create || truncate)
        {
            throw new TransferProtocolException("The open flags make no sense.");
        }

        return HandleReply(id, new ReadHandle(await _session.OpenDownloadAsync(path, cancellationToken).ConfigureAwait(false)));
    }

    private async ValueTask<PacketWriter> CloseAsync(uint id, PacketReader reader, CancellationToken cancellationToken)
    {
        ReadOnlyMemory<byte> name = reader.Bytes();
        Handle handle = Get<Handle>(name);
        handle.Closed = true;
        try
        {
            await handle.CloseAsync(cancellationToken).ConfigureAwait(false);
        }
        catch
        {
            Forget(name);
            await handle.AbandonAsync().ConfigureAwait(false);
            throw;
        }

        if (handle is WriteHandle)
        {
            // Before the handle is forgotten, so that the channel is never seen quiet without the time.
            Volatile.Write(ref _uploadClosed, Stopwatch.GetTimestamp());
        }

        Forget(name);
        return Ok(id);
    }

    private async ValueTask<PacketWriter> ReadAsync(uint id, PacketReader reader, CancellationToken cancellationToken)
    {
        Handle any = Get<Handle>(reader.Bytes());
        if (any is not ReadHandle handle)
        {
            throw new OperationNotSupportedException("The handle is not open for reading.");
        }

        long offset = Offset(reader.UInt64());
        int count = (int)Math.Min(reader.UInt32(), (uint)_settings.MaxDataBytes);
        byte[] data = ArrayPool<byte>.Shared.Rent(Math.Max(count, 1));
        try
        {
            int read = await handle.ReadAsync(offset, data.AsMemory(0, count), cancellationToken).ConfigureAwait(false);
            if (read == 0 && count > 0)
            {
                return Status(id, StatusCode.Eof, "End of file.");
            }

            return new PacketWriter(PacketType.Data, read + 16).UInt32(id).Bytes(data.AsSpan(0, read));
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(data);
        }
    }

    private async ValueTask<PacketWriter> ReadDirectoryAsync(uint id, DirectoryHandle handle, CancellationToken cancellationToken)
    {
        while (handle.Next >= handle.Page.Entries.Count)
        {
            if (handle.Page.ContinuationToken is not { } token)
            {
                return Status(id, StatusCode.Eof, "End of directory.");
            }

            handle.Page = await _session.ListAsync(handle.Path, new ListRequest { ContinuationToken = token }, cancellationToken).ConfigureAwait(false);
            handle.Next = 0;
        }

        // Entries until the reply holds enough; at least one.
        var entries = new PacketWriter(PacketType.Name, 8 * 1024);
        uint count = 0;
        var list = new List<FileEntry>();
        int bytes = 0;
        while (handle.Next < handle.Page.Entries.Count && list.Count < MaxNamesPerReply && bytes < 24 * 1024)
        {
            FileEntry entry = handle.Page.Entries[handle.Next++];
            list.Add(entry);
            bytes += (2 * Encoding.UTF8.GetByteCount(entry.Name)) + 100;
            count++;
        }

        entries.UInt32(id).UInt32(count);
        foreach (FileEntry entry in list)
        {
            entries.String(entry.Name);
            if (_version == 3)
            {
                entries.String(LongName(entry));
            }

            AttributesOf(entry).Write(entries, _version);
        }

        return entries;
    }

    private async ValueTask<PacketWriter> RealPathAsync(uint id, PacketReader reader, CancellationToken cancellationToken)
    {
        VirtualPath path = Resolve(FileName(reader));
        byte control = 0;
        if (_version >= 6 && reader.Remaining > 0)
        {
            control = reader.Byte();
            while (reader.Remaining > 0)
            {
                path = _session.Resolve(path, FileName(reader));
            }
        }

        Attributes attributes = new();
        if (control is 2 or 3)
        {
            try
            {
                attributes = AttributesOf(await StatAsync(path, cancellationToken).ConfigureAwait(false));
            }
            catch (PathNotFoundException) when (control == 2)
            {
                // "Stat if": a missing path is answered without attributes.
            }
        }

        return NameReply(id, path.Value, attributes);
    }

    private async ValueTask<PacketWriter> ExtendedAsync(uint id, PacketReader reader, CancellationToken cancellationToken)
    {
        string name = reader.Text();
        switch (name)
        {
            case Extensions.PosixRename:
                {
                    VirtualPath source = Resolve(FileName(reader));
                    await _session.RenameAsync(source, Resolve(FileName(reader)), overwrite: true, cancellationToken).ConfigureAwait(false);
                    return Ok(id);
                }

            case Extensions.LSetStat:
                {
                    // There are no links, so this is SETSTAT. It is a version 3 extension and keeps that layout.
                    VirtualPath path = Resolve(FileName(reader));
                    await SetAttributesAsync(path, Attributes.Read(reader, _version), cancellationToken).ConfigureAwait(false);
                    return Ok(id);
                }

            case Extensions.StatVfs or Extensions.FStatVfs when _session.User.QuotaBytes is { } quota:
                {
                    if (name == Extensions.StatVfs)
                    {
                        Resolve(FileName(reader));
                    }
                    else
                    {
                        Get<Handle>(reader.Bytes());
                    }

                    // The "file system" is the user's quota.
                    Sessions.SpaceUsage space = await _session.GetSpaceAsync(cancellationToken).ConfigureAwait(false);
                    ulong blocks = (ulong)quota / BlockBytes;
                    ulong free = (ulong)Math.Max(0, quota - space.UsedBytes) / BlockBytes;
                    var reply = new PacketWriter(PacketType.ExtendedReply).UInt32(id);
                    reply.UInt64(BlockBytes).UInt64(BlockBytes).UInt64(blocks).UInt64(free).UInt64(free);
                    reply.UInt64(0).UInt64(0).UInt64(0); // inodes are not counted
                    reply.UInt64(0);
                    reply.UInt64((_session.User.Permissions & Permissions.Write) == 0 ? 3UL : 2UL); // read-only 1, no setuid 2
                    return reply.UInt64(VirtualPath.MaxNameBytes);
                }

            case Extensions.Limits:
                {
                    var reply = new PacketWriter(PacketType.ExtendedReply).UInt32(id);
                    return reply.UInt64((ulong)_settings.MaxPacketBytes).UInt64((ulong)_settings.MaxDataBytes)
                        .UInt64((ulong)_settings.MaxDataBytes).UInt64((ulong)_settings.MaxOpenHandles);
                }

            case Extensions.ExpandPath:
                {
                    string path = FileName(reader);
                    if (path == "~" || path.StartsWith("~/", StringComparison.Ordinal))
                    {
                        path = "." + path[1..];
                    }
                    else if (path.StartsWith('~'))
                    {
                        string rest = path[1..];
                        int slash = rest.IndexOf('/', StringComparison.Ordinal);
                        if ((slash < 0 ? rest : rest[..slash]) != _session.User.Name)
                        {
                            throw new PathNotFoundException("No such user.");
                        }

                        path = "." + (slash < 0 ? "" : rest[slash..]);
                    }

                    return NameReply(id, Resolve(path).Value, new Attributes());
                }

            case Extensions.HomeDirectory:
                {
                    string user = reader.Text();
                    return user.Length == 0 || user == _session.User.Name
                        ? NameReply(id, VirtualPath.Root.Value, new Attributes())
                        : throw new PathNotFoundException("No such user.");
                }

            case Extensions.CopyData:
                await CopyDataAsync(reader, cancellationToken).ConfigureAwait(false);
                return Ok(id);
            default:
                throw new OperationNotSupportedException("This extension is not supported.");
        }
    }

    // OpenSSH PROTOCOL, "copy-data": as if the client had read from one handle and written to the other.
    private async ValueTask CopyDataAsync(PacketReader reader, CancellationToken cancellationToken)
    {
        Handle from = Get<Handle>(reader.Bytes());
        long readOffset = Offset(reader.UInt64());
        ulong length = reader.UInt64();
        Handle to = Get<Handle>(reader.Bytes());
        long writeOffset = Offset(reader.UInt64());
        if (from is not ReadHandle source || to is not WriteHandle destination)
        {
            throw new OperationNotSupportedException("Data can be copied from a file open for reading to one open for writing.");
        }

        ulong left = length == 0 ? ulong.MaxValue : length;
        source.CopiedFrom = true;
        if (readOffset >= source.Entry.Length)
        {
            return;
        }

        Stream content = await source.OpenCopySourceAsync(readOffset, cancellationToken).ConfigureAwait(false);
        byte[] buffer = ArrayPool<byte>.Shared.Rent(64 * 1024);
        try
        {
            while (left > 0)
            {
                int want = (int)Math.Min(left, (ulong)buffer.Length);
                int read = await content.ReadAtLeastAsync(buffer.AsMemory(0, want), want, throwOnEndOfStream: false, cancellationToken).ConfigureAwait(false);
                if (read == 0)
                {
                    break;
                }

                await destination.WriteAsync(writeOffset, buffer.AsMemory(0, read), cancellationToken).ConfigureAwait(false);
                writeOffset += read;
                left -= (ulong)read;
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
            await content.DisposeAsync().ConfigureAwait(false);
        }
    }

    // An interrupted upload is reported by its length, which is what a client asks for before resuming it.
    private async ValueTask<FileEntry> StatAsync(VirtualPath path, CancellationToken cancellationToken)
    {
        FileEntry? entry = await _session.StatAsync(path, cancellationToken).ConfigureAwait(false);
        if (entry is not { IsDirectory: true } && !path.IsRoot && _settings.ResumeInterruptedUploads && _session.SupportsResume
            && (_session.User.Permissions & Permissions.Write) != 0
            && await _session.GetResumeLengthAsync(path, cancellationToken).ConfigureAwait(false) is { } suspended)
        {
            entry = new FileEntry(path, FileEntryKind.File, suspended, null);
        }

        return entry ?? throw new PathNotFoundException();
    }

    // Permissions and owners are accepted and dropped, since no storage target has them and clients set them after uploading.
    private async ValueTask SetAttributesAsync(VirtualPath path, Attributes attributes, CancellationToken cancellationToken)
    {
        // Checks, and audits, that the user may write.
        await _session.GetResumeLengthAsync(path, cancellationToken).ConfigureAwait(false);
        FileEntry? entry = null;
        if ((_session.User.Permissions & (Permissions.Read | Permissions.List)) != 0)
        {
            entry = await StatAsync(path, cancellationToken).ConfigureAwait(false);
        }

        if (attributes.Size is { } size && (entry is null || entry.IsDirectory || size != (ulong)entry.Length))
        {
            throw new OperationNotSupportedException("This server cannot change the size of a file.");
        }

        if (attributes.Modified is { } modified && entry is not { IsDirectory: true })
        {
            try
            {
                await _session.SetLastModifiedAsync(path, modified, cancellationToken).ConfigureAwait(false);
            }
            catch (OperationNotSupportedException)
            {
                // The target keeps its own times.
            }
        }
    }

    private VirtualPath Resolve(string path) => _session.Resolve(VirtualPath.Root, path);

    // A name that is not UTF-8 never becomes a path, so its refusal is audited here.
    private string FileName(PacketReader reader)
    {
        try
        {
            return reader.FileName();
        }
        catch (PermissionDeniedException e)
        {
            _session.RefusePath("(not UTF-8)", e.Message);
            throw;
        }
    }

    // Targets have no modes, so the bits show what this user may do.
    private Attributes AttributesOf(FileEntry entry)
    {
        bool write = (_session.User.Permissions & Permissions.Write) != 0;
        uint mode = entry.IsDirectory
            ? 0x4000u | (write ? 0x1EDu : 0x16Du) // 040755 or 040555
            : 0x8000u | (write ? 0x1A4u : 0x124u); // 0100644 or 0100444
        return new Attributes
        {
            Type = entry.IsDirectory ? FileType.Directory : FileType.Regular,
            Size = (ulong)entry.Length,
            Permissions = mode,
            Modified = entry.LastModified,
        };
    }

    // draft-02 section 7: the version 3 long name is meant for people, in the form of "ls -l".
    private string LongName(FileEntry entry)
    {
        uint mode = AttributesOf(entry).Permissions!.Value;
        var text = new StringBuilder(entry.IsDirectory ? "d" : "-");
        for (int bit = 8; bit >= 0; bit--)
        {
            text.Append((mode & (1u << bit)) != 0 ? "rwx"[(8 - bit) % 3] : '-');
        }

        DateTime time = (entry.LastModified ?? DateTimeOffset.UnixEpoch).UtcDateTime;
        string format = DateTime.UtcNow - time is { TotalDays: > -1 and < 180 } ? "MMM dd HH:mm" : "MMM dd  yyyy";
        text.Append(CultureInfo.InvariantCulture, $"    1 owner    group    {entry.Length,12} {time.ToString(format, CultureInfo.InvariantCulture)} {entry.Name}");
        return text.ToString();
    }

    private Handle? Find(ReadOnlyMemory<byte> name)
    {
        lock (_lock)
        {
            return _handles.GetValueOrDefault(Encoding.UTF8.GetString(name.Span));
        }
    }

    private T Get<T>(ReadOnlyMemory<byte> name)
        where T : Handle =>
        Find(name) is T { Closed: false } handle ? handle : throw new InvalidHandleException();

    private void Forget(ReadOnlyMemory<byte> name)
    {
        lock (_lock)
        {
            _handles.Remove(Encoding.UTF8.GetString(name.Span));
        }
    }

    // Requests that add handles all name a path, so they run one at a time and this cannot be raced past.
    private void RequireHandleRoom()
    {
        lock (_lock)
        {
            if (_handles.Count >= _settings.MaxOpenHandles)
            {
                throw new LimitExceededException("Too many handles are open.");
            }
        }
    }

    private PacketWriter HandleReply(uint id, Handle handle)
    {
        // Unguessable, so that no request can name a handle before the client has been told of it, or one of another channel.
        string name = RandomNumberGenerator.GetHexString(32, lowercase: true);
        lock (_lock)
        {
            _handles.Add(name, handle);
        }

        return new PacketWriter(PacketType.Handle).UInt32(id).String(name);
    }

    private PacketWriter NameReply(uint id, string name, Attributes attributes)
    {
        var reply = new PacketWriter(PacketType.Name).UInt32(id).UInt32(1).String(name);
        if (_version == 3)
        {
            reply.String(name);
        }

        attributes.Write(reply, _version);
        return reply;
    }

    private PacketWriter AttributesReply(uint id, Attributes attributes)
    {
        var reply = new PacketWriter(PacketType.Attrs).UInt32(id);
        attributes.Write(reply, _version);
        return reply;
    }

    private static long Offset(ulong offset) =>
        offset > long.MaxValue ? throw new TransferProtocolException("The offset is out of range.") : (long)offset;

    private static PacketWriter Ok(uint id) => Status(id, StatusCode.Ok, "OK");

    private static PacketWriter Status(uint id, StatusCode code, string message) =>
        new PacketWriter(PacketType.Status).UInt32(id).UInt32((uint)code).String(message).String("en");

    // Version 3 has few codes; later versions say more.
    private StatusCode CodeFor(PacketType request, FileTransferException failure)
    {
        // A code chosen by the application, for example in its pre-commit hook.
        if (failure.ReplyCode is int chosen and >= 1 and <= 31)
        {
            return (StatusCode)(_version == 3 && chosen > 8 ? (int)StatusCode.Failure : chosen);
        }

        return failure.Kind switch
        {
            FailureKind.NotFound => StatusCode.NoSuchFile,
            FailureKind.Permission or FailureKind.Authentication or FailureKind.Rejected => StatusCode.PermissionDenied,
            FailureKind.NotSupported => StatusCode.OpUnsupported,
            FailureKind.Protocol => StatusCode.BadMessage,
            FailureKind.Quota when _version >= 5 => StatusCode.QuotaExceeded,
            FailureKind.Conflict when request == PacketType.RmDir => _version >= 6 ? StatusCode.DirNotEmpty : StatusCode.Failure,
            FailureKind.Conflict when request == PacketType.OpenDir => _version >= 6 ? StatusCode.NotADirectory : StatusCode.Failure,
            FailureKind.Conflict when _version >= 4 => StatusCode.FileAlreadyExists,
            _ => StatusCode.Failure,
        };
    }
}

// A handle that was never issued on this channel, or has been closed.
internal sealed class InvalidHandleException : Exception;
