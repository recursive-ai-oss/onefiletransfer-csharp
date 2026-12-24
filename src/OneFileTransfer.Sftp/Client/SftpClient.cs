using System.Buffers;
using System.Buffers.Binary;
using System.Diagnostics;

namespace RecursiveAI.OneFileTransfer.Sftp;

/// <summary>
/// An SFTP version 3 client over a pair of streams connected to a server, such as an SSH subsystem channel or a server
/// program's standard input and output. Calls may run concurrently. Server failures arrive as
/// <see cref="FileTransferException"/> types whose <see cref="FileTransferException.ReplyCode"/> is the SFTP status code; a
/// lost connection or a malformed reply is a <see cref="TransferProtocolException"/>, after which the client is unusable
/// (<see cref="IsConnected"/>). Remote paths are strings as the server knows them, relative ones taken from the directory
/// it starts in; one holding NUL is refused with <see cref="PermissionDeniedException"/> before anything is sent.
/// </summary>
public sealed partial class SftpClient : IAsyncDisposable
{
    private readonly Stream _input;
    private readonly Stream _output;
    private readonly SftpClientSettings _settings;
    private readonly SemaphoreSlim _writing = new(1, 1);

    // The packet of every read and write request. It is filled and sent under _writing, a stream keeps nothing of a write that
    // has completed, and after one that failed the client sends nothing more.
    private readonly PacketWriter _block = new(PacketType.Write);
    private readonly Lock _lock = new();
    private readonly Dictionary<uint, TaskCompletionSource<Reply>> _pending = [];
    private readonly CancellationTokenSource _lifetime = new();
    private readonly Dictionary<string, string> _extensions = new(StringComparer.Ordinal);
    private Task _receiving = Task.CompletedTask;
    private Exception? _broken;
    private uint _nextId;
    private int _blockBytes;
    private int _disposed;

    // Requests that wait for the server to do something to its storage; under _lock.
    private readonly HashSet<uint> _changing = [];

    // When the server was last heard from or took a request, as a Stopwatch timestamp.
    private long _progress = Stopwatch.GetTimestamp();

    private SftpClient(Stream input, Stream output, SftpClientSettings settings)
    {
        _input = new HeardStream(input, this);
        _output = output;
        _settings = settings;
        _blockBytes = Math.Min(settings.BlockBytes, 32 * 1024);
    }

    /// <summary>False once the connection is lost or the client disposed, after which every call fails.</summary>
    public bool IsConnected
    {
        get
        {
            lock (_lock)
            {
                return _broken is null;
            }
        }
    }

    /// <summary>The extensions the server announced, with their versions.</summary>
    public IReadOnlyDictionary<string, string> ServerExtensions => _extensions;

    /// <summary>Exchanges versions with the server and returns a client ready for use.</summary>
    /// <param name="input">Bytes from the server.</param>
    /// <param name="output">Bytes to the server.</param>
    /// <param name="settings">The defaults when null.</param>
    /// <param name="cancellationToken">Cancels connecting.</param>
    /// <exception cref="TransferProtocolException">The server did not answer with version 3.</exception>
    public static async Task<SftpClient> ConnectAsync(
        Stream input,
        Stream output,
        SftpClientSettings? settings = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(input);
        ArgumentNullException.ThrowIfNull(output);
        settings ??= new SftpClientSettings();
        ArgumentOutOfRangeException.ThrowIfLessThan(settings.MaxPendingRequests, 1, nameof(settings));
        ArgumentOutOfRangeException.ThrowIfLessThan(settings.BlockBytes, 1, nameof(settings));
        ArgumentOutOfRangeException.ThrowIfLessThan(settings.MaxReplyBytes, 34000, nameof(settings));
        ArgumentOutOfRangeException.ThrowIfLessThan(settings.MaxListingEntries, 0, nameof(settings));
        ArgumentOutOfRangeException.ThrowIfLessThan(settings.MaxDirectoryDepth, 0, nameof(settings));
        var client = new SftpClient(input, output, settings);
        try
        {
            await client.StartAsync(cancellationToken).ConfigureAwait(false);
            return client;
        }
        catch
        {
            await client.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    /// <summary>Ends the session. Unless <see cref="SftpClientSettings.LeaveOpen"/> is set, closes both streams.</summary>
    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        Fail(new TransferProtocolException("The client is closed."));
        await _lifetime.CancelAsync().ConfigureAwait(false);
        if (!_settings.LeaveOpen)
        {
            try
            {
                await _output.DisposeAsync().ConfigureAwait(false);
                await ((HeardStream)_input).Inner.DisposeAsync().ConfigureAwait(false);
            }
            catch (Exception e) when (e is IOException or ObjectDisposedException or InvalidOperationException)
            {
                // The connection was already gone.
            }

            await _receiving.ConfigureAwait(false);
        }

        // With the streams left open there is nothing to wait for: a stream that ignores cancellation is still being read
        // until the caller closes it.
    }

    private async Task StartAsync(CancellationToken cancellationToken)
    {
        // Version 3 is offered and nothing higher: every server speaks it, and it is what most speak.
        var init = new PacketWriter(PacketType.Init);
        init.UInt32(3);
        byte[]? buffer;
        int length;
        using (var silence = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken))
        {
            silence.CancelAfter(_settings.ReplyTimeout);
            try
            {
                await _output.WriteAsync(init.Finish(), silence.Token).AsTask().WaitAsync(silence.Token).ConfigureAwait(false);
                await _output.FlushAsync(silence.Token).WaitAsync(silence.Token).ConfigureAwait(false);
                (buffer, length) = await PacketStream.ReadAsync(_input, new byte[4], _settings.MaxReplyBytes, silence.Token)
                    .AsTask().WaitAsync(silence.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                throw Silent();
            }
        }

        if (buffer is null)
        {
            throw new TransferProtocolException("The server closed the connection without answering.");
        }

        try
        {
            var reader = new PacketReader(buffer.AsMemory(0, length));
            if ((PacketType)reader.Byte() != PacketType.Version || reader.UInt32() != 3)
            {
                throw new TransferProtocolException("The server did not agree to protocol version 3.");
            }

            while (reader.Remaining > 0)
            {
                string name = reader.Text();
                _extensions[name] = reader.Text();
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }

        _receiving = ReceiveAsync();
        if (_settings.ReplyTimeout != Timeout.InfiniteTimeSpan)
        {
            _ = WatchAsync();
        }

        if (_extensions.GetValueOrDefault(Extensions.Limits) == "1")
        {
            Reply reply = await RequestAsync(id => Extended(id, Extensions.Limits), cancellationToken).ConfigureAwait(false);
            PacketReader reader = reply.Expect(PacketType.ExtendedReply);
            reader.UInt64();
            ulong read = reader.UInt64();
            ulong write = reader.UInt64();

            // Zero means the server sets no limit of its own.
            ulong most = Math.Min(read == 0 ? ulong.MaxValue : read, write == 0 ? ulong.MaxValue : write);
            _blockBytes = (int)Math.Min((ulong)_settings.BlockBytes, most);
        }

        // A data reply must fit in what is accepted.
        _blockBytes = Math.Min(_blockBytes, _settings.MaxReplyBytes - 1024);
    }

    private static TransferProtocolException Silent() => new("The server did not answer in time.");

    private void Progressed() => Volatile.Write(ref _progress, Stopwatch.GetTimestamp());

    // Ends the client when requests wait and nothing has moved for too long.
    private async Task WatchAsync()
    {
        CancellationToken ended = _lifetime.Token;
        TimeSpan step = TimeSpan.FromMilliseconds(Math.Clamp(_settings.ReplyTimeout.TotalMilliseconds / 4, 10, 5_000));
        try
        {
            while (true)
            {
                await Task.Delay(step, ended).ConfigureAwait(false);
                TimeSpan allowed;
                lock (_lock)
                {
                    if (_pending.Count == 0)
                    {
                        continue;
                    }

                    allowed = _settings.ReplyTimeout * (_changing.Count > 0 ? 10 : 1);
                }

                if (Stopwatch.GetElapsedTime(Volatile.Read(ref _progress)) > allowed)
                {
                    // Also ends the read, and the wait for a write the server does not take.
                    Fail(Silent());
                    await _lifetime.CancelAsync().ConfigureAwait(false);
                    return;
                }
            }
        }
        catch (OperationCanceledException)
        {
        }
    }

    private async Task ReceiveAsync()
    {
        byte[] header = new byte[4];
        try
        {
            while (true)
            {
                (byte[]? buffer, int length) = await PacketStream.ReadAsync(_input, header, _settings.MaxReplyBytes, _lifetime.Token).ConfigureAwait(false);
                if (buffer is null)
                {
                    Fail(new TransferProtocolException("The server closed the connection."));
                    return;
                }

                // The array goes with the reply to the one call that asked. That call may hand it back to the pool once nothing
                // reads it; otherwise it is left to the garbage collector.
                if (length < 5)
                {
                    throw new TransferProtocolException("A reply is too short.");
                }

                uint id = BinaryPrimitives.ReadUInt32BigEndian(buffer.AsSpan(1));
                TaskCompletionSource<Reply>? waiting;
                lock (_lock)
                {
                    _changing.Remove(id);
                    if (!_pending.Remove(id, out waiting))
                    {
                        throw new TransferProtocolException("A reply answers no request.");
                    }
                }

                waiting.TrySetResult(new Reply((PacketType)buffer[0], buffer.AsMemory(5, length - 5), buffer));
            }
        }
        catch (Exception e)
        {
            // Whatever stopped the reading, every waiting call must hear of it.
            Fail(e as TransferProtocolException ?? new TransferProtocolException("The connection was lost.", e));
        }
    }

    private void Fail(Exception reason)
    {
        TaskCompletionSource<Reply>[] waiting;
        lock (_lock)
        {
            _broken ??= reason;
            waiting = [.. _pending.Values];
            _pending.Clear();
            _changing.Clear();
        }

        foreach (TaskCompletionSource<Reply> request in waiting)
        {
            request.TrySetException(reason);

            // Some are never awaited once an earlier one has failed.
            _ = request.Task.Exception;
        }
    }

    // Sends a request and returns the task of its reply. Once a packet starts to go out it is not cancelled, since half a
    // packet would ruin the stream.
    private async ValueTask<Task<Reply>> SendAsync(Func<uint, PacketWriter> request, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        await _writing.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var source = new TaskCompletionSource<Reply>(TaskCreationOptions.RunContinuationsAsynchronously);
            uint id;
            lock (_lock)
            {
                if (_broken is not null)
                {
                    throw new TransferProtocolException(_broken.Message, _broken);
                }

                id = _nextId++;

                // Time spent with nothing to wait for does not count.
                if (_pending.Count == 0)
                {
                    Progressed();
                }

                _pending.Add(id, source);
            }

            ReadOnlyMemory<byte> packet = request(id).Finish();
            if (Changes((PacketType)packet.Span[4]))
            {
                lock (_lock)
                {
                    _changing.Add(id);
                }
            }

            try
            {
                // Waited for apart, since not every stream ends a write when asked to.
                await _output.WriteAsync(packet, _lifetime.Token).AsTask().WaitAsync(_lifetime.Token).ConfigureAwait(false);
                await _output.FlushAsync(_lifetime.Token).WaitAsync(_lifetime.Token).ConfigureAwait(false);
                Progressed();
            }
            catch (Exception e)
            {
                Fail(new TransferProtocolException("The connection was lost.", e));

                // The first reason: the server's silence, if that is what ended the write.
                Exception reason;
                lock (_lock)
                {
                    reason = _broken!;
                }

                throw new TransferProtocolException(reason.Message, e);
            }

            return source.Task;
        }
        finally
        {
            _writing.Release();
        }
    }

    // What may take long, since the server's storage has to do the work: writing and closing a file, and renaming, removing and
    // the like, which over an object store copy or delete every object concerned. The protocol has no way to ask a server that
    // is busy with one of these whether it is still there.
    private static bool Changes(PacketType type) => type is PacketType.Open or PacketType.Close or PacketType.Write
        or PacketType.SetStat or PacketType.FSetStat or PacketType.Remove or PacketType.MkDir or PacketType.RmDir
        or PacketType.Rename or PacketType.SymLink or PacketType.Extended;

    private async ValueTask<Reply> RequestAsync(Func<uint, PacketWriter> request, CancellationToken cancellationToken)
    {
        Task<Reply> reply = await SendAsync(request, cancellationToken).ConfigureAwait(false);
        return await reply.WaitAsync(cancellationToken).ConfigureAwait(false);
    }

    private static PacketWriter Request(PacketType type, uint id) => new PacketWriter(type).UInt32(id);

    // Only for the request function of SendAsync, which runs under _writing.
    private PacketWriter Reused(PacketType type, uint id) => _block.Reset(type).UInt32(id);

    private static PacketWriter Extended(uint id, string name) => Request(PacketType.Extended, id).String(name);

    // What the server sends, noting that it did.
    private sealed class HeardStream(Stream inner, SftpClient client) : Stream
    {
        public Stream Inner => inner;

        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => false;

        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            int read = await inner.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
            client.Progressed();
            return read;
        }

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void Flush()
        {
        }

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    private readonly record struct Reply(PacketType Type, ReadOnlyMemory<byte> Body, byte[] Rented)
    {
        // Gives the array back. Once, by the call the reply was for, and only when nothing refers to Body any more.
        public void Release() => ArrayPool<byte>.Shared.Return(Rented);

        // The reader for the reply wanted; a status in its place is the server's refusal.
        public PacketReader Expect(PacketType type)
        {
            if (Type == type)
            {
                return new PacketReader(Body);
            }

            EnsureOk();
            throw new TransferProtocolException("The server sent an unexpected reply.");
        }

        public void EnsureOk()
        {
            if (Error() is { } error)
            {
                throw error;
            }
        }

        public StatusCode Status => Type == PacketType.Status
            ? (StatusCode)new PacketReader(Body).UInt32()
            : throw new TransferProtocolException("The server sent an unexpected reply.");

        public FileTransferException? Error()
        {
            StatusCode code = Status;
            if (code == StatusCode.Ok)
            {
                return null;
            }

            var reader = new PacketReader(Body);
            reader.UInt32();

            // The text is the server's and may hold anything.
            string said = reader.Remaining > 0 ? reader.Text() : "";
            said = string.Create(Math.Min(said.Length, 500), said, static (to, from) =>
            {
                for (int i = 0; i < to.Length; i++)
                {
                    to[i] = char.IsControl(from[i]) ? ' ' : from[i];
                }
            });
            string message = $"The server answered status {(uint)code}: {said}";
            return code switch
            {
                StatusCode.Eof => new TransferProtocolException(message) { ReplyCode = (int)code },
                StatusCode.NoSuchFile => new PathNotFoundException(message) { ReplyCode = (int)code },
                StatusCode.PermissionDenied => new PermissionDeniedException(message) { ReplyCode = (int)code },
                StatusCode.BadMessage => new TransferProtocolException(message) { ReplyCode = (int)code },
                StatusCode.OpUnsupported => new OperationNotSupportedException(message) { ReplyCode = (int)code },
                StatusCode.NoConnection or StatusCode.ConnectionLost => new TransferProtocolException(message) { ReplyCode = (int)code },
                StatusCode.FileAlreadyExists or StatusCode.DirNotEmpty => new PathConflictException(message) { ReplyCode = (int)code },
                StatusCode.QuotaExceeded => new QuotaExceededException(message) { ReplyCode = (int)code },
                _ => new RemoteStorageException(message) { ReplyCode = (int)code },
            };
        }
    }
}
