using System.Buffers;
using System.Diagnostics;
using RecursiveAI.OneFileTransfer.Sessions;

namespace RecursiveAI.OneFileTransfer.Sftp;

/// <summary>
/// The server side of the SFTP protocol over one pair of streams, for a user who is already logged in. It works over whatever
/// carries the bytes: an SSH subsystem channel, or a program's standard input and output.
/// </summary>
public static class SftpServerChannel
{
    /// <summary>
    /// Serves requests until the input ends. Only asynchronous stream calls are made, and the streams and the session are left
    /// open: they belong to the caller, and a session may serve several channels. However the channel ends, an upload whose
    /// handle was not closed is incomplete: it is kept for resume where the settings and the storage target allow, otherwise
    /// discarded, and raises no upload event.
    /// </summary>
    /// <param name="session">The logged-in user.</param>
    /// <param name="input">Bytes from the client.</param>
    /// <param name="output">Bytes to the client.</param>
    /// <param name="settings">Limits; the defaults when null.</param>
    /// <param name="cancellationToken">Cancels the channel, as when the connection is lost.</param>
    /// <exception cref="TransferProtocolException">The client broke the framing, sent no version, or was idle too long.</exception>
    /// <exception cref="IOException">Reading or writing failed.</exception>
    public static Task ServeAsync(
        TransferSession session,
        Stream input,
        Stream output,
        SftpServerSettings? settings = null,
        CancellationToken cancellationToken = default) =>
        ServeAsync(session, input, output, settings, CancellationToken.None, cancellationToken);

    // drain: end the channel as soon as no handle is open and nothing is being worked on.
    internal static async Task ServeAsync(
        TransferSession session,
        Stream input,
        Stream output,
        SftpServerSettings? settings,
        CancellationToken drain,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(session);
        ArgumentNullException.ThrowIfNull(input);
        ArgumentNullException.ThrowIfNull(output);
        settings ??= new SftpServerSettings();
        settings.Validate();
        using var channel = new ServerChannel(session, output, settings, cancellationToken);
        await channel.RunAsync(input, drain, cancellationToken).ConfigureAwait(false);
    }
}

// One channel being served.
internal sealed partial class ServerChannel : IDisposable
{
    private readonly TransferSession _session;
    private readonly SftpServerSettings _settings;
    private readonly Stream _output;
    private readonly ReorderBudget _reorder;
    private static readonly TimeSpan DrainGrace = TimeSpan.FromSeconds(2);

    private readonly SemaphoreSlim _slots;
    private readonly SemaphoreSlim _writing = new(1, 1);
    private readonly Lock _lock = new();
    private readonly Dictionary<string, Handle> _handles = new(StringComparer.Ordinal);
    private readonly CancellationTokenSource _abort;
    private readonly CancellationTokenSource _stopReading;
    private int _version;
    private int _pending;

    // What the pending requests hold, and who to tell when some of it is free; both under _lock.
    private long _pendingBytes;
    private TaskCompletionSource? _room;
    private long _activity = Stopwatch.GetTimestamp();

    // When an upload was last closed, as a Stopwatch timestamp; 0 before the first.
    private long _uploadClosed;
    private bool _writeInProgress;
    private volatile bool _outputFailed;
    private volatile bool _idle;
    private volatile bool _drained;

    public ServerChannel(TransferSession session, Stream output, SftpServerSettings settings, CancellationToken cancellationToken)
    {
        _session = session;
        _output = output;
        _settings = settings;
        _reorder = new ReorderBudget(settings.MaxReorderBytes);
        _slots = new SemaphoreSlim(settings.MaxPendingRequests);
        _abort = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, session.Ended);
        _stopReading = CancellationTokenSource.CreateLinkedTokenSource(_abort.Token);
    }

    public void Dispose()
    {
        _stopReading.Dispose();
        _abort.Dispose();
        _slots.Dispose();
        _writing.Dispose();
    }

    public async Task RunAsync(Stream input, CancellationToken drain, CancellationToken cancellationToken)
    {
        byte[] header = new byte[4];
        Task barrier = Task.CompletedTask;
        bool inputEnded = false;
        bool holdingSlot = false;
        using var watchdog = new CancellationTokenSource();
        Task watching = WatchAsync(watchdog.Token);
        Task draining = DrainAsync(drain, watchdog.Token);
        try
        {
            while (true)
            {
                await _slots.WaitAsync(_stopReading.Token).ConfigureAwait(false);
                holdingSlot = true;
                await RoomAsync(_stopReading.Token).ConfigureAwait(false);
                (byte[]? buffer, int length) = await PacketStream.ReadAsync(input, header, _settings.MaxPacketBytes, _stopReading.Token).ConfigureAwait(false);
                if (buffer is null)
                {
                    inputEnded = true;
                    break;
                }

                Volatile.Write(ref _activity, Stopwatch.GetTimestamp());
                if (_version == 0)
                {
                    await NegotiateAsync(buffer.AsMemory(0, length)).ConfigureAwait(false);
                    ArrayPool<byte>.Shared.Return(buffer);
                    _slots.Release();
                    holdingSlot = false;
                    continue;
                }

                barrier = Schedule(buffer, length, barrier);
                holdingSlot = false;
            }
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested && (_idle || _outputFailed || _drained || _session.Ended.IsCancellationRequested))
        {
            // Reported below.
        }
        finally
        {
            // After an orderly end of input, what was asked is still done, so that a close sent just before it counts.
            // Otherwise the connection is gone, and work in progress is cancelled.
            if (!inputEnded && !_outputFailed)
            {
                await _abort.CancelAsync().ConfigureAwait(false);
            }

            if (holdingSlot)
            {
                _slots.Release();
            }

            // Every request holds a slot until it has finished, so holding them all means none is left running.
            for (int i = 0; i < _settings.MaxPendingRequests; i++)
            {
                await _slots.WaitAsync(CancellationToken.None).ConfigureAwait(false);
            }

            await watchdog.CancelAsync().ConfigureAwait(false);
            await watching.ConfigureAwait(false);
            await draining.ConfigureAwait(false);
            await AbandonAsync().ConfigureAwait(false);
        }

        if (_idle)
        {
            throw new TransferProtocolException("The channel was idle too long.");
        }
    }

    // Waits until the pending requests hold less than they may.
    private async ValueTask RoomAsync(CancellationToken cancellationToken)
    {
        while (true)
        {
            Task freed;
            lock (_lock)
            {
                if (_pendingBytes < _settings.MaxPendingBytes)
                {
                    return;
                }

                freed = (_room ??= new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously)).Task;
            }

            await freed.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    private void Hold(long bytes)
    {
        lock (_lock)
        {
            _pendingBytes += bytes;
            if (bytes < 0)
            {
                _room?.TrySetResult();
                _room = null;
            }
        }
    }

    // draft-02 section 4: the client sends the highest version it speaks, the server answers with the one to use.
    private async ValueTask NegotiateAsync(ReadOnlyMemory<byte> packet)
    {
        var reader = new PacketReader(packet);
        if ((PacketType)reader.Byte() != PacketType.Init)
        {
            throw new TransferProtocolException("The first packet must be the version request.");
        }

        uint offered = reader.UInt32();
        if (offered < 3)
        {
            throw new TransferProtocolException("The client speaks a protocol version older than 3.");
        }

        _version = (int)Math.Min(offered, (uint)_settings.MaxVersion);
        var reply = new PacketWriter(PacketType.Version);
        reply.UInt32((uint)_version);
        if (_version >= 4)
        {
            // Text is stored as sent; naming line feed as the line ending means clients convert, and the server need not.
            reply.String("newline").String("\n");
        }

        // Only what works on this user's storage is announced. Hard links and flushing to the device do not exist here.
        reply.String(Extensions.PosixRename).String("1");
        if (_session.User.QuotaBytes is not null)
        {
            reply.String(Extensions.StatVfs).String("2");
            reply.String(Extensions.FStatVfs).String("2");
        }

        reply.String(Extensions.LSetStat).String("1");
        reply.String(Extensions.Limits).String("1");
        reply.String(Extensions.ExpandPath).String("1");
        reply.String(Extensions.HomeDirectory).String("1");
        reply.String(Extensions.CopyData).String("1");
        await SendAsync(reply).ConfigureAwait(false);
    }

    private async ValueTask SendAsync(PacketWriter packet)
    {
        if (_outputFailed)
        {
            return;
        }

        await _writing.WaitAsync(_abort.Token).ConfigureAwait(false);
        try
        {
            Volatile.Write(ref _activity, Stopwatch.GetTimestamp());
            Volatile.Write(ref _writeInProgress, true);
            await _output.WriteAsync(packet.Finish(), _abort.Token).ConfigureAwait(false);
            await _output.FlushAsync(_abort.Token).ConfigureAwait(false);
            Volatile.Write(ref _activity, Stopwatch.GetTimestamp());
        }
        catch (Exception e) when (!(e is OperationCanceledException && _abort.IsCancellationRequested))
        {
            // Whatever the transport throws, the client is not listening any more. Stop reading; what has been asked is still carried out.
            _outputFailed = true;
            await _stopReading.CancelAsync().ConfigureAwait(false);
        }
        finally
        {
            Volatile.Write(ref _writeInProgress, false);
            _writing.Release();
        }
    }

    private async Task WatchAsync(CancellationToken stop)
    {
        TimeSpan timeout = _settings.IdleTimeout;
        if (timeout == Timeout.InfiniteTimeSpan)
        {
            return;
        }

        TimeSpan step = TimeSpan.FromMilliseconds(Math.Clamp(timeout.TotalMilliseconds / 4, 10, 10_000));
        try
        {
            while (true)
            {
                await Task.Delay(step, stop).ConfigureAwait(false);
                if (Stopwatch.GetElapsedTime(Volatile.Read(ref _activity)) > timeout
                    && (Volatile.Read(ref _pending) == 0 || Volatile.Read(ref _writeInProgress)))
                {
                    _idle = true;
                    await _abort.CancelAsync().ConfigureAwait(false);
                    return;
                }
            }
        }
        catch (OperationCanceledException)
        {
        }
    }

    private async Task DrainAsync(CancellationToken drain, CancellationToken stop)
    {
        if (!drain.CanBeCanceled)
        {
            return;
        }

        using var either = CancellationTokenSource.CreateLinkedTokenSource(drain, stop);
        try
        {
            await Task.Delay(Timeout.InfiniteTimeSpan, either.Token).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
            long? lastUpload = null;
            while (!stop.IsCancellationRequested)
            {
                bool closed;
                lock (_lock)
                {
                    closed = _handles.Count == 0;
                }

                if (closed && Volatile.Read(ref _pending) == 0)
                {
                    // Clients upload under a temporary name and rename, so the request after a close gets a moment to
                    // arrive. The moment is counted from the upload closed when the channel first fell quiet, so that
                    // further uploads cannot put the end off.
                    lastUpload ??= Volatile.Read(ref _uploadClosed);
                    if (lastUpload == 0 || Stopwatch.GetElapsedTime(lastUpload.Value) >= DrainGrace)
                    {
                        _drained = true;
                        await _stopReading.CancelAsync().ConfigureAwait(false);
                        return;
                    }
                }

                await Task.Delay(50, stop).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException)
        {
        }
    }

    private async ValueTask AbandonAsync()
    {
        Handle[] open;
        lock (_lock)
        {
            open = [.. _handles.Values];
            _handles.Clear();
        }

        foreach (Handle handle in open)
        {
            try
            {
                await handle.AbandonAsync().ConfigureAwait(false);
            }
            catch (Exception)
            {
                // The session records what it could not clean up; the other handles still need closing.
            }
        }
    }
}
