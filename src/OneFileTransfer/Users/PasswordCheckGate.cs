using RecursiveAI.OneFileTransfer.Sessions;

namespace RecursiveAI.OneFileTransfer.Users;

/// <summary>
/// Lets only so many password checks run at once: PBKDF2 is the one costly thing a peer gets done before it is known. Those
/// waiting are served one address at a time in turn, so an address that floods delays itself and not the others.
/// </summary>
internal sealed class PasswordCheckGate(int places)
{
    private readonly Lock _lock = new();
    private readonly Dictionary<string, Queue<TaskCompletionSource>> _lines = new(StringComparer.Ordinal);
    private readonly Queue<string> _turns = new();
    private int _free = places;

    /// <summary>One for the process, a place for each core: the checks of all servers share them.</summary>
    public static PasswordCheckGate Shared { get; } = new(Environment.ProcessorCount);

    /// <summary>Waits for a place, which disposing the result gives back.</summary>
    /// <exception cref="LimitExceededException">None came free in the time the login has, or the peer has gone.</exception>
    public async ValueTask<Place> EnterAsync(TransferConnection connection, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        TaskCompletionSource waiter;
        lock (_lock)
        {
            if (_free > 0)
            {
                _free--;
                return new Place(this);
            }

            string address = connection.RemoteEndPoint is { } remote ? LoginThrottle.AddressKey(remote.Address) : "";
            if (!_lines.TryGetValue(address, out Queue<TaskCompletionSource>? line))
            {
                _lines[address] = line = new();
                _turns.Enqueue(address);
            }

            waiter = new(TaskCreationOptions.RunContinuationsAsynchronously);
            line.Enqueue(waiter);
        }

        try
        {
            await waiter.Task.WaitAsync(connection.Patience ?? Timeout.InfiniteTimeSpan, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception e) when (e is TimeoutException or OperationCanceledException)
        {
            // A place given in the same moment goes to the next.
            if (!waiter.TrySetCanceled(CancellationToken.None))
            {
                Leave();
            }

            if (e is TimeoutException)
            {
                throw Busy();
            }

            throw;
        }

        if (connection.IsGone?.Invoke() == true)
        {
            Leave();
            throw Busy();
        }

        return new Place(this);
    }

    private static LimitExceededException Busy() =>
        new("The server is busy; try again later.") { ErrorCode = TransferHost.BusyErrorCode };

    private void Leave()
    {
        lock (_lock)
        {
            while (_turns.TryDequeue(out string? address))
            {
                Queue<TaskCompletionSource> line = _lines[address];
                bool given = false;
                while (!given && line.TryDequeue(out TaskCompletionSource? waiter))
                {
                    // Those that stopped waiting are passed over.
                    given = waiter.TrySetResult();
                }

                if (line.Count > 0)
                {
                    _turns.Enqueue(address);
                }
                else
                {
                    _lines.Remove(address);
                }

                if (given)
                {
                    return;
                }
            }

            _free++;
        }
    }

    /// <summary>A place among the checks running.</summary>
    internal readonly struct Place(PasswordCheckGate gate) : IDisposable
    {
        public void Dispose() => gate.Leave();
    }
}
