using System.Net;
using RecursiveAI.OneFileTransfer.Sessions;

namespace RecursiveAI.OneFileTransfer.As2;

/// <summary>
/// What the messages not yet verified may hold together, on disk and in memory, in all and for one address. Anyone who knows
/// the two AS2 names can send a message, and only its signature says who did.
/// </summary>
internal sealed class UnverifiedSpace(long total, long perAddress)
{
    private readonly Lock _lock = new();
    private readonly Dictionary<string, long> _byAddress = new(StringComparer.Ordinal);
    private long _used;

    public long Used
    {
        get
        {
            lock (_lock)
            {
                return _used;
            }
        }
    }

    /// <summary>The share of one message.</summary>
    public Share Open(IPEndPoint? remote) => new(this, remote is null ? string.Empty : LoginThrottle.AddressKey(remote.Address));

    internal sealed class Share(UnverifiedSpace space, string address) : IDisposable
    {
        private long _held;
        private bool _over;

        /// <summary>True once something was refused because other messages hold the room: the same message can get in later.</summary>
        public bool IsFull { get; private set; }

        /// <exception cref="LimitExceededException">There is no room.</exception>
        public void Take(long bytes)
        {
            lock (space._lock)
            {
                if (_over)
                {
                    return;
                }

                // More than one message may ever hold: sending it again would not help.
                if (bytes > Math.Min(space.Total, space.PerAddress) - _held)
                {
                    throw new LimitExceededException("The message is larger than what may be held before it is verified.");
                }

                long theirs = space._byAddress.GetValueOrDefault(address);
                if (bytes > space.Total - space._used || bytes > space.PerAddress - theirs)
                {
                    IsFull = true;
                    throw new LimitExceededException("There is no room for another unverified message.");
                }

                _held += bytes;
                space._used += bytes;
                space._byAddress[address] = theirs + bytes;
            }
        }

        public void Give(long bytes)
        {
            lock (space._lock)
            {
                bytes = Math.Min(bytes, _held);
                if (bytes == 0)
                {
                    return;
                }

                _held -= bytes;
                space._used -= bytes;
                long left = space._byAddress[address] - bytes;
                if (left == 0)
                {
                    space._byAddress.Remove(address);
                }
                else
                {
                    space._byAddress[address] = left;
                }
            }
        }

        /// <summary>The message has proved to be its partner's, or is gone: it counts no more.</summary>
        public void Dispose()
        {
            lock (space._lock)
            {
                Give(_held);
                _over = true;
            }
        }
    }

    private long Total => total;

    private long PerAddress => perAddress;
}

/// <summary>There is no room now for a message nothing has vouched for yet; the sender is to try again later.</summary>
internal sealed class NoRoomException(Exception cause) : Exception("No room for another unverified message.", cause);
