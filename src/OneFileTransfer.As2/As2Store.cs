namespace RecursiveAI.OneFileTransfer.As2;

/// <summary>The receipt that answered a message, kept so that the same message sent again gets the same answer.</summary>
/// <param name="Headers">The HTTP headers it was sent with, without Content-Length.</param>
/// <param name="Body">The HTTP body.</param>
public sealed record As2StoredReceipt(As2Headers Headers, ReadOnlyMemory<byte> Body);

/// <summary>
/// What AS2 has to remember between requests: the messages already received, so that one sent again is not stored twice, and
/// the messages sent that still wait for a delayed receipt. <see cref="As2MemoryStore"/> forgets both on a restart and
/// <see cref="As2FileStore"/> keeps both on disk; implement this over a database to share them between machines.
/// </summary>
/// <remarks>
/// A server and the clients sending on its behalf must share one store, or delayed receipts find nothing to match. Message IDs
/// are passed without their angle brackets, partner names exactly as in the profile, and both are compared ordinally.
/// Implementations must be safe for concurrent use.
/// </remarks>
public interface IAs2Store
{
    /// <summary>The receipt given for a message received before, or null when it is new.</summary>
    /// <param name="partnerName">The sender.</param>
    /// <param name="messageId">Its Message-ID.</param>
    /// <param name="cancellationToken">Cancels the lookup.</param>
    ValueTask<As2StoredReceipt?> FindReceivedAsync(string partnerName, string messageId, CancellationToken cancellationToken);

    /// <summary>
    /// Whether files have been stored from this partner for a message whose signature covered the same bytes, whatever its
    /// Message-ID was.
    /// </summary>
    /// <param name="partnerName">The sender.</param>
    /// <param name="signatureDigest">One of <see cref="As2IncomingMessage.SignatureDigests"/>, compared ordinally.</param>
    /// <param name="cancellationToken">Cancels the lookup.</param>
    ValueTask<bool> HasReceivedSignedAsync(string partnerName, string signatureDigest, CancellationToken cancellationToken);

    /// <summary>
    /// Records a message whose files have been stored, with the receipt that answers it. Keep the Message-ID and the digests
    /// together: written in one step, and dropped together when the record expires.
    /// </summary>
    /// <param name="partnerName">The sender.</param>
    /// <param name="messageId">Its Message-ID.</param>
    /// <param name="receipt">The receipt.</param>
    /// <param name="signatureDigests">What its signature covered; empty for an unsigned message.</param>
    /// <param name="cancellationToken">Cancels the write.</param>
    ValueTask AddReceivedAsync(
        string partnerName,
        string messageId,
        As2StoredReceipt receipt,
        IReadOnlyList<string> signatureDigests,
        CancellationToken cancellationToken);

    /// <summary>Records a message about to be sent, replacing any record of the same ID.</summary>
    /// <param name="partnerName">The receiver.</param>
    /// <param name="messageId">Its Message-ID.</param>
    /// <param name="sent">What checking the receipt needs.</param>
    /// <param name="cancellationToken">Cancels the write.</param>
    ValueTask AddSentAsync(string partnerName, string messageId, As2SentMessage sent, CancellationToken cancellationToken);

    /// <summary>The record of a sent message still waiting for its receipt, or null.</summary>
    /// <param name="partnerName">The receiver.</param>
    /// <param name="messageId">Its Message-ID.</param>
    /// <param name="cancellationToken">Cancels the lookup.</param>
    ValueTask<As2SentMessage?> FindSentAsync(string partnerName, string messageId, CancellationToken cancellationToken);

    /// <summary>
    /// Removes the record of a sent message and says whether this call removed it. It must be atomic: that is what stops a
    /// receipt from counting twice.
    /// </summary>
    /// <param name="partnerName">The receiver.</param>
    /// <param name="messageId">Its Message-ID.</param>
    /// <param name="cancellationToken">Cancels the removal.</param>
    ValueTask<bool> RemoveSentAsync(string partnerName, string messageId, CancellationToken cancellationToken);
}

/// <summary>
/// The default <see cref="IAs2Store"/>: in memory (<see cref="As2FileStore"/> is the one that survives a restart), holding the latest entries of each kind. A restart forgets them, so a
/// message sent again afterwards, a copy of a signed one included, is stored a second time, and a delayed receipt for a message sent before it matches nothing.
/// </summary>
public sealed class As2MemoryStore : IAs2Store
{
    // Guards the received records and their index together.
    private readonly Lock _receivedLock = new();
    private readonly Bounded<Received> _received;

    // How many records hold each signature digest, per partner.
    private readonly Dictionary<(string, string), int> _signed = [];
    private readonly Bounded<As2SentMessage> _sent;

    /// <summary>Creates a store.</summary>
    /// <param name="maxReceived">The most received messages remembered; the oldest goes first. 10,000 by default.</param>
    /// <param name="maxSent">The most sent messages kept waiting for a receipt; the oldest goes first. 10,000 by default.</param>
    public As2MemoryStore(int maxReceived = 10_000, int maxSent = 10_000)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxReceived);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxSent);
        _received = new(maxReceived, (key, record) =>
        {
            foreach (string digest in record.SignatureDigests)
            {
                (string, string) signed = (key.Item1, digest);
                if (--_signed[signed] == 0)
                {
                    _signed.Remove(signed);
                }
            }
        });
        _sent = new(maxSent);
    }

    /// <inheritdoc/>
    public ValueTask<As2StoredReceipt?> FindReceivedAsync(string partnerName, string messageId, CancellationToken cancellationToken)
    {
        lock (_receivedLock)
        {
            return new(_received.Find((partnerName, messageId))?.Receipt);
        }
    }

    /// <inheritdoc/>
    public ValueTask<bool> HasReceivedSignedAsync(string partnerName, string signatureDigest, CancellationToken cancellationToken)
    {
        lock (_receivedLock)
        {
            return new(_signed.ContainsKey((partnerName, signatureDigest)));
        }
    }

    /// <inheritdoc/>
    public ValueTask AddReceivedAsync(
        string partnerName,
        string messageId,
        As2StoredReceipt receipt,
        IReadOnlyList<string> signatureDigests,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(signatureDigests);
        var record = new Received(receipt, [.. signatureDigests]);
        lock (_receivedLock)
        {
            foreach (string digest in record.SignatureDigests)
            {
                _signed[(partnerName, digest)] = _signed.GetValueOrDefault((partnerName, digest)) + 1;
            }

            _received.Add((partnerName, messageId), record);
        }

        return default;
    }

    /// <inheritdoc/>
    public ValueTask AddSentAsync(string partnerName, string messageId, As2SentMessage sent, CancellationToken cancellationToken)
    {
        _sent.Add((partnerName, messageId), sent);
        return default;
    }

    /// <inheritdoc/>
    public ValueTask<As2SentMessage?> FindSentAsync(string partnerName, string messageId, CancellationToken cancellationToken) =>
        new(_sent.Find((partnerName, messageId)));

    /// <inheritdoc/>
    public ValueTask<bool> RemoveSentAsync(string partnerName, string messageId, CancellationToken cancellationToken) =>
        new(_sent.Remove((partnerName, messageId)));

    private sealed record Received(As2StoredReceipt Receipt, string[] SignatureDigests);

    // Oldest out first.
    private sealed class Bounded<T>(int capacity, Action<(string, string), T>? removed = null)
        where T : class
    {
        private readonly Lock _lock = new();
        private readonly Dictionary<(string, string), LinkedListNode<((string, string) Key, T Value)>> _entries = [];
        private readonly LinkedList<((string, string) Key, T Value)> _order = new();

        public T? Find((string, string) key)
        {
            lock (_lock)
            {
                return _entries.TryGetValue(key, out var node) ? node.Value.Value : null;
            }
        }

        public void Add((string, string) key, T value)
        {
            lock (_lock)
            {
                Remove(key);
                _entries[key] = _order.AddLast((key, value));
                if (_entries.Count > capacity)
                {
                    Remove(_order.First!.Value.Key);
                }
            }
        }

        public bool Remove((string, string) key)
        {
            lock (_lock)
            {
                if (!_entries.Remove(key, out var node))
                {
                    return false;
                }

                _order.Remove(node);
                removed?.Invoke(key, node.Value.Value);
                return true;
            }
        }
    }
}
