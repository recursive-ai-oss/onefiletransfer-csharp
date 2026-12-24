using System.Net;
using System.Net.Http;
using RecursiveAI.OneFileTransfer.Limits;
using RecursiveAI.OneFileTransfer.Sessions;
using RecursiveAI.OneFileTransfer.Tls;

namespace RecursiveAI.OneFileTransfer.As2;

/// <summary>What an <see cref="As2Handler"/> or an <see cref="As2Server"/> is made of.</summary>
public sealed record As2ServerSettings
{
    /// <summary>
    /// Maps partners to users and applies limits, events and audit. Its <see cref="Limits.TransferLimits.MaxFileBytes"/> also
    /// bounds a message and what it may decompress to, where that is lower than <see cref="As2Settings.Limits"/>.
    /// </summary>
    public required TransferHost Host { get; init; }

    /// <summary>Our name and keys.</summary>
    public required As2Identity Identity { get; init; }

    /// <summary>The partners, each under its own AS2 name. Nobody else is heard.</summary>
    public required IReadOnlyList<As2Partner> Partners { get; init; }

    /// <summary>Where <see cref="As2Server"/> listens; port 0 picks a free port. A handler mapped elsewhere ignores it.</summary>
    public IPEndPoint? EndPoint { get; init; }

    /// <summary>
    /// TLS for <see cref="As2Server"/>, or null (the default) for plain HTTP. Signatures and encryption protect the message
    /// either way; TLS also hides the headers and names. The server does not dispose it.
    /// </summary>
    public TlsSettings? Tls { get; init; }

    /// <summary>The directory, below the user's root, that received files go to; the root by default. It is created as needed.</summary>
    public string InboundDirectory { get; init; } = string.Empty;

    /// <summary>
    /// Whether a received file replaces one of the same name. False, the default, stores it as <c>name (2).ext</c> and so on,
    /// so that a partner who reuses a name loses nothing. Files of one message never replace each other.
    /// </summary>
    public bool OverwriteExisting { get; init; }

    /// <summary>
    /// Received messages and sent messages waiting for receipts. The default is in memory and forgotten on a restart; an
    /// <see cref="As2FileStore"/> keeps them on disk. The server does not dispose it.
    /// </summary>
    public IAs2Store Store { get; init; } = new As2MemoryStore();

    /// <summary>Message limits, temporary storage and clock.</summary>
    public As2Settings Processing { get; init; } = new();

    /// <summary>
    /// Told of each delayed receipt that answers a message we sent, delivered or not; look at
    /// <see cref="MessageDispositionNotification.IsDelivered"/>. It is told once. If it throws, the message stays waiting and the
    /// partner is asked to post the receipt again.
    /// </summary>
    public Func<As2ReceiptEvent, CancellationToken, ValueTask>? OnReceipt { get; init; }

    /// <summary>Told of failures that are not the partner's doing, such as a receipt that could not be delivered.</summary>
    public Action<Exception>? OnError { get; init; }

    /// <summary>
    /// How delayed receipts are posted, for another proxy or trust setup. Null, the default, validates certificates against the
    /// system's roots. A handler given here must not follow redirects, which would leave the URLs the profile allows. It stays
    /// the caller's to dispose.
    /// </summary>
    public HttpMessageHandler? ReceiptDeliveryHandler { get; init; }

    /// <summary>How often a delayed receipt is posted before giving up; 3. The partner sending its message again gets it again.</summary>
    public int ReceiptDeliveryAttempts { get; init; } = 3;

    /// <summary>The wait before the second attempt, doubling after that; 2 seconds.</summary>
    public TimeSpan ReceiptRetryDelay { get; init => field = Durations.Wait(value); } = TimeSpan.FromSeconds(2);

    /// <summary>The time one attempt may take; 1 minute.</summary>
    public TimeSpan ReceiptDeliveryTimeout { get; init => field = Durations.Wait(value); } = TimeSpan.FromMinutes(1);

    /// <summary>
    /// The most delayed receipts being posted in the background; 64. Past that a request waits for its own to be delivered.
    /// </summary>
    public int MaxPendingReceipts { get; init; } = 64;
}

/// <summary>A delayed receipt that answered a waiting message.</summary>
/// <param name="Partner">Who it is from.</param>
/// <param name="Sent">The message it answers.</param>
/// <param name="Receipt">The checked receipt.</param>
public sealed record As2ReceiptEvent(As2Partner Partner, As2SentMessage Sent, MessageDispositionNotification Receipt);
