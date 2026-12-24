using RecursiveAI.OneFileTransfer.Limits;
using RecursiveAI.OneFileTransfer.Clients;

namespace RecursiveAI.OneFileTransfer.Sftp;

/// <summary>How an <see cref="SftpClient"/> behaves. Sizes are bytes.</summary>
public sealed record SftpClientSettings
{
    /// <summary>
    /// Whose directory the <see cref="Storage"/> overloads of the transfer methods use; null. The client is handed streams
    /// that are already logged in, so it cannot know the name by itself. Without it those overloads throw
    /// <see cref="InvalidOperationException"/>.
    /// </summary>
    public string? UserName { get; init; }

    /// <summary>Reads or writes in flight at once during a transfer; 32.</summary>
    public int MaxPendingRequests { get; init; } = 32;

    /// <summary>
    /// The data asked for or sent in one request; 64 KiB. Lowered to what the server says it takes, and to 32 KiB when it does
    /// not say. A transfer holds at most <see cref="MaxPendingRequests"/> blocks in memory.
    /// </summary>
    public int BlockBytes { get; init; } = 64 * 1024;

    /// <summary>The largest reply accepted; 1 MiB.</summary>
    public int MaxReplyBytes { get; init; } = 1024 * 1024;

    /// <summary>The most entries one listing, or one recursive transfer, may hold; 100 000.</summary>
    public int MaxListingEntries { get; init; } = 100_000;

    /// <summary>The largest directory listing in bytes; 32 MiB.</summary>
    public int MaxListingBytes { get; init; } = 32 * 1024 * 1024;

    /// <summary>
    /// When a resumed upload finds the server's file already as long as the source, the file is downloaded and compared if it is
    /// no larger than this; 1 MiB. A larger one is not downloaded, and the result has
    /// <see cref="TransferResult.ContentNotCompared"/> set. A resumed download with no record of the remote file's version
    /// follows the same limit: a partial copy no larger than this is fetched again, a longer one is carried on and reported
    /// as not compared. 0 neither downloads nor fetches again.
    /// </summary>
    public long MaxResumeCheckBytes { get; init; } = 1024 * 1024;

    /// <summary>The largest file a download may bring; 16 GiB.</summary>
    public long MaxFileBytes { get; init; } = 16L * 1024 * 1024 * 1024;

    /// <summary>The deepest a recursive transfer goes; 32 directories.</summary>
    public int MaxDirectoryDepth { get; init; } = 32;

    /// <summary>
    /// Keep what arrived of a broken download (in <c>&lt;file&gt;.partial</c>, or suspended in a store that can resume) for
    /// <c>ResumeDownloadAsync</c>, instead of discarding it. False by default; downloads made by <c>ResumeDownloadAsync</c>
    /// always keep it.
    /// </summary>
    public bool KeepPartialDownloads { get; init; }

    /// <summary>Told the progress of each file, on the thread doing the transfer.</summary>
    public IProgress<TransferProgress>? Progress { get; init; }

    /// <summary>
    /// How long the server may send nothing and take nothing while a request waits for it; 60 seconds. A transfer that moves,
    /// however slowly, is not cut: any byte from the server, and any request it takes, starts the time again. While a request
    /// that changes something waits (opening, writing, closing, renaming, removing, setting attributes, making or removing a
    /// directory, any extension), the server has ten times as long, 10 minutes by default: its storage may be slow at that, and
    /// the protocol has no way to ask whether it is still there. When the time runs out the client is unusable and
    /// every call in progress fails with a <see cref="TransferProtocolException"/>. Over SSH it also bounds opening the
    /// channel. <see cref="Timeout.InfiniteTimeSpan"/> waits without end.
    /// </summary>
    public TimeSpan ReplyTimeout { get; init => field = Durations.Wait(value); } = TimeSpan.FromSeconds(60);

    /// <summary>Leave the streams open when the client is disposed (false).</summary>
    public bool LeaveOpen { get; init; }
}

/// <summary>Room on the server's storage.</summary>
/// <param name="TotalBytes">The size of the file system or quota.</param>
/// <param name="FreeBytes">What this user can still use.</param>
public readonly record struct SftpSpace(long TotalBytes, long FreeBytes);
