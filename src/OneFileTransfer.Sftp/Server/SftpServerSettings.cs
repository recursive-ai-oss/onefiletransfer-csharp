using RecursiveAI.OneFileTransfer.Limits;

namespace RecursiveAI.OneFileTransfer.Sftp;

/// <summary>
/// How an SFTP channel is served, and with OneSsh how an SFTP server listens. Sizes are bytes. File sizes, quotas, listing sizes and open transfers are limited by the
/// session's <see cref="Limits.TransferLimits"/>.
/// </summary>
public sealed partial record SftpServerSettings
{
    /// <summary>The highest protocol version to agree to, 3 to 6; 6. A client that asks for less gets what it asks for.</summary>
    public int MaxVersion { get; init; } = 6;

    /// <summary>The most data one read returns or one write may carry; 256 KiB. At least 32 KiB.</summary>
    public int MaxDataBytes { get; init; } = 256 * 1024;

    /// <summary>File and directory handles open at once; 64.</summary>
    public int MaxOpenHandles { get; init; } = 64;

    /// <summary>
    /// Requests being worked on or waiting; 64. No more are read until one finishes, so a channel holds at most this many
    /// packets of a little over <see cref="MaxDataBytes"/> each.
    /// </summary>
    public int MaxPendingRequests { get; init; } = 64;

    /// <summary>
    /// The memory of requests being worked on or waiting on one channel, counting what reads ask to be sent back; 4 MiB. No
    /// more are read while it is full, so a channel goes over it by one packet at most.
    /// </summary>
    public int MaxPendingBytes { get; init; } = 4 * 1024 * 1024;

    /// <summary>
    /// How far past the next expected byte a write may reach and still be held until the gap before it is filled; 8 MiB.
    /// Storage targets take a file from start to end, so a write further ahead fails the upload.
    /// </summary>
    public int ReorderWindowBytes { get; init; } = 8 * 1024 * 1024;

    /// <summary>The most out-of-order data held by all the handles of one channel together; 16 MiB.</summary>
    public int MaxReorderBytes { get; init; } = 16 * 1024 * 1024;

    /// <summary>
    /// Keep an upload that was cut off, on storage targets that can (true). A client then sees its length when it asks for the
    /// file's attributes, and can resume it; the file is not listed or readable until it is complete. When false a cut-off
    /// upload is discarded.
    /// <para>
    /// Where the storage target can lose a kept upload (S3, Azure Blob, GCS and custom targets), and when this is false, a
    /// client that appends to a file, or writes from a position inside it, is refused: it cannot be told apart from one resuming
    /// a lost upload, whose data would be joined to the older file.
    /// </para>
    /// </summary>
    public bool ResumeInterruptedUploads { get; init; } = true;

    /// <summary>
    /// The channel is closed when nothing is asked of it for this long, or a reply cannot be sent for this long; 5 minutes.
    /// <see cref="Timeout.InfiniteTimeSpan"/> turns this off.
    /// </summary>
    public TimeSpan IdleTimeout { get; init => field = Durations.Wait(value); } = TimeSpan.FromMinutes(5);

    internal int MaxPacketBytes => MaxDataBytes + 1024;

    internal void Validate()
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(MaxVersion, 3);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(MaxVersion, 6);
        ArgumentOutOfRangeException.ThrowIfLessThan(MaxDataBytes, 32 * 1024);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(MaxDataBytes, 16 * 1024 * 1024);
        ArgumentOutOfRangeException.ThrowIfLessThan(MaxOpenHandles, 1);
        ArgumentOutOfRangeException.ThrowIfLessThan(MaxPendingRequests, 1);
        ArgumentOutOfRangeException.ThrowIfLessThan(MaxPendingBytes, 1);
        ArgumentOutOfRangeException.ThrowIfNegative(ReorderWindowBytes);
        ArgumentOutOfRangeException.ThrowIfNegative(MaxReorderBytes);
        if (IdleTimeout != Timeout.InfiniteTimeSpan)
        {
            ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(IdleTimeout, TimeSpan.Zero);
        }
    }
}
