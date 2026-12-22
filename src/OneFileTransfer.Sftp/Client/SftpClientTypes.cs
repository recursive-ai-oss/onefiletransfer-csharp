namespace RecursiveAI.OneFileTransfer.Sftp;

/// <summary>How an <see cref="SftpClient"/> behaves. Sizes are bytes.</summary>
public sealed record SftpClientSettings
{
    /// <summary>Reads or writes in flight at once during a transfer; 32.</summary>
    public int MaxPendingRequests { get; init; } = 32;

    /// <summary>
    /// The data asked for or sent in one request; 64 KiB. Lowered to what the server says it takes, and to 32 KiB when it does
    /// not say. A transfer holds at most <see cref="MaxPendingRequests"/> blocks in memory.
    /// </summary>
    public int BlockBytes { get; init; } = 64 * 1024;

    /// <summary>The largest reply accepted; 1 MiB.</summary>
    public int MaxReplyBytes { get; init; } = 1024 * 1024;

    /// <summary>The most entries one listing may return; 100 000.</summary>
    public int MaxListEntries { get; init; } = 100_000;

    /// <summary>Leave the streams open when the client is disposed (false).</summary>
    public bool LeaveOpen { get; init; }
}

/// <summary>A file or directory as a server reports it. Everything in it is what the server said and is untrusted.</summary>
/// <param name="Name">The last name. Listings with names that are not single names are refused.</param>
/// <param name="Path">The path that was asked about, joined with the name for a listing; pass it back to the client.</param>
/// <param name="Kind">What it is.</param>
/// <param name="Length">Size in bytes, or null if the server did not say.</param>
/// <param name="LastModified">Modification time, or null if the server did not say.</param>
public sealed record SftpEntry(string Name, string Path, SftpEntryKind Kind, long? Length, DateTimeOffset? LastModified)
{
    /// <summary>The POSIX mode bits without the file type, or null if the server did not say.</summary>
    public int? Permissions { get; init; }

    /// <summary>True for a directory.</summary>
    public bool IsDirectory => Kind == SftpEntryKind.Directory;
}

/// <summary>What a remote entry is.</summary>
public enum SftpEntryKind
{
    /// <summary>A file.</summary>
    File,

    /// <summary>A directory.</summary>
    Directory,

    /// <summary>A symbolic link. Recursive transfers skip it.</summary>
    Link,

    /// <summary>Anything else, such as a device or a socket. Recursive transfers skip it.</summary>
    Other,
}

/// <summary>Room on the server's storage.</summary>
/// <param name="TotalBytes">The size of the file system or quota.</param>
/// <param name="FreeBytes">What this user can still use.</param>
public readonly record struct SftpSpace(long TotalBytes, long FreeBytes);

/// <summary>A completed directory transfer.</summary>
/// <param name="Files">Files transferred.</param>
/// <param name="Directories">Directories below the top one.</param>
/// <param name="BytesTransferred">Bytes moved.</param>
/// <param name="Skipped">Links and special files that were left out.</param>
public readonly record struct SftpDirectoryResult(int Files, int Directories, long BytesTransferred, int Skipped);
