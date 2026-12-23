using RecursiveAI.OneFileTransfer.Stores;

namespace RecursiveAI.OneFileTransfer.Clients;

/// <summary>What a remote entry is.</summary>
public enum RemoteEntryKind
{
    /// <summary>A file.</summary>
    File,

    /// <summary>A directory.</summary>
    Directory,

    /// <summary>A symbolic link. What it points at is not known; recursive transfers skip it.</summary>
    Link,

    /// <summary>Anything else the server lists, such as a device or a socket. Recursive transfers skip it.</summary>
    Other,
}

/// <summary>A file or directory as a remote server reports it. Everything in it is what the server said and is untrusted.</summary>
/// <param name="Name">
/// The last name. Clients refuse a listing whose names are not single names (empty, holding a slash or a control character),
/// but a name can still be one that a storage target refuses, such as one with a colon.
/// </param>
/// <param name="Path">The directory that was asked about joined with the name; pass it back to the client.</param>
/// <param name="Kind">What it is.</param>
/// <param name="Length">Size in bytes, or null if the server did not say.</param>
/// <param name="LastModified">Modification time, or null if the server did not say.</param>
public sealed record RemoteEntry(string Name, string Path, RemoteEntryKind Kind, long? Length, DateTimeOffset? LastModified)
{
    /// <summary>
    /// The POSIX mode bits without the file type, where the protocol and server give them (SFTP); otherwise null.
    /// </summary>
    public int? Permissions { get; init; }

    /// <summary>True for a directory.</summary>
    public bool IsDirectory => Kind == RemoteEntryKind.Directory;
}

/// <summary>Progress of one file, reported after each block.</summary>
/// <param name="RemotePath">The remote file.</param>
/// <param name="BytesTransferred">How much of the file is at the destination, including what a resumed transfer already had.</param>
/// <param name="TotalBytes">The size of the file, or null if unknown.</param>
public readonly record struct TransferProgress(string RemotePath, long BytesTransferred, long? TotalBytes);

/// <summary>A completed file transfer.</summary>
/// <param name="RemotePath">The remote file.</param>
/// <param name="BytesTransferred">Bytes moved by this call.</param>
/// <param name="StartOffset">Where a resumed transfer continued; 0 for a whole transfer.</param>
public sealed record TransferResult(string RemotePath, long BytesTransferred, long StartOffset)
{
    /// <summary>The size of the file at the destination.</summary>
    public long Length => StartOffset + BytesTransferred;

    /// <summary>
    /// True when the result holds bytes that nothing showed to be right, so that the file may differ from the source: transfer
    /// without resuming to be sure. For an upload, a resume that found the server's file already as long as the source, sent
    /// nothing and did not compare the two. For an FTP or SFTP download, a resume that kept a partial copy without a record
    /// that the remote file still has the size and modification time it had when the copy was begun. False otherwise. Being
    /// false does not mean that every byte was compared: a shorter server file is resumed on trust, and so is a partial
    /// download whose recorded version still holds.
    /// </summary>
    public bool ContentNotCompared { get; init; }

    /// <summary>
    /// True when nothing confirmed that a download arrived whole: an FTP server that does not answer <c>SIZE</c> leaves only
    /// its reply, and a server can report a transfer complete over a data connection that was cut. The file is delivered all
    /// the same; check its length or a checksum by other means where that matters. False otherwise.
    /// </summary>
    public bool LengthNotConfirmed { get; init; }

    /// <summary>The committed entry, for a download into a storage target; otherwise null.</summary>
    public FileEntry? Stored { get; init; }
}

/// <summary>A completed directory transfer.</summary>
/// <param name="Files">Files transferred.</param>
/// <param name="Directories">Directories below the top one that were found and created at the destination.</param>
/// <param name="BytesTransferred">Bytes moved.</param>
/// <param name="Skipped">Links and special files that were left out.</param>
public sealed record DirectoryTransferResult(int Files, int Directories, long BytesTransferred, int Skipped);
