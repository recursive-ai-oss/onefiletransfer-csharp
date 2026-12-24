namespace RecursiveAI.OneFileTransfer.Stores;

/// <summary>Whether an entry is a file or a directory.</summary>
public enum FileEntryKind
{
    /// <summary>A file.</summary>
    File,

    /// <summary>A directory, whether created explicitly or implied by the files under it.</summary>
    Directory,
}

/// <summary>A file or directory as a store or a session reports it.</summary>
/// <param name="Path">Where it is, relative to the root of whatever reported it.</param>
/// <param name="Kind">File or directory.</param>
/// <param name="Length">Size in bytes; 0 for a directory.</param>
/// <param name="LastModified">Null when the store does not know, as for a directory implied by its files.</param>
public sealed record FileEntry(VirtualPath Path, FileEntryKind Kind, long Length, DateTimeOffset? LastModified)
{
    /// <summary>An opaque tag that changes when the content changes, or null if the store has none.</summary>
    public string? ETag { get; init; }

    /// <summary>The stored media type, if the store keeps one.</summary>
    public string? ContentType { get; init; }

    /// <summary>User metadata, if the store keeps any.</summary>
    public IReadOnlyDictionary<string, string>? Metadata { get; init; }

    /// <summary>True for a directory.</summary>
    public bool IsDirectory => Kind == FileEntryKind.Directory;

    /// <summary>The last name of <see cref="Path"/>.</summary>
    public string Name => Path.Name;
}

/// <summary>A range of bytes to read.</summary>
/// <param name="Offset">The first byte, from 0.</param>
/// <param name="Length">How many bytes, or null for all that remain.</param>
public readonly record struct ByteRange(long Offset, long? Length = null)
{
    /// <summary>The whole file.</summary>
    public static ByteRange All => default;
}

/// <summary>How to list a directory.</summary>
public sealed record ListRequest
{
    /// <summary>Include everything below the directory, not only its direct children.</summary>
    public bool Recursive { get; init; }

    /// <summary>The token from the previous page, or null for the first.</summary>
    public string? ContinuationToken { get; init; }

    /// <summary>The most entries to return; 1000 by default. A page may hold fewer, even none, and still have a next page.</summary>
    public int PageSize { get; init; } = 1000;
}

/// <summary>One page of a listing.</summary>
/// <param name="Entries">The entries, ordered by the UTF-8 bytes of their paths, a directory's path counting with a trailing slash.</param>
/// <param name="ContinuationToken">Pass it back for the next page; null when this is the last.</param>
public sealed record ListPage(IReadOnlyList<FileEntry> Entries, string? ContinuationToken);

/// <summary>How to write a file.</summary>
public sealed record FileWriteOptions
{
    /// <summary>
    /// Replace an existing file (the default). When false, commit fails with <see cref="PathConflictException"/> if a file is there,
    /// checked atomically with the commit.
    /// </summary>
    public bool Overwrite { get; init; } = true;

    /// <summary>
    /// The content must be readable through <see cref="IFileUpload.OpenStagedAsync"/> before commit. A store that cannot read an
    /// unfinished upload writes to a temporary object and copies it into place on commit.
    /// </summary>
    public bool Inspectable { get; init; }

    /// <summary>The expected size, if known, so a store can choose its upload strategy. It is not enforced.</summary>
    public long? LengthHint { get; init; }

    /// <summary>The media type to keep with the file, if the store keeps one.</summary>
    public string? ContentType { get; init; }

    /// <summary>User metadata to keep with the file, if the store keeps any.</summary>
    public IReadOnlyDictionary<string, string>? Metadata { get; init; }

    // Whose upload this is, for sharing out upload buffers; null when no user is behind it.
    internal string? Owner { get; init; }
}

/// <summary>
/// A write in progress. Nothing is visible at the destination until <see cref="CommitAsync"/> succeeds. Disposing without
/// committing discards everything written. One caller at a time.
/// </summary>
public interface IFileUpload : IAsyncDisposable
{
    /// <summary>The number of bytes accepted so far.</summary>
    long Length { get; }

    /// <summary>Appends data. The store may buffer up to one part or block, never the whole file.</summary>
    ValueTask WriteAsync(ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default);

    /// <summary>
    /// Ends writing and opens the content for inspection. Only for uploads begun with <see cref="FileWriteOptions.Inspectable"/>.
    /// May be called more than once. The caller disposes the stream.
    /// </summary>
    ValueTask<Stream> OpenStagedAsync(CancellationToken cancellationToken = default);

    /// <summary>Publishes the file atomically and returns its entry.</summary>
    /// <exception cref="PathConflictException">A directory is in the way, or a file is and overwriting was not allowed.</exception>
    ValueTask<FileEntry> CommitAsync(CancellationToken cancellationToken = default);

    /// <summary>Discards the upload. Safe to call more than once.</summary>
    ValueTask AbortAsync(CancellationToken cancellationToken = default);
}

/// <summary>An upload that can be set aside and continued later.</summary>
public interface IResumableUpload : IFileUpload
{
    /// <summary>
    /// Keeps what was written for <see cref="IResumableFileStore.ResumeWriteAsync"/> by the same owner, replacing any upload
    /// that owner already has suspended for the same path, and ends this object. The store may round the kept length down to a
    /// part or block boundary.
    /// </summary>
    /// <param name="owner">Who the upload belongs to, for a session the user's name; compared exactly.</param>
    /// <param name="cancellationToken">Cancels the operation.</param>
    ValueTask SuspendAsync(string owner, CancellationToken cancellationToken = default);
}

/// <summary>
/// A storage target: a tree of files addressed by <see cref="VirtualPath"/> relative to the store's own root. Implement this for a
/// hierarchical backend, or derive from <see cref="ObjectFileStore"/> for one that only has flat keys.
/// </summary>
/// <remarks>
/// Paths arrive already normalised and checked. A store whose backend has links must still refuse, with
/// <see cref="PermissionDeniedException"/>, anything that would lead outside its root. Stores report failures as
/// <see cref="FileTransferException"/> types; a session turns anything else into <see cref="RemoteStorageException"/>.
/// Members are safe to call concurrently.
/// <para>
/// What a session passes as the token of a change differs from what reading gets. <see cref="CreateDirectoryAsync"/>,
/// <see cref="DeleteFileAsync"/>, <see cref="DeleteDirectoryAsync"/>, <see cref="SetLastModifiedAsync"/> and
/// <see cref="IFileUpload.CommitAsync"/> are not cancelled because a client went away or its sessions were ended: once
/// started they are waited for, so that what happened is known. <see cref="CopyFileAsync"/> and <see cref="MoveAsync"/> may
/// be cancelled then. All of them are cancelled when a server of this library is forced to stop (its graceful stop ran out,
/// or it was disposed). A store should honour that: one that does not is no longer waited for, and its change may still
/// happen afterwards, unannounced. A store should also bound its own calls in time, since nothing else ends one that hangs
/// while the server runs.
/// </para>
/// </remarks>
public interface IFileStore
{
    /// <summary>The entry at a path, or null if there is none. The root always exists.</summary>
    ValueTask<FileEntry?> StatAsync(VirtualPath path, CancellationToken cancellationToken = default);

    /// <summary>
    /// One page of a directory. A recursive listing returns every file, plus the directories the backend records. A continuation
    /// token stays valid when entries already returned are deleted.
    /// </summary>
    /// <exception cref="PathNotFoundException">There is no such directory.</exception>
    ValueTask<ListPage> ListAsync(VirtualPath directory, ListRequest request, CancellationToken cancellationToken = default);

    /// <summary>Opens part of a file. A range past the end gives the bytes that exist, possibly none.</summary>
    /// <exception cref="PathNotFoundException">There is no such file.</exception>
    ValueTask<Stream> OpenReadAsync(VirtualPath path, ByteRange range = default, CancellationToken cancellationToken = default);

    /// <summary>Starts writing a file, creating any missing parent directories on commit.</summary>
    /// <exception cref="PathConflictException">A directory is at the path, a file is where a parent should be, or overwriting was not allowed.</exception>
    ValueTask<IFileUpload> BeginWriteAsync(VirtualPath path, FileWriteOptions options, CancellationToken cancellationToken = default);

    /// <summary>Creates a directory, which then exists until deleted even while empty.</summary>
    /// <exception cref="PathConflictException">Something is already there, or a file is where a parent should be.</exception>
    ValueTask CreateDirectoryAsync(VirtualPath path, CancellationToken cancellationToken = default);

    /// <summary>Deletes a file.</summary>
    /// <exception cref="PathNotFoundException">There is no such file.</exception>
    ValueTask DeleteFileAsync(VirtualPath path, CancellationToken cancellationToken = default);

    /// <summary>Deletes an empty directory.</summary>
    /// <exception cref="PathNotFoundException">There is no such directory.</exception>
    /// <exception cref="PathConflictException">The directory is not empty, or is the root.</exception>
    ValueTask DeleteDirectoryAsync(VirtualPath path, CancellationToken cancellationToken = default);

    /// <summary>Copies one file, on the server side where the backend can.</summary>
    /// <exception cref="PathNotFoundException">There is no source file.</exception>
    /// <exception cref="PathConflictException">The destination is a directory, or a file and overwriting was not allowed.</exception>
    ValueTask CopyFileAsync(VirtualPath source, VirtualPath destination, bool overwrite, CancellationToken cancellationToken = default);

    /// <summary>
    /// Renames a file or a directory with its contents. Atomic where the backend can rename; otherwise a copy followed by a
    /// delete, which can leave both behind if it fails part way, but never neither. A directory is never merged into another.
    /// </summary>
    /// <exception cref="PathNotFoundException">There is no source.</exception>
    /// <exception cref="PathConflictException">The destination cannot be replaced, or lies inside the source.</exception>
    ValueTask MoveAsync(VirtualPath source, VirtualPath destination, bool overwrite, CancellationToken cancellationToken = default);

    /// <summary>
    /// Whether <see cref="SetLastModifiedAsync"/> works on this store; false by default. A store that overrides that method
    /// returns true, so that protocols can offer it to clients.
    /// </summary>
    bool CanSetLastModified => false;

    /// <summary>Sets a file's modification time, if the backend allows it.</summary>
    /// <exception cref="OperationNotSupportedException">The store cannot set times. This is the default.</exception>
    ValueTask SetLastModifiedAsync(VirtualPath path, DateTimeOffset lastModified, CancellationToken cancellationToken = default) =>
        throw new OperationNotSupportedException("This storage target cannot set modification times.");
}

/// <summary>
/// A store that keeps interrupted uploads. At most one is kept for each path and owner, and an owner never sees, continues or
/// drops another's: a store that keeps uploads across a restart keeps their owners with them. Its uploads from
/// <see cref="IFileStore.BeginWriteAsync"/> implement <see cref="IResumableUpload"/>.
/// </summary>
public interface IResumableFileStore : IFileStore
{
    /// <summary>
    /// True when a suspended upload lasts as long as the files do. When false (the default), one can be lost, by a restart for
    /// instance, while the file it was going to replace stays; a server then cannot tell a client resuming it from one that
    /// means that file, and refuses positions it cannot account for.
    /// </summary>
    bool KeepsSuspendedUploads => false;

    /// <summary>
    /// Asked of a store that <see cref="KeepsSuspendedUploads"/>: whether an upload over the file at a path has been lost all
    /// the same, to a process that was killed or an upload that expired, since the file was written. A server then refuses to
    /// add to the file. False by default.
    /// </summary>
    ValueTask<bool> HasLostUploadAsync(VirtualPath path, CancellationToken cancellationToken = default) => new(false);

    /// <summary>
    /// Told that an interrupted upload over a path is being dropped although its sender may resume it, so that
    /// <see cref="HasLostUploadAsync"/> says so. Does nothing by default.
    /// </summary>
    ValueTask RecordLostUploadAsync(VirtualPath path, CancellationToken cancellationToken = default) => default;

    /// <summary>The length of the upload an owner has suspended for a path, or null if there is none.</summary>
    ValueTask<long?> GetSuspendedLengthAsync(VirtualPath path, string owner, CancellationToken cancellationToken = default);

    /// <summary>
    /// Continues the upload an owner has suspended for a path, with the options it began with, or returns null. Its
    /// <see cref="IFileUpload.Length"/> says where to carry on. The store hands it out only once.
    /// </summary>
    ValueTask<IResumableUpload?> ResumeWriteAsync(VirtualPath path, string owner, CancellationToken cancellationToken = default);

    /// <summary>Drops the upload an owner has suspended for a path, if any.</summary>
    ValueTask DiscardSuspendedAsync(VirtualPath path, string owner, CancellationToken cancellationToken = default);
}

/// <summary>One uploaded part.</summary>
/// <param name="Number">The part number, from 1.</param>
/// <param name="Length">Size in bytes.</param>
/// <param name="ETag">The store's tag for this content, which completion must quote.</param>
public readonly record struct UploadPart(int Number, long Length, string ETag);

/// <summary>
/// A store that takes a file as numbered parts, in any order and in parallel, over several requests. Every member checks that the
/// upload id belongs to the path given, and throws <see cref="PathNotFoundException"/> if not.
/// </summary>
public interface IMultipartFileStore : IFileStore
{
    /// <summary>Starts a multipart upload and returns its unguessable id.</summary>
    ValueTask<string> CreateMultipartUploadAsync(VirtualPath path, FileWriteOptions options, CancellationToken cancellationToken = default);

    /// <summary>Uploads or replaces one part, reading <paramref name="content"/> to its end.</summary>
    ValueTask<UploadPart> UploadPartAsync(VirtualPath path, string uploadId, int partNumber, Stream content, CancellationToken cancellationToken = default);

    /// <summary>The parts received, by ascending number.</summary>
    ValueTask<IReadOnlyList<UploadPart>> ListPartsAsync(VirtualPath path, string uploadId, CancellationToken cancellationToken = default);

    /// <summary>
    /// Joins the listed parts into a staged upload that accepts no more writes. Committing publishes the file and ends the
    /// multipart upload; aborting the returned object leaves the parts in place.
    /// </summary>
    /// <exception cref="TransferProtocolException">The list is empty, not ascending, or names a part or tag that does not match.</exception>
    ValueTask<IFileUpload> AssembleAsync(VirtualPath path, string uploadId, IReadOnlyList<UploadPart> parts, CancellationToken cancellationToken = default);

    /// <summary>Discards a multipart upload and its parts.</summary>
    ValueTask AbortMultipartUploadAsync(VirtualPath path, string uploadId, CancellationToken cancellationToken = default);
}
