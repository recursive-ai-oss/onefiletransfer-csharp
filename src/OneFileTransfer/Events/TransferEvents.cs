using RecursiveAI.OneFileTransfer.Stores;

namespace RecursiveAI.OneFileTransfer.Events;

/// <summary>
/// The application's hooks. Notifications are awaited after the action has happened and before the peer gets its reply; an
/// exception from one does not undo or fail the action, and goes to <see cref="OnHandlerError"/> and the audit sink. When
/// <see cref="OnHandlerError"/> is null its type and stack trace are written to standard error.
/// </summary>
public sealed class TransferEvents
{
    /// <summary>
    /// Runs when an upload has arrived completely and before it becomes visible. Return false, or throw
    /// <see cref="UploadRejectedException"/>, to discard it. Any other exception discards it too. Renames and copies of files
    /// already stored do not run it, except a rename that takes a file from a temporary name
    /// (<see cref="Sessions.TransferHostSettings.TemporaryUploadSuffixes"/>): then a refusal refuses the rename.
    /// </summary>
    public Func<PreCommitEvent, CancellationToken, ValueTask<bool>>? PreCommit { get; init; }

    /// <summary>
    /// A complete upload was committed. Raised once per upload, and never for one that was aborted or rejected. For a file
    /// uploaded under a temporary name it is raised when the file is renamed to its own.
    /// </summary>
    public Func<UploadEvent, CancellationToken, ValueTask>? OnUpload { get; init; }

    /// <summary>The protocol reported a download as complete.</summary>
    public Func<DownloadEvent, CancellationToken, ValueTask>? OnDownload { get; init; }

    /// <summary>A file or directory was deleted. A recursive delete raises one event, for the directory.</summary>
    public Func<DeleteEvent, CancellationToken, ValueTask>? OnDelete { get; init; }

    /// <summary>
    /// A file or directory was renamed. One event, however the store did it. A rename that takes a file from a temporary name
    /// raises <see cref="OnUpload"/> instead.
    /// </summary>
    public Func<RenameEvent, CancellationToken, ValueTask>? OnRename { get; init; }

    /// <summary>A user logged in. Not raised per request by HTTP protocols.</summary>
    public Func<LoginEvent, CancellationToken, ValueTask>? OnLogin { get; init; }

    /// <summary>
    /// Receives exceptions thrown by the notification handlers, the pre-commit hook, the authenticator and the audit sink.
    /// When null (the default) each one's type and stack trace, without its message, is written to standard error. Give a
    /// handler that does nothing to silence that. The exception's message is whatever its thrower put there, so take care
    /// where it is logged.
    /// </summary>
    public Action<Exception>? OnHandlerError { get; init; }
}

/// <summary>Who did something, and over what connection.</summary>
public abstract class TransferEvent
{
    private protected TransferEvent(User user, TransferConnection connection)
    {
        User = user;
        Connection = connection;
    }

    /// <summary>The user.</summary>
    public User User { get; }

    /// <summary>The connection.</summary>
    public TransferConnection Connection { get; }
}

/// <summary>An upload awaiting the application's approval.</summary>
public sealed class PreCommitEvent : TransferEvent
{
    private readonly Func<CancellationToken, ValueTask<Stream>> _open;

    internal PreCommitEvent(User user, TransferConnection connection, VirtualPath path, long length, Func<CancellationToken, ValueTask<Stream>> open)
        : base(user, connection)
    {
        Path = path;
        Length = length;
        _open = open;
    }

    /// <summary>
    /// Where the file is going, relative to the user's root: for one uploaded under a temporary name, the name without the
    /// ending.
    /// </summary>
    public VirtualPath Path { get; }

    /// <summary>Its size.</summary>
    public long Length { get; }

    /// <summary>Opens the uploaded content. Dispose the stream before returning.</summary>
    public ValueTask<Stream> OpenReadAsync(CancellationToken cancellationToken = default) => _open(cancellationToken);
}

/// <summary>A committed upload.</summary>
public sealed class UploadEvent : TransferEvent
{
    internal UploadEvent(User user, TransferConnection connection, FileEntry entry)
        : base(user, connection) => Entry = entry;

    /// <summary>The file, with its path relative to the user's root.</summary>
    public FileEntry Entry { get; }

    /// <summary>The path relative to the user's root.</summary>
    public VirtualPath Path => Entry.Path;

    /// <summary>
    /// Opens the stored file. It is read from the store at the time of the call, so a later upload to the same path is what you
    /// get.
    /// </summary>
    public ValueTask<Stream> OpenReadAsync(CancellationToken cancellationToken = default) =>
        User.Store.OpenReadAsync(User.Root.Combine(Path), ByteRange.All, cancellationToken);
}

/// <summary>
/// A completed download: one for each response the protocol reports as delivered. A client that fetches a file in ranges, or
/// resumes, raises one for each, and <see cref="IsWholeFile"/> tells them from a download of the whole file.
/// </summary>
public sealed class DownloadEvent : TransferEvent
{
    internal DownloadEvent(User user, TransferConnection connection, FileEntry entry, long bytes, ByteRange range, bool isWholeFile)
        : base(user, connection)
    {
        Entry = entry;
        BytesRead = bytes;
        Range = range;
        IsWholeFile = isWholeFile;
    }

    /// <summary>The file, with its path relative to the user's root.</summary>
    public FileEntry Entry { get; }

    /// <summary>
    /// The bytes read from the store for the peer, which for a ranged download is less than the file, and which counts a part
    /// read twice both times.
    /// </summary>
    public long BytesRead { get; }

    /// <summary>
    /// The part of the file that was read for the peer, from the first byte to the last, with <see cref="ByteRange.Length"/>
    /// always set. An SFTP client reads at any offset, so there may be gaps inside it. When nothing was read the length is 0.
    /// </summary>
    public ByteRange Range { get; }

    /// <summary>
    /// True when every byte of the file, as long as <see cref="Entry"/> says it is, was read for the peer. False for a range,
    /// for a resumed download, and for a download read in so many scattered pieces (over 4096) that they were not all kept track
    /// of. It says nothing about what the peer did with the bytes.
    /// </summary>
    public bool IsWholeFile { get; }
}

/// <summary>A deletion.</summary>
public sealed class DeleteEvent : TransferEvent
{
    internal DeleteEvent(User user, TransferConnection connection, VirtualPath path, bool isDirectory)
        : base(user, connection)
    {
        Path = path;
        IsDirectory = isDirectory;
    }

    /// <summary>What was deleted.</summary>
    public VirtualPath Path { get; }

    /// <summary>True for a directory.</summary>
    public bool IsDirectory { get; }
}

/// <summary>A rename or move.</summary>
public sealed class RenameEvent : TransferEvent
{
    internal RenameEvent(User user, TransferConnection connection, VirtualPath path, VirtualPath newPath, bool isDirectory)
        : base(user, connection)
    {
        Path = path;
        NewPath = newPath;
        IsDirectory = isDirectory;
    }

    /// <summary>The old path.</summary>
    public VirtualPath Path { get; }

    /// <summary>The new path.</summary>
    public VirtualPath NewPath { get; }

    /// <summary>True for a directory.</summary>
    public bool IsDirectory { get; }
}

/// <summary>A login.</summary>
public sealed class LoginEvent : TransferEvent
{
    internal LoginEvent(User user, TransferConnection connection)
        : base(user, connection)
    {
    }
}
