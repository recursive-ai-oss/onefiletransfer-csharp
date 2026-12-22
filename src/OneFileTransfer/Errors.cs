namespace RecursiveAI.OneFileTransfer;

/// <summary>The class of a <see cref="FileTransferException"/>. Protocol front ends turn it into their own reply codes.</summary>
public enum FailureKind
{
    /// <summary>The peer could not be authenticated, or is backing off after failed attempts.</summary>
    Authentication,

    /// <summary>The user may not do this, or the path is not allowed.</summary>
    Permission,

    /// <summary>A storage quota or store capacity would be exceeded.</summary>
    Quota,

    /// <summary>The file or directory does not exist.</summary>
    NotFound,

    /// <summary>The target exists, is of the wrong kind, or a directory is not empty.</summary>
    Conflict,

    /// <summary>The peer broke the protocol, sent malformed data, or a transfer was cut short.</summary>
    Protocol,

    /// <summary>The storage behind a target failed.</summary>
    RemoteStorage,

    /// <summary>A configured limit (size, connections, sessions, listing) would be exceeded.</summary>
    Limit,

    /// <summary>The pre-commit hook refused an upload.</summary>
    Rejected,

    /// <summary>The storage target or protocol does not support the operation.</summary>
    NotSupported,
}

/// <summary>
/// Base class of every failure the library reports. Messages are safe to log: they never carry passwords, keys or signatures.
/// A message may name a path, so decide per protocol whether to send it to a peer.
/// </summary>
public abstract class FileTransferException : Exception
{
    private protected FileTransferException(FailureKind kind, string message, Exception? innerException)
        : base(message, innerException) => Kind = kind;

    /// <summary>The class of the failure.</summary>
    public FailureKind Kind { get; }

    /// <summary>
    /// The numeric protocol reply code, where one exists: set by clients from the server's reply, and by application code (for
    /// example a pre-commit hook) that wants a particular code sent. Null lets the protocol choose from <see cref="Kind"/>.
    /// </summary>
    public int? ReplyCode { get; init; }

    /// <summary>The textual protocol error code, for protocols that have one (such as S3's <c>NoSuchKey</c>). Null when unset.</summary>
    public string? ErrorCode { get; init; }
}

/// <summary>Authentication failed, or further attempts are refused for a while.</summary>
public sealed class AuthenticationFailedException(string message = "Authentication failed.", Exception? innerException = null)
    : FileTransferException(FailureKind.Authentication, message, innerException)
{
    /// <summary>Set when the attempt was refused without being checked because of earlier failures: how long to wait.</summary>
    public TimeSpan? RetryAfter { get; init; }
}

/// <summary>The user lacks a permission, or a path is not allowed (for example one that climbs out of the user's root).</summary>
public sealed class PermissionDeniedException(string message = "Permission denied.", Exception? innerException = null)
    : FileTransferException(FailureKind.Permission, message, innerException);

/// <summary>A quota or a store's capacity would be exceeded.</summary>
public sealed class QuotaExceededException(string message = "The storage quota would be exceeded.", Exception? innerException = null)
    : FileTransferException(FailureKind.Quota, message, innerException);

/// <summary>The file or directory does not exist.</summary>
public sealed class PathNotFoundException(string message = "No such file or directory.", Exception? innerException = null)
    : FileTransferException(FailureKind.NotFound, message, innerException);

/// <summary>The target already exists, has the wrong kind, or is a directory that is not empty.</summary>
public sealed class PathConflictException(string message = "The target conflicts with an existing file or directory.", Exception? innerException = null)
    : FileTransferException(FailureKind.Conflict, message, innerException);

/// <summary>Malformed input from a peer, or a transfer that did not arrive completely.</summary>
public sealed class TransferProtocolException(string message, Exception? innerException = null)
    : FileTransferException(FailureKind.Protocol, message, innerException);

/// <summary>A storage target failed. The cause, if any, is the inner exception; do not send it to peers.</summary>
public sealed class RemoteStorageException(string message = "The storage operation failed.", Exception? innerException = null)
    : FileTransferException(FailureKind.RemoteStorage, message, innerException);

/// <summary>A configured limit would be exceeded.</summary>
public sealed class LimitExceededException(string message, Exception? innerException = null)
    : FileTransferException(FailureKind.Limit, message, innerException);

/// <summary>The pre-commit hook refused an upload; nothing was stored.</summary>
public sealed class UploadRejectedException(string message = "The upload was rejected.", Exception? innerException = null)
    : FileTransferException(FailureKind.Rejected, message, innerException);

/// <summary>The storage target cannot do this.</summary>
public sealed class OperationNotSupportedException(string message, Exception? innerException = null)
    : FileTransferException(FailureKind.NotSupported, message, innerException);
