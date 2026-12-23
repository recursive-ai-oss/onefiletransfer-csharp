using System.Net;

namespace RecursiveAI.OneFileTransfer.Auditing;

/// <summary>What was attempted.</summary>
public enum AuditAction
{
    /// <summary>Authentication.</summary>
    Login,

    /// <summary>An upload.</summary>
    Upload,

    /// <summary>A download.</summary>
    Download,

    /// <summary>A deletion.</summary>
    Delete,

    /// <summary>A rename or move.</summary>
    Rename,

    /// <summary>A server-side copy.</summary>
    Copy,

    /// <summary>Directory creation.</summary>
    CreateDirectory,

    /// <summary>Reading file details, listing or changing a modification time.</summary>
    Access,

    /// <summary>Parsing a path the peer sent.</summary>
    ResolvePath,

    /// <summary>A new connection, or a data connection a protocol opens beside it.</summary>
    Connect,

    /// <summary>An application event handler.</summary>
    Handler,

    /// <summary>
    /// A TLS handshake that failed. <see cref="AuditEvent.Detail"/> says why. Their number is limited; see
    /// <see cref="Limits.TransferLimits.MaxHandshakeReportsPerMinute"/>.
    /// </summary>
    Handshake,

    /// <summary>The application ended a user's session (<see cref="Sessions.TransferHost.EndSessionsAsync"/>).</summary>
    EndSession,
}

/// <summary>How it went.</summary>
public enum AuditOutcome
{
    /// <summary>A transfer began.</summary>
    Started,

    /// <summary>It happened.</summary>
    Succeeded,

    /// <summary>It was refused: authentication, permission, path rules, quota, limit or the pre-commit hook.</summary>
    Denied,

    /// <summary>It failed for another reason.</summary>
    Failed,

    /// <summary>A transfer ended before completing; an upload was discarded.</summary>
    Aborted,

    /// <summary>An upload was set aside to be resumed.</summary>
    Suspended,
}

/// <summary>
/// One audit record. It never carries passwords, keys, signatures, request query strings or file content. <see cref="Path"/> and
/// <see cref="UserName"/> can come from the peer; control characters in them are replaced, but treat them as untrusted text.
/// </summary>
public sealed record AuditEvent
{
    /// <summary>When.</summary>
    public required DateTimeOffset Time { get; init; }

    /// <summary>What was attempted.</summary>
    public required AuditAction Action { get; init; }

    /// <summary>How it went.</summary>
    public required AuditOutcome Outcome { get; init; }

    /// <summary>The protocol name.</summary>
    public required string Protocol { get; init; }

    /// <summary>The peer's address.</summary>
    public IPEndPoint? RemoteEndPoint { get; init; }

    /// <summary>The user name, or for a failed login the name offered.</summary>
    public string? UserName { get; init; }

    /// <summary>The path, relative to the user's root; for a refused path, what the peer sent.</summary>
    public string? Path { get; init; }

    /// <summary>The destination of a rename or copy.</summary>
    public string? TargetPath { get; init; }

    /// <summary>Bytes transferred.</summary>
    public long Bytes { get; init; }

    /// <summary>
    /// A short explanation or the kind of failure. For a failed handshake it includes the platform's error text.
    /// For an SFTP login that succeeded it names the key exchange, host key algorithm, cipher and MAC that were agreed.
    /// </summary>
    public string? Detail { get; init; }

    /// <summary>The connection it happened on, as <see cref="TransferConnection.ConnectionId"/>.</summary>
    public string? ConnectionId { get; init; }
}
