using System.Net;
using System.Security.Cryptography;
using System.Text;
using RecursiveAI.OneFileTransfer.Stores;

namespace RecursiveAI.OneFileTransfer;

/// <summary>What a user may do inside their root. The session checks these on every operation.</summary>
[Flags]
public enum Permissions
{
    /// <summary>Nothing.</summary>
    None = 0,

    /// <summary>Download files and read their details.</summary>
    Read = 1,

    /// <summary>
    /// Upload new files, resume an unfinished upload, and set modification times. Changing a file that is there also needs
    /// <see cref="Overwrite"/>.
    /// </summary>
    Write = 2,

    /// <summary>Delete files and directories.</summary>
    Delete = 4,

    /// <summary>List directories and read file details.</summary>
    List = 8,

    /// <summary>Create directories.</summary>
    CreateDirectory = 16,

    /// <summary>
    /// Replace, truncate or append to an existing file, or put another in its place by renaming, moving or copying onto it.
    /// It grants nothing without the permission for the operation itself. Without it, a refusal tells the user that the name
    /// is taken, even a user who may neither list nor read.
    /// </summary>
    Overwrite = 32,

    /// <summary>Download and list.</summary>
    ReadOnly = Read | List,

    /// <summary>Everything.</summary>
    All = Read | Write | Delete | List | CreateDirectory | Overwrite,
}

/// <summary>
/// An authenticated identity and what it may reach: a storage location that is the user's root, permissions and a quota.
/// Authentication providers return one; it is read once at login.
/// </summary>
public sealed class User
{
    /// <summary>Creates a user whose root is <paramref name="storage"/> expanded for <paramref name="name"/>.</summary>
    /// <param name="name">The user name, compared ordinally.</param>
    /// <param name="storage">Where the user's files live.</param>
    /// <exception cref="ArgumentException">The name is empty.</exception>
    /// <exception cref="PermissionDeniedException">The storage uses a per-user template and the name is not a safe path name.</exception>
    public User(string name, Storage storage)
    {
        ArgumentException.ThrowIfNullOrEmpty(name);
        ArgumentNullException.ThrowIfNull(storage);
        Name = name;
        (Store, Root) = storage.Resolve(name);
    }

    /// <summary>The user name.</summary>
    public string Name { get; }

    /// <summary>The store holding the user's files.</summary>
    public IFileStore Store { get; }

    /// <summary>The directory in <see cref="Store"/> the user is confined to.</summary>
    public VirtualPath Root { get; }

    /// <summary>
    /// What the user may do. The default is <see cref="Permissions.All"/> inside <see cref="Root"/>; narrow it for anything less.
    /// </summary>
    public Permissions Permissions { get; init; } = Permissions.All;

    /// <summary>
    /// The most bytes the files under <see cref="Root"/> may occupy, or null (the default) for no quota. Uploads are cut off as
    /// soon as they would pass it.
    /// </summary>
    public long? QuotaBytes { get; init; }
}

/// <summary>How a peer is connected. Protocol front ends make one per connection, or per request for HTTP protocols.</summary>
public sealed class TransferConnection
{
    /// <summary>Describes a connection.</summary>
    /// <param name="protocol">A short protocol name used in audit events, such as <c>ftp</c> or <c>s3</c>.</param>
    /// <param name="remoteEndPoint">The peer's address, or null when there is none. Login back-off and per-address limits use it.</param>
    /// <param name="isEncrypted">True when the transport is encrypted.</param>
    public TransferConnection(string protocol, IPEndPoint? remoteEndPoint, bool isEncrypted)
    {
        ArgumentException.ThrowIfNullOrEmpty(protocol);
        Protocol = protocol;
        RemoteEndPoint = remoteEndPoint;
        IsEncrypted = isEncrypted;
    }

    /// <summary>The protocol name.</summary>
    public string Protocol { get; }

    /// <summary>The peer's address, if known.</summary>
    public IPEndPoint? RemoteEndPoint { get; }

    /// <summary>True when the transport is encrypted.</summary>
    public bool IsEncrypted { get; }

    /// <summary>
    /// The name the transport gave this connection, carried into its audit records; null where it gives none. SFTP over SSH
    /// sets the id that the SSH layer's own records have.
    /// </summary>
    public string? ConnectionId { get; init; }

    /// <summary>
    /// True when the protocol authenticates every request (HTTP). A successful login then raises no login event or audit entry;
    /// failures are still audited and backed off.
    /// </summary>
    public bool IsRequestScoped { get; init; }

    // What the transport agreed, for the audit record of a login; null where the protocol does not say.
    internal string? Negotiated { get; set; }

    // Cancelled when the server is forced down: its graceful stop ran out, or it was disposed. A client going away does not
    // cancel it.
    internal CancellationToken Forced { get; init; }

    // Drops what carries the sessions opened for this, where the core knows how.
    internal Action? Drop { get; init; }

    // Whether the peer has gone, where the server can tell without reading from it: a wait to log in ends then.
    internal Func<bool>? IsGone { get; init; }

    // How long the provider may make a login wait for its turn; null for as long as the caller waits.
    internal TimeSpan? Patience { get; set; }

    // When the time to log in began, as a timestamp of the host's clock, where it began before the login itself.
    internal long? Arrived { get; set; }
}

/// <summary>Comparison for secrets, for use in authentication callbacks.</summary>
public static class SecretComparer
{
    /// <summary>
    /// Compares two strings in time that does not depend on where they differ, or on the length of either beyond the cost of
    /// hashing it. Returns false if either is null.
    /// </summary>
    public static bool FixedTimeEquals(string? supplied, string? expected)
    {
        if (supplied is null || expected is null)
        {
            return false;
        }

        // Hashing first gives equal-length inputs, so the comparison does not leak the expected length.
        return CryptographicOperations.FixedTimeEquals(
            SHA256.HashData(Encoding.UTF8.GetBytes(supplied)),
            SHA256.HashData(Encoding.UTF8.GetBytes(expected)));
    }
}
