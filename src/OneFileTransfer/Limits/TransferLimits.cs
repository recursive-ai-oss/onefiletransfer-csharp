namespace RecursiveAI.OneFileTransfer.Limits;

/// <summary>
/// The limits one <see cref="Sessions.TransferHost"/> enforces, and passes to the protocol servers that share it. All are on by
/// default. Sizes are bytes.
/// </summary>
public sealed record TransferLimits
{
    /// <summary>Open connections over all peers; 1024.</summary>
    public int MaxConnections { get; init; } = 1024;

    /// <summary>Open connections from one address (an IPv6 /64 counts as one); 64.</summary>
    public int MaxConnectionsPerAddress { get; init; } = 64;

    /// <summary>Concurrent sessions of one user name, counting each request of an HTTP protocol; 64.</summary>
    public int MaxSessionsPerUser { get; init; } = 64;

    /// <summary>Downloads and uploads open at once in one session; 64.</summary>
    public int MaxOpenTransfersPerSession { get; init; } = 64;

    /// <summary>Failed logins an address may make before it has to wait between attempts; 5.</summary>
    public int MaxLoginFailuresPerAddress { get; init; } = 5;

    /// <summary>
    /// Failed logins against one user name, from all addresses together, before attempts on that name are slowed; 50. Higher
    /// than the per-address figure because an attacker can use it to delay the real user.
    /// </summary>
    public int MaxLoginFailuresPerUser { get; init; } = 50;

    /// <summary>Logins from one address that may be in progress at once while it has no failures; 16.</summary>
    public int MaxConcurrentLoginsPerAddress { get; init; } = 16;

    /// <summary>The first wait after too many failures; it doubles with each further one. 1 second.</summary>
    public TimeSpan LoginBackoff { get; init; } = TimeSpan.FromSeconds(1);

    /// <summary>The longest wait imposed on an address; 15 minutes.</summary>
    public TimeSpan MaxLoginBackoff { get; init; } = TimeSpan.FromMinutes(15);

    /// <summary>The longest wait imposed on a user name; 1 minute, so the real user is not locked out for long.</summary>
    public TimeSpan MaxUserLoginBackoff { get; init; } = TimeSpan.FromMinutes(1);

    /// <summary>Failures are forgotten after this long without another; 15 minutes. A successful login does not clear them.</summary>
    public TimeSpan LoginFailureMemory { get; init; } = TimeSpan.FromMinutes(15);

    /// <summary>The longest user name, in characters; 256.</summary>
    public int MaxUserNameLength { get; init; } = 256;

    /// <summary>The largest file an upload may produce; 16 GiB.</summary>
    public long MaxFileBytes { get; init; } = 16L * 1024 * 1024 * 1024;

    /// <summary>The most entries in one page of a listing; 1000.</summary>
    public int MaxListPageSize { get; init; } = 1000;

    /// <summary>The most entries one enumeration, recursive copy or recursive delete may cover; 100 000.</summary>
    public int MaxListEntries { get; init; } = 100_000;

    /// <summary>Multipart uploads one user may have pending at once; 1000.</summary>
    public int MaxPendingUploadsPerUser { get; init; } = 1000;

    /// <summary>The highest part number of a multipart upload; 10 000, as in S3.</summary>
    public int MaxPartsPerUpload { get; init; } = 10_000;

    /// <summary>How old a quota usage figure may be before the files are counted again; 10 minutes.</summary>
    public TimeSpan QuotaRecountInterval { get; init; } = TimeSpan.FromMinutes(10);

    /// <summary>The longest command line a line-based protocol accepts; 8 KiB. Enforced by the protocol server.</summary>
    public int MaxCommandBytes { get; init; } = 8 * 1024;

    /// <summary>The largest request line and headers of an HTTP request together; 32 KiB. Enforced by the protocol server.</summary>
    public int MaxRequestHeaderBytes { get; init; } = 32 * 1024;

    /// <summary>The largest request document (such as XML) read into memory; 1 MiB. Enforced by the protocol server.</summary>
    public int MaxRequestDocumentBytes { get; init; } = 1024 * 1024;

    /// <summary>How long a peer may take to authenticate; 1 minute. Enforced by the protocol server.</summary>
    public TimeSpan LoginTimeout { get; init; } = TimeSpan.FromMinutes(1);

    /// <summary>How long a connection may stay silent; 5 minutes. Enforced by the protocol server.</summary>
    public TimeSpan IdleTimeout { get; init; } = TimeSpan.FromMinutes(5);
}
