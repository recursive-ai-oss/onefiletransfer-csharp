namespace RecursiveAI.OneFileTransfer.Limits;

/// <summary>
/// The limits one <see cref="Sessions.TransferHost"/> enforces, and passes to the protocol servers that share it. All are on by
/// default. Sizes are bytes. A time to wait is at most 24 days (int.MaxValue milliseconds) or
/// <see cref="Timeout.InfiniteTimeSpan"/>, a back-off or the memory of failures at most 365 days; setting more, or less than
/// zero, throws <see cref="ArgumentOutOfRangeException"/>.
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

    /// <summary>
    /// Logins from one address that may be in progress at once while it has no failures; 16. Further ones wait for a place, up
    /// to <see cref="LoginTimeout"/>, and are told the server is busy if none comes free.
    /// </summary>
    public int MaxConcurrentLoginsPerAddress { get; init; } = 16;

    /// <summary>The first wait after too many failures; it doubles with each further one. 1 second.</summary>
    public TimeSpan LoginBackoff { get; init => field = Durations.Period(value); } = TimeSpan.FromSeconds(1);

    /// <summary>The longest wait imposed on an address; 15 minutes.</summary>
    public TimeSpan MaxLoginBackoff { get; init => field = Durations.Period(value); } = TimeSpan.FromMinutes(15);

    /// <summary>The longest wait imposed on a user name; 1 minute, so the real user is not locked out for long.</summary>
    public TimeSpan MaxUserLoginBackoff { get; init => field = Durations.Period(value); } = TimeSpan.FromMinutes(1);

    /// <summary>
    /// Failures are forgotten after this long without another, counted from the end of the back-off where the last one led to
    /// a back-off; 15 minutes. A successful login does not clear them.
    /// </summary>
    public TimeSpan LoginFailureMemory { get; init => field = Durations.Period(value); } = TimeSpan.FromMinutes(15);

    /// <summary>The longest user name, in characters; 256.</summary>
    public int MaxUserNameLength { get; init; } = 256;

    /// <summary>The largest file an upload may produce; 16 GiB.</summary>
    public long MaxFileBytes { get; init; } = 16L * 1024 * 1024 * 1024;

    /// <summary>The most entries in one page of a listing; 1000.</summary>
    public int MaxListPageSize { get; init; } = 1000;

    /// <summary>The most entries one enumeration, recursive copy or recursive delete may cover; 100 000.</summary>
    public int MaxListEntries { get; init; } = 100_000;

    /// <summary>
    /// Unfinished uploads one user may have pending at once, multipart and kept ones together; 100. Each may hold up to
    /// <see cref="MaxFileBytes"/> of storage.
    /// </summary>
    public int MaxPendingUploadsPerUser { get; init; } = 100;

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
    public TimeSpan LoginTimeout { get; init => field = Durations.Wait(value); } = TimeSpan.FromMinutes(1);

    /// <summary>How long a connection may stay silent; 5 minutes. Enforced by the protocol server.</summary>
    public TimeSpan IdleTimeout { get; init => field = Durations.Wait(value); } = TimeSpan.FromMinutes(5);

    /// <summary>The most header fields, and the most trailer fields, of an HTTP request; 100. Enforced by the protocol server.</summary>
    public int MaxRequestHeaders { get; init; } = 100;

    /// <summary>
    /// How long an HTTP request line and headers may take to arrive, and how long a new connection may wait before its first
    /// request; 30 seconds. Enforced by the protocol server.
    /// </summary>
    public TimeSpan RequestHeaderTimeout { get; init => field = Durations.Wait(value); } = TimeSpan.FromSeconds(30);

    /// <summary>
    /// The slowest rate, in bytes per second, at which an HTTP request body may arrive once <see cref="RequestBodyGracePeriod"/>
    /// is used up; 240. Zero leaves only <see cref="IdleTimeout"/>. Time the server is not waiting for bytes does not count.
    /// Enforced by the protocol server.
    /// </summary>
    public int MinRequestBodyBytesPerSecond { get; init; } = 240;

    /// <summary>
    /// How long an HTTP request body may stall, or run below the minimum rate, before it is dropped; 30 seconds. Enforced by
    /// the protocol server.
    /// </summary>
    public TimeSpan RequestBodyGracePeriod { get; init => field = Durations.Wait(value); } = TimeSpan.FromSeconds(30);

    /// <summary>
    /// The most bytes of a request body nobody read that are read and dropped to keep the connection; 1 MiB. Beyond it the
    /// connection is closed. Enforced by the protocol server.
    /// </summary>
    public long MaxUnreadBodyBytes { get; init; } = 1024 * 1024;

    /// <summary>
    /// The slowest rate, in bytes per second, at which a peer may take an HTTP response once <see cref="ResponseGracePeriod"/> is
    /// used up; 240, the same as for request bodies. Only time spent waiting for the peer counts, so a slow handler costs the
    /// client nothing. Bytes the operating system has buffered count as taken. A connection that falls behind is reset. Zero turns
    /// the check off, leaving <see cref="IdleTimeout"/> for each write. Enforced by the HTTP server.
    /// </summary>
    public int MinResponseBytesPerSecond { get; init; } = 240;

    /// <summary>
    /// How long a connection may keep the server waiting to send before <see cref="MinResponseBytesPerSecond"/> applies; 30
    /// seconds. Counted over all the responses of one connection. Enforced by the HTTP server.
    /// </summary>
    public TimeSpan ResponseGracePeriod { get; init => field = Durations.Wait(value); } = TimeSpan.FromSeconds(30);

    /// <summary>
    /// The most failed TLS handshakes reported as audit events in one minute, over all peers, and never more than one a minute for
    /// one address (an IPv6 /64 counts as one); 20. Those left out are counted in the next report. Zero reports none.
    /// </summary>
    public int MaxHandshakeReportsPerMinute { get; init; } = 20;
}
