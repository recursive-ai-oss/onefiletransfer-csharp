using System.Net.Http;
using System.Security.Cryptography.X509Certificates;

namespace RecursiveAI.OneFileTransfer.Stores;

/// <summary>Where the bucket name goes in a request URL.</summary>
public enum S3AddressingStyle
{
    /// <summary>In the host name on AWS (except for names with a dot, which break its certificate); in the path otherwise.</summary>
    Auto,

    /// <summary><c>https://endpoint/bucket/key</c>.</summary>
    Path,

    /// <summary><c>https://bucket.endpoint/key</c>.</summary>
    VirtualHost,
}

/// <summary>How to reach S3 or an S3-compatible service.</summary>
public sealed record S3ClientSettings
{
    /// <summary>
    /// The service, such as <c>https://account.r2.cloudflarestorage.com</c>. When null, the endpoint configured for S3 outside
    /// the code is used: <c>AWS_ENDPOINT_URL_S3</c>, <c>AWS_ENDPOINT_URL</c> or <c>endpoint_url</c> in the shared config file,
    /// unless <c>AWS_IGNORE_CONFIGURED_ENDPOINT_URLS</c> or <c>ignore_configured_endpoint_urls</c> is true. With none, AWS S3 in
    /// <see cref="Region"/>. Whoever can set the process's environment or that file therefore decides where the data goes.
    /// </summary>
    public Uri? Endpoint { get; init; }

    /// <summary>
    /// Where configuration outside the code is read from, for the endpoint and, when <see cref="Credentials"/> is null, the
    /// credentials: environment, home directory and profile. The process's own when null.
    /// </summary>
    public AwsCredentialChainSettings? SharedConfiguration { get; init; }

    /// <summary>
    /// The signing region; else <c>AWS_REGION</c>, else <c>AWS_DEFAULT_REGION</c>, else the <c>region</c> of the profile in
    /// the shared config file (see <see cref="SharedConfiguration"/>), else <c>us-east-1</c>.
    /// </summary>
    public string? Region { get; init; }

    /// <summary>Path or virtual-host style.</summary>
    public S3AddressingStyle Addressing { get; init; }

    /// <summary>The credentials; <see cref="AwsCredentialProviders.Default"/> when null.</summary>
    public IAwsCredentialProvider? Credentials { get; init; }

    /// <summary>
    /// Allows an <c>http</c> endpoint that is not this host. Requests are signed but their content, and any session token, can
    /// then be read on the way. False by default.
    /// </summary>
    public bool AllowInsecureHttp { get; init; }

    /// <summary>
    /// Ask the service to refuse a write when the object exists, with <c>If-None-Match: *</c>, where overwriting is not allowed.
    /// True by default. Turn off for a service that rejects the header; the existence check then happens just before the write
    /// and a concurrent writer can slip between.
    /// </summary>
    public bool ConditionalWrites { get; init; } = true;

    /// <summary>
    /// The most memory that uploads through this client buffer together, over all users; 1 GiB. Room is taken as the bytes of
    /// a part arrive, so an announced length takes none. When there is no room, an upload waits for it, for up to
    /// <see cref="CloudRetrySettings.AttemptTimeout"/>, and then fails as busy. One user's uploads get at most half.
    /// </summary>
    public long MaxBufferedUploadBytes { get; init; } = 1024 * 1024 * 1024;

    /// <summary>
    /// The size of each part of a multipart upload, and the largest object sent in one request; 8 MiB, from 5 MiB to 1 GiB. A
    /// larger value is used when the expected length needs it to fit in 10 000 parts: up to 64 MiB from the start, and beyond
    /// that growing as data arrives, doubling every 64 parts, up to 512 MiB. Parts of one upload are then unequal, which only
    /// happens to files over 625 GiB; for a service that requires equal parts, set this to the largest file divided by 10 000.
    /// An upload holds about <see cref="UploadConcurrency"/> + 1 parts in memory.
    /// </summary>
    public int PartSize { get; init; } = 8 * 1024 * 1024;

    /// <summary>Parts of one upload sent at once; 3.</summary>
    public int UploadConcurrency { get; init; } = 3;

    /// <summary>
    /// The largest part taken from a multipart upload passed through to S3, which is held in memory while it is sent; 128 MiB.
    /// </summary>
    public int MaxPartBytes { get; init; } = 128 * 1024 * 1024;

    /// <summary>Objects larger than this are copied in parts; 5 GiB, the most S3 copies in one request.</summary>
    public long MaxSingleCopyBytes { get; init; } = 5L * 1024 * 1024 * 1024;

    /// <summary>The part size of a multipart copy; 512 MiB, at least 5 MiB.</summary>
    public long CopyPartSize { get; init; } = 512L * 1024 * 1024;

    /// <summary>
    /// The key prefix for large uploads that a pre-commit hook has to read before they are published; <c>:staging/</c>. The colon
    /// keeps these objects out of listings and out of users' reach. Expire them, and unfinished multipart uploads, with a
    /// bucket lifecycle rule in case a process dies.
    /// </summary>
    public string StagingPrefix { get; init; } = ":staging/";

    /// <summary>Retry and timeout settings.</summary>
    public CloudRetrySettings Retry { get; init; } = new();

    /// <summary>
    /// Root certificates to trust <em>instead of</em> the system's for the service's requests, for one behind a private authority
    /// or with a self-signed certificate. The name and validity dates are still checked; revocation is not. Requests that fetch
    /// credentials are not affected. Cannot be combined with <see cref="HttpHandler"/>.
    /// </summary>
    public X509Certificate2Collection? TrustedRoots { get; init; }

    /// <summary>Sends the requests; by default a shared handler that follows no redirects.</summary>
    public HttpMessageHandler? HttpHandler { get; init; }

    /// <summary>The clock for signing and waiting.</summary>
    public TimeProvider TimeProvider { get; init; } = TimeProvider.System;
}

/// <summary>What S3 reports about an object.</summary>
/// <param name="Length">Size in bytes.</param>
/// <param name="ETag">The entity tag, without quotes.</param>
/// <param name="LastModified">When it was written.</param>
/// <param name="ContentType">The media type.</param>
/// <param name="Metadata">The <c>x-amz-meta-</c> entries, without that prefix.</param>
public sealed record S3ObjectInfo(
    long Length,
    string? ETag,
    DateTimeOffset? LastModified,
    string? ContentType,
    IReadOnlyDictionary<string, string> Metadata);

/// <summary>Options for writing an object.</summary>
public sealed record S3PutOptions
{
    /// <summary>The media type to store.</summary>
    public string? ContentType { get; init; }

    /// <summary>User metadata. Names must be header tokens and values printable ASCII.</summary>
    public IReadOnlyDictionary<string, string>? Metadata { get; init; }

    /// <summary>Fail with <see cref="PathConflictException"/> if the object exists (<c>If-None-Match: *</c>).</summary>
    public bool IfNoneExists { get; init; }
}

/// <summary>A multipart upload that has not been completed or aborted.</summary>
/// <param name="Key">The object key.</param>
/// <param name="UploadId">The upload id.</param>
public sealed record S3PendingUpload(string Key, string UploadId);
