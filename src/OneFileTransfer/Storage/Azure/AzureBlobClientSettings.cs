using System.Net.Http;
using System.Security.Cryptography.X509Certificates;

namespace RecursiveAI.OneFileTransfer.Stores;

/// <summary>How to reach Azure Blob Storage.</summary>
public sealed record AzureBlobClientSettings
{
    /// <summary>
    /// The storage account. When none of this, <see cref="Endpoint"/>, <see cref="ConnectionString"/> and
    /// <see cref="Credentials"/> is set, <c>AZURE_STORAGE_CONNECTION_STRING</c> and then <c>AZURE_STORAGE_ACCOUNT</c> are read.
    /// </summary>
    public string? AccountName { get; init; }

    /// <summary>
    /// The Blob service address; <c>https://{account}.blob.core.windows.net</c> when null. An emulator's address includes the
    /// account, such as <c>http://127.0.0.1:10000/devstoreaccount1</c>.
    /// </summary>
    public Uri? Endpoint { get; init; }

    /// <summary>
    /// A storage connection string: <c>AccountName</c>, <c>AccountKey</c> or <c>SharedAccessSignature</c>, <c>BlobEndpoint</c>,
    /// <c>DefaultEndpointsProtocol</c>, <c>EndpointSuffix</c>, or <c>UseDevelopmentStorage=true</c>. It is a secret.
    /// </summary>
    public string? ConnectionString { get; init; }

    /// <summary>
    /// The credential; when null, that of the connection string, and without one
    /// <see cref="AzureCredentialProviders.Default"/>.
    /// </summary>
    public IAzureCredentialProvider? Credentials { get; init; }

    /// <summary>
    /// Allows an <c>http</c> endpoint that is not this host. Content and any shared access signature can then be read on the
    /// way. A Microsoft Entra token is never sent over plain http across a network. False by default.
    /// </summary>
    public bool AllowInsecureHttp { get; init; }

    /// <summary>
    /// The most memory that uploads through this client buffer together, over all users; 1 GiB. Room is taken as the bytes of
    /// a block arrive, so an announced length takes none. When there is no room, an upload waits for it, for up to
    /// <see cref="CloudRetrySettings.AttemptTimeout"/>, and then fails as busy. One user's uploads get at most half.
    /// </summary>
    public long MaxBufferedUploadBytes { get; init; } = 1024 * 1024 * 1024;

    /// <summary>
    /// The size of each block of a large blob, and the largest blob sent in one request; 8 MiB, from 64 KiB to 1 GiB. A larger
    /// value is used when the expected length needs it to fit in 50 000 blocks. An upload holds about
    /// <see cref="UploadConcurrency"/> + 1 blocks in memory.
    /// </summary>
    public int BlockSize { get; init; } = 8 * 1024 * 1024;

    /// <summary>Blocks of one upload sent at once; 3.</summary>
    public int UploadConcurrency { get; init; } = 3;

    /// <summary>
    /// The largest part taken from a multipart upload passed through to a blob, which is held in memory while it is sent;
    /// 128 MiB.
    /// </summary>
    public int MaxPartBytes { get; init; } = 128 * 1024 * 1024;

    /// <summary>Blobs larger than this are copied in blocks; 256 MiB, the most <c>Copy Blob From URL</c> takes.</summary>
    public long MaxSingleCopyBytes { get; init; } = 256L * 1024 * 1024;

    /// <summary>The block size of a copy in blocks; 100 MiB, raised as needed to fit in 50 000 blocks.</summary>
    public long CopyBlockSize { get; init; } = 100L * 1024 * 1024;

    /// <summary>
    /// The name prefix for large uploads that a pre-commit hook has to read before they are published; <c>:staging/</c>. The
    /// colon keeps these blobs out of listings and out of users' reach. Expire them with a lifecycle management rule in case a
    /// process dies.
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

    /// <summary>Reads the variables named above; the process environment by default.</summary>
    public Func<string, string?> EnvironmentVariables { get; init; } = Environment.GetEnvironmentVariable;

    /// <summary>Only the type name: the connection string holds a key.</summary>
    public override string ToString() => nameof(AzureBlobClientSettings);
}

/// <summary>What the service reports about a blob.</summary>
/// <param name="Length">Size in bytes.</param>
/// <param name="ETag">The entity tag, without quotes.</param>
/// <param name="LastModified">When it was written.</param>
/// <param name="ContentType">The media type.</param>
/// <param name="ContentMd5">The stored MD5 of the content, base64, if the blob has one.</param>
/// <param name="Metadata">The <c>x-ms-meta-</c> entries, without that prefix.</param>
public sealed record AzureBlobInfo(
    long Length,
    string? ETag,
    DateTimeOffset? LastModified,
    string? ContentType,
    string? ContentMd5,
    IReadOnlyDictionary<string, string> Metadata);

/// <summary>Options for writing a blob.</summary>
public sealed record AzureBlobPutOptions
{
    /// <summary>The media type to store.</summary>
    public string? ContentType { get; init; }

    /// <summary>User metadata. Names must be identifiers and values printable ASCII.</summary>
    public IReadOnlyDictionary<string, string>? Metadata { get; init; }

    /// <summary>Fail with <see cref="PathConflictException"/> if the blob exists (<c>If-None-Match: *</c>).</summary>
    public bool IfNoneExists { get; init; }
}
