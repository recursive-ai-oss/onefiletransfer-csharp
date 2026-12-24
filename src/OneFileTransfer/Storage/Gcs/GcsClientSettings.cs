using System.Linq;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;

namespace RecursiveAI.OneFileTransfer.Stores;

/// <summary>How to reach Google Cloud Storage.</summary>
public sealed record GcsClientSettings
{
    /// <summary>The service; <c>https://storage.googleapis.com</c> when null.</summary>
    public Uri? Endpoint { get; init; }

    /// <summary>The credentials; <see cref="GoogleCredentialProviders.Default"/> when null.</summary>
    public IGoogleCredentialProvider? Credentials { get; init; }

    /// <summary>
    /// Allows an <c>http</c> endpoint that is not this host. Content can then be read on the way. An access token is never sent
    /// over plain http across a network. False by default.
    /// </summary>
    public bool AllowInsecureHttp { get; init; }

    /// <summary>
    /// The most memory that uploads through this client buffer together, over all users; 1 GiB. Room is taken as the bytes of
    /// a chunk arrive, so an announced length takes none. When there is no room, an upload waits for it, for up to
    /// <see cref="CloudRetrySettings.AttemptTimeout"/>, and then fails as busy. One user's uploads get at most half. This client holds a second copy of what it sends in a single request.
    /// </summary>
    public long MaxBufferedUploadBytes { get; init; } = 1024 * 1024 * 1024;

    /// <summary>
    /// The size of each chunk of a resumable upload, and the largest object sent in one request; 8 MiB, a multiple of 256 KiB
    /// up to 1 GiB. An upload holds about two chunks in memory.
    /// </summary>
    public int ChunkSize { get; init; } = 8 * 1024 * 1024;

    /// <summary>The largest part taken from a multipart upload passed through, which is held in memory while it is sent; 128 MiB.</summary>
    public int MaxPartBytes { get; init; } = 128 * 1024 * 1024;

    /// <summary>
    /// The name prefix for the parts of multipart uploads, and for large uploads that a pre-commit hook has to read before they
    /// are published; <c>:staging/</c>. The colon keeps these objects out of listings and out of users' reach. Expire them with
    /// an object lifecycle rule in case a process dies.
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

/// <summary>What the service reports about an object.</summary>
/// <param name="Name">The object name.</param>
/// <param name="Length">Size in bytes.</param>
/// <param name="Generation">The version of the content; it changes with every write.</param>
/// <param name="Updated">When it was last changed.</param>
/// <param name="ContentType">The media type.</param>
/// <param name="Md5Hash">The MD5 of the content, base64; composite objects have none.</param>
/// <param name="Metadata">The custom metadata.</param>
public sealed record GcsObjectInfo(
    string Name,
    long Length,
    long Generation,
    DateTimeOffset? Updated,
    string? ContentType,
    string? Md5Hash,
    IReadOnlyDictionary<string, string> Metadata);

/// <summary>Options for writing an object.</summary>
public sealed record GcsPutOptions
{
    /// <summary>The media type to store.</summary>
    public string? ContentType { get; init; }

    /// <summary>Custom metadata.</summary>
    public IReadOnlyDictionary<string, string>? Metadata { get; init; }

    /// <summary>Fail with <see cref="PathConflictException"/> if the object exists (<c>ifGenerationMatch=0</c>).</summary>
    public bool IfNoneExists { get; init; }
}

/// <summary>Turns JSON API error responses into typed exceptions. Only the reason is taken from the response.</summary>
internal static class GcsErrors
{
    private const int MaxErrorBytes = 64 * 1024;

    public static string? SafeCode(string? code) =>
        code is { Length: > 0 and <= 64 } && code.All(static c => char.IsAsciiLetterOrDigit(c) || c == '_') ? code : null;

    public static async ValueTask<CloudFailure> FromResponseAsync(string operation, HttpResponseMessage response, CancellationToken cancellationToken)
    {
        byte[] body = await CloudHttp.ReadBodyAsync(response.Content, MaxErrorBytes, cancellationToken).ConfigureAwait(false);
        JsonElement? error = CloudJson.Parse(body)?.Child("error");
        string? code = SafeCode(error?.Items("errors").FirstOrDefault() is { ValueKind: JsonValueKind.Object } first ? first.Text("reason") : null)
            ?? response.StatusCode switch
            {
                HttpStatusCode.Unauthorized => "authError",
                HttpStatusCode.Forbidden => "forbidden",
                HttpStatusCode.NotFound => "notFound",
                HttpStatusCode.PreconditionFailed => "conditionNotMet",
                _ => response.StatusCode.ToString(),
            };

        string message = $"GCS {operation} failed: {code} (HTTP {(int)response.StatusCode}).";
        FileTransferException exception = response.StatusCode switch
        {
            HttpStatusCode.PreconditionFailed => new PathConflictException(message) { ErrorCode = code },
            HttpStatusCode.RequestEntityTooLarge => new LimitExceededException(message) { ErrorCode = code },
            _ => new RemoteStorageException(message) { ErrorCode = code },
        };

        bool throttled = CloudHttp.IsThrottle(response.StatusCode);
        return new CloudFailure(exception, Transient: CloudHttp.IsTransient(response.StatusCode), NotProcessed: throttled);
    }
}
