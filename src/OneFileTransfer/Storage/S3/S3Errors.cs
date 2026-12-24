using System.Linq;
using System.Net;
using System.Net.Http;

namespace RecursiveAI.OneFileTransfer.Stores;

/// <summary>Turns S3 error responses into typed exceptions. Only the error code is taken from the response.</summary>
internal static class S3Errors
{
    private const int MaxErrorBytes = 64 * 1024;

    /// <summary>The code if it looks like one; anything else a service puts there is dropped.</summary>
    public static string? SafeCode(string? code) =>
        code is { Length: > 0 and <= 64 } && code.All(static c => char.IsAsciiLetterOrDigit(c) || c is '.' or '_') ? code : null;

    public static async ValueTask<CloudFailure> FromResponseAsync(string operation, HttpResponseMessage response, AwsCredentials credentials, string region, CancellationToken cancellationToken)
    {
        string? code = null;
        byte[] body = await CloudHttp.ReadBodyAsync(response.Content, MaxErrorBytes, cancellationToken).ConfigureAwait(false);
        if (body.Length > 0 && body[0] == (byte)'<')
        {
            try
            {
                var root = CloudHttp.ParseXml(body);
                code = SafeCode(root.LocalName == "Error" ? root["Code", root.NamespaceURI]?.InnerText : null);
            }
            catch (RemoteStorageException)
            {
                // A proxy's HTML page, say: the status alone has to do.
            }
        }

        // A HEAD reply has no body, so the status has to stand in for the code.
        code ??= response.StatusCode switch
        {
            HttpStatusCode.MovedPermanently => "PermanentRedirect",
            HttpStatusCode.Forbidden => "AccessDenied",
            HttpStatusCode.NotFound => "NotFound",
            HttpStatusCode.PreconditionFailed => "PreconditionFailed",
            _ => response.StatusCode.ToString(),
        };

        // Some services name the region on every refusal; it only says something when it is not the one signed for.
        string? bucketRegion = response.Headers.TryGetValues("x-amz-bucket-region", out IEnumerable<string>? values) ? SafeRegion(values.First()) : null;
        return From(operation, code, response.StatusCode, bucketRegion == region ? null : bucketRegion, credentials);
    }

    /// <summary>For an error document, also one inside a 200 reply.</summary>
    public static CloudFailure From(string operation, string code, HttpStatusCode status, string? bucketRegion, AwsCredentials credentials)
    {
        string message = $"S3 {operation} failed: {code} (HTTP {(int)status}).";
        if (bucketRegion is not null)
        {
            message += $" The bucket is in region {bucketRegion}.";
        }

        FileTransferException error = code switch
        {
            "NoSuchKey" => new PathNotFoundException(message) { ErrorCode = code },
            "NoSuchUpload" => new PathNotFoundException(message) { ErrorCode = code },
            "PreconditionFailed" or "ConditionalRequestConflict" => new PathConflictException(message) { ErrorCode = code },

            // Services that keep objects in a file system report a file and a directory of one name like this.
            "XMinioParentIsObject" or "ExistingObjectIsDirectory" or "ExistingObjectIsFile" => new PathConflictException(message) { ErrorCode = code },
            "InvalidPart" or "InvalidPartOrder" or "EntityTooSmall" => new TransferProtocolException(message) { ErrorCode = code },
            "EntityTooLarge" => new LimitExceededException(message) { ErrorCode = code },
            _ => new RemoteStorageException(message) { ErrorCode = code },
        };

        bool expiredTemporary = code == "ExpiredToken" && credentials.Expiration is not null;
        // Conditional writes: a delete that finishes during the write answers 409, and PutObject and CopyObject are to be
        // sent again. A completed multipart upload is not: S3 asks for a new upload.
        bool overtaken = code == "ConditionalRequestConflict" && operation is "PutObject" or "CopyObject";
        bool throttled = code is "SlowDown" or "RequestTimeout" || CloudHttp.IsThrottle(status);
        return new CloudFailure(
            error,
            Transient: throttled || expiredTemporary || overtaken || code is "InternalError" || CloudHttp.IsTransient(status),
            NotProcessed: throttled || expiredTemporary || overtaken);
    }

    private static string? SafeRegion(string value) =>
        value.Length is > 0 and <= 32 && value.All(static c => char.IsAsciiLetterOrDigit(c) || c == '-') ? value : null;
}
