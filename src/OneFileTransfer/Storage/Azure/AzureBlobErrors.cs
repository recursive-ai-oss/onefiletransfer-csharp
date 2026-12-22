using System.Linq;
using System.Net;
using System.Net.Http;

namespace RecursiveAI.OneFileTransfer.Stores;

/// <summary>Turns Blob service error responses into typed exceptions. Only the error code is taken from the response.</summary>
internal static class AzureBlobErrors
{
    private const int MaxErrorBytes = 64 * 1024;

    /// <summary>The code if it looks like one; anything else a service puts there is dropped.</summary>
    public static string? SafeCode(string? code) =>
        code is { Length: > 0 and <= 64 } && code.All(static c => char.IsAsciiLetterOrDigit(c) || c == '_') ? code : null;

    public static async ValueTask<CloudFailure> FromResponseAsync(string operation, HttpResponseMessage response, CancellationToken cancellationToken)
    {
        // The header is there also for HEAD, which has no body.
        string? code = response.Headers.TryGetValues("x-ms-error-code", out IEnumerable<string>? values) ? SafeCode(values.First()) : null;
        byte[] body = await CloudHttp.ReadBodyAsync(response.Content, MaxErrorBytes, cancellationToken).ConfigureAwait(false);
        if (code is null && body.AsSpan().IndexOf((byte)'<') is >= 0 and < 4)
        {
            try
            {
                var root = CloudHttp.ParseXml(body);
                code = SafeCode(root.LocalName == "Error" ? root["Code"]?.InnerText : null);
            }
            catch (RemoteStorageException)
            {
                // A proxy's page, say: the status alone has to do.
            }
        }

        code ??= response.StatusCode switch
        {
            HttpStatusCode.Forbidden => "AuthorizationFailure",
            HttpStatusCode.NotFound => "NotFound",
            HttpStatusCode.PreconditionFailed => "ConditionNotMet",
            _ => response.StatusCode.ToString(),
        };

        string message = $"Azure Blob {operation} failed: {code} (HTTP {(int)response.StatusCode}).";
        FileTransferException error = code switch
        {
            "BlobNotFound" or "CannotVerifyCopySource" when response.StatusCode == HttpStatusCode.NotFound => new PathNotFoundException(message) { ErrorCode = code },
            "BlobAlreadyExists" or "ConditionNotMet" or "TargetConditionNotMet" or "SourceConditionNotMet" or "InvalidBlobType" =>
                new PathConflictException(message) { ErrorCode = code },

            // The blocks of an upload are dropped when another write to the same name commits first.
            "InvalidBlockList" => new PathConflictException(message + " Another write to the same file may have discarded the upload.") { ErrorCode = code },
            "RequestBodyTooLarge" or "BlockCountExceedsLimit" => new LimitExceededException(message) { ErrorCode = code },
            _ => new RemoteStorageException(message) { ErrorCode = code },
        };

        bool throttled = code is "ServerBusy" || CloudHttp.IsThrottle(response.StatusCode);
        return new CloudFailure(error, Transient: throttled || CloudHttp.IsTransient(response.StatusCode), NotProcessed: throttled);
    }
}
