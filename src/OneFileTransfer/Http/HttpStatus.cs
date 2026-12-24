namespace RecursiveAI.OneFileTransfer.Http;

/// <summary>Status codes: reason phrases and the reply for a failure.</summary>
public static class HttpStatus
{
    /// <summary>
    /// The status for a failure: authentication 401 (429 while backing off), permission and rejection 403, not found 404,
    /// conflict 409, limit 413 (503 when there are too many at once rather than too much), protocol 400, not supported 501, storage 502, quota 507, anything else 500. A
    /// <see cref="FileTransferException.ReplyCode"/> from 400 to 599 wins, except for storage failures, whose code came from
    /// the server behind the store.
    /// </summary>
    public static int FromException(Exception error)
    {
        ArgumentNullException.ThrowIfNull(error);
        if (error is not FileTransferException failure)
        {
            return 500;
        }

        if (failure.ReplyCode is >= 400 and <= 599 && failure.Kind != FailureKind.RemoteStorage)
        {
            return failure.ReplyCode.Value;
        }

        return failure.Kind switch
        {
            FailureKind.Authentication => failure is AuthenticationFailedException { RetryAfter: not null } ? 429 : 401,
            FailureKind.Permission or FailureKind.Rejected => 403,
            FailureKind.NotFound => 404,
            FailureKind.Conflict => 409,
            FailureKind.Limit => Sessions.TransferHost.IsTryLater(failure) ? 503 : 413,
            FailureKind.Protocol => 400,
            FailureKind.NotSupported => 501,
            FailureKind.RemoteStorage => 502,
            FailureKind.Quota => 507,
            _ => 500,
        };
    }

    /// <summary>The reason phrase of a status, or an empty string for one not listed.</summary>
    public static string ReasonPhrase(int statusCode) => statusCode switch
    {
        100 => "Continue",
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        206 => "Partial Content",
        207 => "Multi-Status",
        301 => "Moved Permanently",
        302 => "Found",
        304 => "Not Modified",
        307 => "Temporary Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        409 => "Conflict",
        411 => "Length Required",
        412 => "Precondition Failed",
        413 => "Content Too Large",
        414 => "URI Too Long",
        415 => "Unsupported Media Type",
        416 => "Range Not Satisfiable",
        417 => "Expectation Failed",
        421 => "Misdirected Request",
        423 => "Locked",
        424 => "Failed Dependency",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        505 => "HTTP Version Not Supported",
        507 => "Insufficient Storage",
        _ => string.Empty,
    };
}
