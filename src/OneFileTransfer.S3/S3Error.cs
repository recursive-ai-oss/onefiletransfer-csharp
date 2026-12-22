namespace RecursiveAI.OneFileTransfer.S3;

// The error codes are those of the Amazon S3 API reference, "Error responses". A refusal of the protocol is a protocol failure
// that carries the code and the status, so that it can pass through the core session while a body is being read.
internal static class S3Error
{
    public static TransferProtocolException Of(string code, int status, string message) =>
        new(message) { ErrorCode = code, ReplyCode = status };

    public static TransferProtocolException InvalidArgument(string message) => Of("InvalidArgument", 400, message);

    public static TransferProtocolException InvalidRequest(string message) => Of("InvalidRequest", 400, message);

    public static TransferProtocolException NotImplemented(string message = "This operation is not supported.") =>
        Of("NotImplemented", 501, message);

    public static TransferProtocolException NoSuchBucket() => Of("NoSuchBucket", 404, "The specified bucket does not exist.");

    public static TransferProtocolException NoSuchKey() => Of("NoSuchKey", 404, "The specified key does not exist.");

    public static TransferProtocolException NoSuchUpload() => Of("NoSuchUpload", 404, "The specified multipart upload does not exist.");

    public static TransferProtocolException AccessDenied(string message = "Access Denied") => Of("AccessDenied", 403, message);

    public static TransferProtocolException SignatureDoesNotMatch() => Of(
        "SignatureDoesNotMatch",
        403,
        "The request signature we calculated does not match the signature you provided.");

    public static TransferProtocolException PreconditionFailed() =>
        Of("PreconditionFailed", 412, "At least one of the pre-conditions you specified did not hold.");

    public static TransferProtocolException BadDigest() =>
        Of("BadDigest", 400, "The checksum you specified did not match what the server received.");

    public static TransferProtocolException IncompleteBody() =>
        Of("IncompleteBody", 400, "The request body does not have the number of bytes it declared.");

    public static TransferProtocolException MalformedChunk() =>
        Of("InvalidRequest", 400, "The chunked body is malformed.");

    public static TransferProtocolException MalformedTrailer() =>
        Of("MalformedTrailerError", 400, "The trailing headers are missing or malformed.");

    public static TransferProtocolException MalformedXml() =>
        Of("MalformedXML", 400, "The XML you provided was not well-formed or did not validate.");
}
