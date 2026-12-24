using System.Buffers;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using RecursiveAI.OneFileTransfer.Http;
using RecursiveAI.OneFileTransfer.Stores;

namespace RecursiveAI.OneFileTransfer.S3;

// How the body of a request is framed and what has to be true of it (Amazon S3 API reference, "Signature calculations for the
// authorization header": single chunk, multiple chunks and trailing headers).
//
// The one rule that matters: the read that would return the last byte of the object first checks everything - chunk signatures,
// trailers, hashes and checksums - and throws instead of returning it. Whoever receives the whole object has received a
// verified one, so nothing that fails a check can be committed.
internal sealed class S3RequestBody : Stream, IDeclaredLength
{
    private const string StreamingPrefix = "STREAMING-";
    private const int BufferSize = 64 * 1024;
    private const int MaxLineBytes = 4096;
    private const int MaxTrailerLines = 8;

    private static readonly SearchValues<char> LowerHex = SearchValues.Create("0123456789abcdef");

    private readonly Stream _inner;
    private readonly bool _chunked;
    private readonly bool _trailing;
    private readonly string? _expectedSha256;
    private readonly byte[]? _expectedMd5;
    private readonly string? _checksumName;
    private readonly Checksum? _checksum;
    private readonly string? _expectedChecksum;
    private readonly IncrementalHash? _md5;
    private readonly IncrementalHash? _sha256;

    // For signed chunks: the signing key, the fixed lines of the string to sign, and the signature that chains to the next.
    private readonly byte[]? _signingKey;
    private readonly string _scopeLines = "";
    private string _previousSignature = "";
    private IncrementalHash? _chunkHash;
    private string? _chunkSignature;

    private byte[]? _buffer;
    private int _start;
    private int _end;
    private long _remaining;
    private long _chunkRemaining;
    private bool _verified;

    private S3RequestBody(HttpExchange exchange, SigV4Request? signature, string? secret, long length, string? checksumName)
    {
        HttpFields headers = exchange.RequestHeaders;
        _inner = exchange.RequestBody;
        Length = _remaining = length;

        string payload = signature?.Canonical.PayloadHash ?? CanonicalRequest.UnsignedPayload;
        if (payload.StartsWith(StreamingPrefix, StringComparison.Ordinal))
        {
            _chunked = true;
            bool signed = payload is "STREAMING-AWS4-HMAC-SHA256-PAYLOAD" or "STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER";
            _trailing = payload.EndsWith("-TRAILER", StringComparison.Ordinal);
            if (!signed && payload != "STREAMING-UNSIGNED-PAYLOAD-TRAILER")
            {
                throw S3Error.NotImplemented("This payload signing method is not supported.");
            }

            if (signature!.IsPresigned)
            {
                throw S3Error.InvalidRequest("A presigned request cannot use a chunked payload signature.");
            }

            if (signed)
            {
                _signingKey = AwsSignatureV4.SigningKey(secret!, signature.Scope);
                _scopeLines = $"{signature.Scope.AmzDate}\n{signature.Scope}\n";
                _previousSignature = signature.Signature;
                _chunkHash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            }
        }
        else if (payload != CanonicalRequest.UnsignedPayload)
        {
            if (payload.Length != 64 || payload.AsSpan().ContainsAnyExcept(LowerHex))
            {
                throw S3Error.InvalidArgument("x-amz-content-sha256 is not a lower-case SHA-256.");
            }

            _expectedSha256 = payload;
            _sha256 = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        }

        string? trailer = headers["x-amz-trailer"]?.Trim().ToLowerInvariantAscii();
        if (trailer is not null)
        {
            if (!_trailing || checksumName is not null)
            {
                throw S3Error.InvalidRequest("x-amz-trailer is only allowed for one trailing checksum.");
            }

            checksumName = trailer;
        }
        else if (checksumName is not null)
        {
            _expectedChecksum = headers[checksumName];
        }

        if (checksumName is not null)
        {
            _checksumName = checksumName;
            _checksum = Checksum.Create(checksumName) ?? throw S3Error.InvalidRequest("This checksum algorithm is not supported.");
        }

        if (headers["Content-MD5"] is { } md5)
        {
            _expectedMd5 = new byte[16];
            if (!Convert.TryFromBase64String(md5, _expectedMd5, out int written) || written != 16)
            {
                throw S3Error.Of("InvalidDigest", 400, "The Content-MD5 you specified is not valid.");
            }
        }

        // MD5 is the content tag S3 clients expect. It protects nothing.
        _md5 = IncrementalHash.CreateHash(HashAlgorithmName.MD5);
    }

    // The object's length, without any chunk framing.
    public override long Length { get; }

    long? IDeclaredLength.DeclaredLength => Length;

    // Why reading failed, to be preferred over whatever a storage target made of the exception.
    public FileTransferException? Failure { get; private set; }

    // Set once the whole body has been read and checked.
    public byte[] Md5 { get; private set; } = [];

    // The header name of the checksum this body is checked against, in a header field or a trailer; null when there is none.
    public string? ChecksumName => _checksumName;

    // The checksum the client asked for, computed here: header name and base64 value.
    public (string Name, string Value)? VerifiedChecksum { get; private set; }

    public override bool CanRead => true;

    public override bool CanSeek => false;

    public override bool CanWrite => false;

    public override long Position
    {
        get => Length - _remaining;
        set => throw new NotSupportedException();
    }

    // checksumHeaders is false for requests whose x-amz-checksum fields describe the object rather than this body.
    public static S3RequestBody Open(HttpExchange exchange, SigV4Request signature, string secretAccessKey, bool checksumHeaders = true)
    {
        HttpFields headers = exchange.RequestHeaders;
        long length;
        if (signature.Canonical.PayloadHash.StartsWith(StreamingPrefix, StringComparison.Ordinal))
        {
            length = long.TryParse(headers["x-amz-decoded-content-length"], NumberStyles.None, CultureInfo.InvariantCulture, out long decoded)
                ? decoded
                : throw MissingLength();
        }
        else
        {
            length = exchange.RequestContentLength ?? throw MissingLength();
        }

        string? checksumName = null;
        if (checksumHeaders)
        {
            foreach ((string name, _) in headers)
            {
                if (name.StartsWith(Checksum.HeaderPrefix, StringComparison.OrdinalIgnoreCase))
                {
                    string lower = name.ToLowerInvariantAscii();
                    if (lower is Checksum.HeaderPrefix + "algorithm" or Checksum.HeaderPrefix + "mode" or Checksum.HeaderPrefix + "type")
                    {
                        continue;
                    }

                    checksumName = checksumName is null ? lower : throw S3Error.InvalidRequest("Only one checksum may be given.");
                }
            }
        }

        return new S3RequestBody(exchange, signature, secretAccessKey, length, checksumName);

        static TransferProtocolException MissingLength() =>
            S3Error.Of("MissingContentLength", 411, "You must provide the Content-Length HTTP header.");
    }

    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        if (Failure is not null)
        {
            throw Failure;
        }

        try
        {
            if (_remaining == 0)
            {
                await VerifyAsync(cancellationToken).ConfigureAwait(false);
                return 0;
            }

            return buffer.IsEmpty ? 0 : await ReadObjectAsync(buffer, cancellationToken).ConfigureAwait(false);
        }
        catch (FileTransferException e)
        {
            Failure = e;
            throw;
        }
    }

    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
        ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    // Reads and checks whatever is left, for a body that a storage target did not have to read at all.
    public async ValueTask FinishAsync(CancellationToken cancellationToken)
    {
        if (_remaining != 0)
        {
            throw Failure ?? S3Error.IncompleteBody();
        }

        await ReadAsync(Memory<byte>.Empty, cancellationToken).ConfigureAwait(false);
    }

    public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void Flush()
    {
    }

    public override void SetLength(long value) => throw new NotSupportedException();

    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            _md5?.Dispose();
            _sha256?.Dispose();
            _chunkHash?.Dispose();
            _checksum?.Dispose();
            if (_signingKey is not null)
            {
                CryptographicOperations.ZeroMemory(_signingKey);
            }
        }

        base.Dispose(disposing);
    }

    private async ValueTask<int> ReadObjectAsync(Memory<byte> buffer, CancellationToken cancellationToken)
    {
        int read;
        if (!_chunked)
        {
            read = await _inner.ReadAsync(buffer[..(int)Math.Min(buffer.Length, _remaining)], cancellationToken).ConfigureAwait(false);
            if (read == 0)
            {
                throw S3Error.IncompleteBody();
            }

            Take(buffer.Span[..read]);
        }
        else
        {
            if (_chunkRemaining == 0)
            {
                _chunkRemaining = await ReadChunkHeaderAsync(cancellationToken).ConfigureAwait(false);
                if (_chunkRemaining == 0)
                {
                    throw S3Error.IncompleteBody();
                }

                if (_chunkRemaining > _remaining)
                {
                    throw S3Error.IncompleteBody();
                }
            }

            if (_start == _end)
            {
                await FillAsync(cancellationToken).ConfigureAwait(false);
            }

            read = (int)Math.Min(Math.Min(buffer.Length, _end - _start), _chunkRemaining);
            _buffer.AsSpan(_start, read).CopyTo(buffer.Span);
            _start += read;
            _chunkRemaining -= read;
            Take(buffer.Span[..read]);
            _chunkHash?.AppendData(buffer.Span[..read]);
            if (_chunkRemaining == 0)
            {
                if ((await ReadLineAsync(cancellationToken).ConfigureAwait(false)).Length != 0)
                {
                    throw S3Error.MalformedChunk();
                }

                VerifyChunk();
            }
        }

        if (_remaining == 0)
        {
            await VerifyAsync(cancellationToken).ConfigureAwait(false);
        }

        return read;
    }

    private void Take(ReadOnlySpan<byte> data)
    {
        _remaining -= data.Length;
        _md5?.AppendData(data);
        _sha256?.AppendData(data);
        _checksum?.Append(data);
    }

    // Everything that can only be checked once the last byte is in.
    private async ValueTask VerifyAsync(CancellationToken cancellationToken)
    {
        if (_verified)
        {
            return;
        }

        string? trailed = null;
        if (_chunked)
        {
            if (await ReadChunkHeaderAsync(cancellationToken).ConfigureAwait(false) != 0)
            {
                throw S3Error.IncompleteBody();
            }

            // The last chunk is empty and signed like the others.
            VerifyChunk();

            trailed = await ReadTrailersAsync(cancellationToken).ConfigureAwait(false);
            if (_start != _end)
            {
                throw S3Error.MalformedChunk();
            }
        }

        // The framing underneath must end here too.
        byte[] extra = new byte[1];
        if (await _inner.ReadAsync(extra, cancellationToken).ConfigureAwait(false) != 0)
        {
            throw S3Error.IncompleteBody();
        }

        Md5 = _md5!.GetHashAndReset();
        if (_expectedMd5 is not null && !CryptographicOperations.FixedTimeEquals(Md5, _expectedMd5))
        {
            throw S3Error.BadDigest();
        }

        if (_sha256 is not null && !SecretComparer.FixedTimeEquals(Convert.ToHexStringLower(_sha256.GetHashAndReset()), _expectedSha256))
        {
            throw S3Error.Of("XAmzContentSHA256Mismatch", 400, "The provided x-amz-content-sha256 header does not match what was computed.");
        }

        if (_checksum is not null)
        {
            string computed = Convert.ToBase64String(_checksum.Finish());
            if (computed != (_trailing ? trailed : _expectedChecksum))
            {
                throw S3Error.BadDigest();
            }

            VerifiedChecksum = (_checksumName!, computed);
        }

        _verified = true;
    }

    // "size[;chunk-signature=hex]"
    private async ValueTask<long> ReadChunkHeaderAsync(CancellationToken cancellationToken)
    {
        string line = await ReadLineAsync(cancellationToken).ConfigureAwait(false);
        int semicolon = line.IndexOf(';', StringComparison.Ordinal);
        ReadOnlySpan<char> size = semicolon < 0 ? line : line.AsSpan(0, semicolon);
        if (size.Length is 0 or > 15 || !long.TryParse(size, NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out long length) || length < 0)
        {
            throw S3Error.MalformedChunk();
        }

        const string Extension = ";chunk-signature=";
        if (_signingKey is null)
        {
            return semicolon < 0 ? length : throw S3Error.MalformedChunk();
        }

        _chunkSignature = semicolon >= 0 && line.AsSpan(semicolon).StartsWith(Extension, StringComparison.Ordinal)
            ? line[(semicolon + Extension.Length)..]
            : throw S3Error.SignatureDoesNotMatch();
        return length;
    }

    // Each chunk's signature covers the one before it, so chunks cannot be changed, dropped or reordered.
    private void VerifyChunk()
    {
        if (_signingKey is null)
        {
            return;
        }

        string dataHash = Convert.ToHexStringLower(_chunkHash!.GetHashAndReset());
        string expected = Sign($"AWS4-HMAC-SHA256-PAYLOAD\n{_scopeLines}{_previousSignature}\n{CanonicalRequest.EmptyPayloadHash}\n{dataHash}");
        if (!SecretComparer.FixedTimeEquals(_chunkSignature, expected))
        {
            throw S3Error.SignatureDoesNotMatch();
        }

        _previousSignature = expected;
    }

    private string Sign(string stringToSign) =>
        Convert.ToHexStringLower(HMACSHA256.HashData(_signingKey!, Encoding.UTF8.GetBytes(stringToSign)));

    // The lines after the last chunk, up to an empty one. Returns the declared checksum's value.
    private async ValueTask<string?> ReadTrailersAsync(CancellationToken cancellationToken)
    {
        string? value = null;
        string? signature = null;
        for (int count = 0; count <= MaxTrailerLines; count++)
        {
            string line = await ReadLineAsync(cancellationToken).ConfigureAwait(false);
            if (line.Length == 0)
            {
                if (!_trailing)
                {
                    return null;
                }

                if (value is null)
                {
                    throw S3Error.MalformedTrailer();
                }

                if (_signingKey is not null)
                {
                    string hash = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes($"{_checksumName}:{value}\n")));
                    string expected = Sign($"AWS4-HMAC-SHA256-TRAILER\n{_scopeLines}{_previousSignature}\n{hash}");
                    if (!SecretComparer.FixedTimeEquals(signature, expected))
                    {
                        throw S3Error.SignatureDoesNotMatch();
                    }
                }

                return value;
            }

            int colon = line.IndexOf(':', StringComparison.Ordinal);
            string name = colon < 0 ? "" : line[..colon].ToLowerInvariantAscii();
            if (_trailing && name == _checksumName && value is null)
            {
                value = line[(colon + 1)..].Trim();
            }
            else if (_trailing && _signingKey is not null && name == "x-amz-trailer-signature" && signature is null)
            {
                signature = line[(colon + 1)..].Trim();
            }
            else
            {
                throw S3Error.MalformedTrailer();
            }
        }

        throw S3Error.MalformedTrailer();
    }

    // A line ends with LF; carriage returns before it are dropped.
    private async ValueTask<string> ReadLineAsync(CancellationToken cancellationToken)
    {
        int searched = 0;
        while (true)
        {
            int found = _buffer is null ? -1 : _buffer.AsSpan(_start + searched, _end - _start - searched).IndexOf((byte)'\n');
            if (found >= 0)
            {
                int length = searched + found;
                if (length > MaxLineBytes)
                {
                    throw S3Error.MalformedChunk();
                }

                string line = Encoding.Latin1.GetString(_buffer!, _start, length).TrimEnd('\r');
                _start += length + 1;
                return line;
            }

            searched = _end - _start;
            if (searched > MaxLineBytes)
            {
                throw S3Error.MalformedChunk();
            }

            await FillAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    private async ValueTask FillAsync(CancellationToken cancellationToken)
    {
        _buffer ??= new byte[BufferSize];
        if (_start > 0)
        {
            _buffer.AsSpan(_start, _end - _start).CopyTo(_buffer);
            _end -= _start;
            _start = 0;
        }

        int read = await _inner.ReadAsync(_buffer.AsMemory(_end), cancellationToken).ConfigureAwait(false);
        if (read == 0)
        {
            throw S3Error.IncompleteBody();
        }

        _end += read;
    }
}

internal static class AsciiCase
{
    // Header names are ASCII tokens, and SigV4 writes them in lower case.
    public static string ToLowerInvariantAscii(this string text) =>
        string.Create(text.Length, text, static (to, from) => Ascii.ToLower(from, to, out _));
}
