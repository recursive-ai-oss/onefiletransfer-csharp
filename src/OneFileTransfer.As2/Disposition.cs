using System.Security.Cryptography;

namespace RecursiveAI.OneFileTransfer.As2;

/// <summary>Whether a message could be processed (RFC 4130 §7.5).</summary>
public enum As2DispositionType
{
    /// <summary>The message was handled; a modifier says whether with an error or a warning.</summary>
    Processed,

    /// <summary>A proper receipt could not be produced for what was asked.</summary>
    Failed,
}

/// <summary>The disposition modifier of RFC 4130 §7.5.</summary>
public enum As2DispositionModifier
{
    /// <summary>No modifier: success when processed.</summary>
    None,

    /// <summary>Processing failed.</summary>
    Error,

    /// <summary>Processed, with something worth attention.</summary>
    Warning,

    /// <summary>The receipt request could not be met.</summary>
    Failure,
}

/// <summary>The Disposition field of a receipt (RFC 4130 §7.4.3, §7.5; RFC 5402 §5).</summary>
/// <param name="Type">Processed or failed.</param>
/// <param name="Modifier">Error, warning, failure or none.</param>
/// <param name="Description">The modifier's text, such as <c>decryption-failed</c>.</param>
public sealed record As2Disposition(As2DispositionType Type, As2DispositionModifier Modifier = As2DispositionModifier.None, string? Description = null)
{
    /// <summary>Success.</summary>
    public static As2Disposition Processed { get; } = new(As2DispositionType.Processed);

    /// <summary>The same signed content was received before; this message was not stored again.</summary>
    public static As2Disposition Duplicate { get; } =
        new(As2DispositionType.Processed, As2DispositionModifier.Warning, "duplicate-document");

    /// <summary>The message could not be decrypted.</summary>
    public static As2Disposition DecryptionFailed { get; } = Error("decryption-failed");

    /// <summary>The sender could not be authenticated.</summary>
    public static As2Disposition AuthenticationFailed { get; } = Error("authentication-failed");

    /// <summary>The content does not match its signature.</summary>
    public static As2Disposition IntegrityCheckFailed { get; } = Error("integrity-check-failed");

    /// <summary>The message is not signed or encrypted as agreed, or uses an algorithm that is not allowed.</summary>
    public static As2Disposition InsufficientMessageSecurity { get; } = Error("insufficient-message-security");

    /// <summary>The content could not be decompressed.</summary>
    public static As2Disposition DecompressionFailed { get; } = Error("decompression-failed");

    /// <summary>Anything else that stopped processing, malformed messages included.</summary>
    public static As2Disposition UnexpectedProcessingError { get; } = Error("unexpected-processing-error");

    /// <summary>A required receipt format is not supported.</summary>
    public static As2Disposition UnsupportedFormat { get; } = new(As2DispositionType.Failed, As2DispositionModifier.Failure, "unsupported format");

    /// <summary>None of the required MIC algorithms is supported.</summary>
    public static As2Disposition UnsupportedMicAlgorithms { get; } = new(As2DispositionType.Failed, As2DispositionModifier.Failure, "unsupported MIC-algorithms");

    /// <summary>Whether the partner took the message: processed, with no more than a warning.</summary>
    public bool IsSuccess => Type == As2DispositionType.Processed && Modifier is As2DispositionModifier.None or As2DispositionModifier.Warning;

    private static As2Disposition Error(string description) => new(As2DispositionType.Processed, As2DispositionModifier.Error, description);

    /// <summary>The field value, with an automatic disposition mode.</summary>
    public override string ToString()
    {
        string text = "automatic-action/MDN-sent-automatically; " + (Type == As2DispositionType.Processed ? "processed" : "failed");
        if (Modifier != As2DispositionModifier.None)
        {
            text += "/" + Modifier switch { As2DispositionModifier.Error => "error", As2DispositionModifier.Warning => "warning", _ => "failure" };
            text += Description is null ? string.Empty : ": " + Description;
        }

        return text;
    }

    internal static As2Disposition? Parse(string field)
    {
        int semicolon = field.IndexOf(';', StringComparison.Ordinal);
        if (semicolon < 0)
        {
            return null;
        }

        string rest = field[(semicolon + 1)..].Trim();
        int slash = rest.IndexOf('/', StringComparison.Ordinal);
        string typeText = (slash < 0 ? rest : rest[..slash]).Trim().ToUpperInvariant();
        As2DispositionType? type = typeText switch { "PROCESSED" => As2DispositionType.Processed, "FAILED" => As2DispositionType.Failed, _ => null };
        if (type is null)
        {
            return null;
        }

        if (slash < 0)
        {
            return new As2Disposition(type.Value);
        }

        string tail = rest[(slash + 1)..].Trim();
        int colon = tail.IndexOf(':', StringComparison.Ordinal);
        As2DispositionModifier? modifier = (colon < 0 ? tail : tail[..colon]).Trim().ToUpperInvariant() switch
        {
            "ERROR" => As2DispositionModifier.Error,
            "WARNING" => As2DispositionModifier.Warning,
            "FAILURE" => As2DispositionModifier.Failure,
            _ => null,
        };
        return modifier is null ? null : new As2Disposition(type.Value, modifier.Value, colon < 0 ? null : tail[(colon + 1)..].Trim());
    }
}

/// <summary>A message integrity check (RFC 4130 §7.3.1): the Received-Content-MIC of a receipt and what the sender expects there.</summary>
public sealed class MessageIntegrityCheck
{
    private readonly byte[] _digest;

    internal MessageIntegrityCheck(As2DigestAlgorithm algorithm, byte[] digest)
    {
        Algorithm = algorithm;
        _digest = digest;
    }

    /// <summary>The digest algorithm.</summary>
    public As2DigestAlgorithm Algorithm { get; }

    /// <summary>The digest.</summary>
    public ReadOnlyMemory<byte> Digest => _digest;

    /// <summary>Same algorithm and digest, compared in constant time.</summary>
    /// <param name="other">The other check.</param>
    public bool Matches(MessageIntegrityCheck? other) =>
        other is not null && other.Algorithm == Algorithm && CryptographicOperations.FixedTimeEquals(_digest, other._digest);

    /// <summary>The field value: base64 digest, comma, algorithm. Store it to check a receipt that arrives later.</summary>
    public override string ToString() => Convert.ToBase64String(_digest) + ", " + As2Algorithms.Name(Algorithm);

    /// <summary>Reads a field value written by <see cref="ToString"/> or by a partner.</summary>
    /// <param name="value">The value.</param>
    /// <param name="check">The check, when the value is one with a supported algorithm.</param>
    public static bool TryParse(string? value, out MessageIntegrityCheck? check)
    {
        check = null;
        int comma = value?.LastIndexOf(',') ?? -1;
        if (comma < 0 || value!.Length > 256 || As2Algorithms.FromName(value[(comma + 1)..]) is not { } algorithm)
        {
            return false;
        }

        byte[] digest = new byte[64];
        if (!Convert.TryFromBase64String(value[..comma].Trim(), digest, out int n))
        {
            return false;
        }

        check = new MessageIntegrityCheck(algorithm, digest[..n]);
        return true;
    }
}
