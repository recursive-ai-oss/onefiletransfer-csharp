using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace RecursiveAI.OneFileTransfer.Users;

/// <summary>
/// Makes and checks password hashes: PBKDF2 (RFC 8018) written as a PHC string (https://c2sp.org/phc-strings), such as
/// <c>$pbkdf2-sha256$i=600000$&lt;salt&gt;$&lt;hash&gt;</c>. The string carries the hash function, the iteration count and the
/// salt, so the defaults can rise later and older strings still verify.
/// </summary>
public static class PasswordHash
{
    /// <summary>
    /// The iterations <see cref="Create"/> uses with SHA-256, the default. From the OWASP Password Storage Cheat Sheet.
    /// </summary>
    public const int DefaultIterations = 600_000;

    /// <summary>The iterations <see cref="Create"/> uses with SHA-512, from the same source.</summary>
    public const int DefaultSha512Iterations = 220_000;

    /// <summary>
    /// The most iterations a hash string may ask for. Every login costs that much work, so a mistyped count must not be able to
    /// stall a server.
    /// </summary>
    public const int MaxIterations = 10_000_000;

    /// <summary>The longest password that can be hashed or will be accepted, in characters.</summary>
    public const int MaxPasswordLength = 4096;

    private const int SaltLength = 16;

    /// <summary>Hashes a password with a new random salt.</summary>
    /// <param name="password">The password. Its UTF-8 bytes are hashed as they are, with no Unicode normalisation.</param>
    /// <param name="iterations">The iteration count; null takes the default for the hash function.</param>
    /// <param name="hashAlgorithm">SHA-256 (the default) or SHA-512.</param>
    /// <returns>The hash string. It does not reveal the password, but it lets one be guessed offline: keep it private.</returns>
    /// <exception cref="ArgumentException">
    /// The password is empty, too long or not valid Unicode, or the hash function is not one of the two.
    /// </exception>
    /// <exception cref="ArgumentOutOfRangeException">The iteration count is below 1 or over <see cref="MaxIterations"/>.</exception>
    public static string Create(string password, int? iterations = null, HashAlgorithmName? hashAlgorithm = null)
    {
        ArgumentException.ThrowIfNullOrEmpty(password);
        HashAlgorithmName algorithm = hashAlgorithm ?? HashAlgorithmName.SHA256;
        bool sha512 = algorithm == HashAlgorithmName.SHA512;
        if (!sha512 && algorithm != HashAlgorithmName.SHA256)
        {
            throw new ArgumentException("Only SHA-256 and SHA-512 are supported.", nameof(hashAlgorithm));
        }

        int count = iterations ?? (sha512 ? DefaultSha512Iterations : DefaultIterations);
        ArgumentOutOfRangeException.ThrowIfLessThan(count, 1, nameof(iterations));
        ArgumentOutOfRangeException.ThrowIfGreaterThan(count, MaxIterations, nameof(iterations));
        byte[] bytes = TryEncodePassword(password) ??
            throw new ArgumentException("The password is too long or is not valid Unicode.", nameof(password));
        byte[] salt = RandomNumberGenerator.GetBytes(SaltLength);
        byte[] hash = Rfc2898DeriveBytes.Pbkdf2(bytes, salt, count, algorithm, sha512 ? 64 : 32);
        CryptographicOperations.ZeroMemory(bytes);
        return string.Create(
            CultureInfo.InvariantCulture,
            $"${(sha512 ? ParsedPasswordHash.Sha512Id : ParsedPasswordHash.Sha256Id)}$i={count}${ToB64(salt)}${ToB64(hash)}");
    }

    /// <summary>
    /// Whether the password matches the hash string. The comparison takes the same time wherever the two differ; the work, and
    /// so the time, depends on the iteration count in the string.
    /// </summary>
    /// <exception cref="FormatException">The string is not a hash this library reads. The message does not repeat it.</exception>
    public static bool Verify(string password, string hash)
    {
        ArgumentNullException.ThrowIfNull(password);
        ArgumentNullException.ThrowIfNull(hash);
        if (!ParsedPasswordHash.TryParse(hash, out ParsedPasswordHash? parsed, out string? reason))
        {
            throw new FormatException(reason);
        }

        byte[]? bytes = TryEncodePassword(password);
        return bytes is not null && parsed.Matches(bytes);
    }

    /// <summary>The password as UTF-8, or null when it is too long or has an unpaired surrogate.</summary>
    internal static byte[]? TryEncodePassword(string password)
    {
        if (password.Length > MaxPasswordLength)
        {
            return null;
        }

        try
        {
            // Strict, so that two different strings can never hash alike.
            return new UTF8Encoding(false, throwOnInvalidBytes: true).GetBytes(password);
        }
        catch (EncoderFallbackException)
        {
            return null;
        }
    }

    // PHC "B64": standard base64 without the padding.
    private static string ToB64(byte[] bytes) => Convert.ToBase64String(bytes).TrimEnd('=');
}

/// <summary>A hash string taken apart.</summary>
internal sealed class ParsedPasswordHash
{
    public const string Sha256Id = "pbkdf2-sha256";
    public const string Sha512Id = "pbkdf2-sha512";

    // NIST SP 800-63B asks for at least 32 bits of salt.
    private const int MinSaltLength = 4;
    private const int MaxSaltLength = 64;

    private readonly byte[] _salt;
    private readonly byte[] _hash;

    private ParsedPasswordHash(bool isSha512, int iterations, byte[] salt, byte[] hash)
    {
        IsSha512 = isSha512;
        Iterations = iterations;
        _salt = salt;
        _hash = hash;
    }

    public bool IsSha512 { get; }

    public int Iterations { get; }

    public HashAlgorithmName Algorithm => IsSha512 ? HashAlgorithmName.SHA512 : HashAlgorithmName.SHA256;

    /// <summary>
    /// The cost in iterations of one output block. PBKDF2 repeats all its iterations for every block of output (RFC 8018 §5.2).
    /// </summary>
    public long Work => (long)Iterations * (_hash.Length / (IsSha512 ? 64 : 32));

    public bool Matches(byte[] password) =>
        CryptographicOperations.FixedTimeEquals(
            Rfc2898DeriveBytes.Pbkdf2(password, _salt, Iterations, Algorithm, _hash.Length),
            _hash);

    /// <summary>Parses a hash string. The reason for a refusal never repeats any of the input.</summary>
    public static bool TryParse(
        string text,
        [NotNullWhen(true)] out ParsedPasswordHash? parsed,
        [NotNullWhen(false)] out string? reason)
    {
        parsed = null;

        // $<id>$i=<iterations>$<salt>$<hash>
        string[] parts = text.Length <= 256 ? text.Split('$') : [];
        if (parts.Length != 5 || parts[0].Length != 0 || parts[1] is not (Sha256Id or Sha512Id))
        {
            reason = "not a password hash of the form $pbkdf2-sha256$i=<iterations>$<salt>$<hash> (or pbkdf2-sha512); "
                + "make one with PasswordHash.Create";
            return false;
        }

        bool sha512 = parts[1] == Sha512Id;
        if (!parts[2].StartsWith("i=", StringComparison.Ordinal)
            || parts[2].Length < 3
            || parts[2][2] == '0'
            || !int.TryParse(parts[2].AsSpan(2), NumberStyles.None, CultureInfo.InvariantCulture, out int iterations)
            || iterations > PasswordHash.MaxIterations)
        {
            reason = string.Create(
                CultureInfo.InvariantCulture,
                $"the iteration count of the password hash must be i=1 to i={PasswordHash.MaxIterations}");
            return false;
        }

        byte[]? salt = FromB64(parts[3]);
        byte[]? hash = FromB64(parts[4]);
        if (salt is null || salt.Length is < MinSaltLength or > MaxSaltLength)
        {
            reason = "the salt of the password hash is damaged";
            return false;
        }

        // Only whole digest lengths: a shorter string is one that was cut off.
        if (hash is null || (hash.Length != (sha512 ? 64 : 32) && hash.Length != 64))
        {
            reason = "the password hash is damaged or cut off";
            return false;
        }

        parsed = new ParsedPasswordHash(sha512, iterations, salt, hash);
        reason = null;
        return true;
    }

    private static byte[]? FromB64(string text)
    {
        if (text.Length % 4 == 1)
        {
            return null;
        }

        foreach (char c in text)
        {
            if (!char.IsAsciiLetterOrDigit(c) && c is not ('+' or '/'))
            {
                return null;
            }
        }

        var bytes = new byte[text.Length * 3 / 4];
        return Convert.TryFromBase64String(text.PadRight((text.Length + 3) / 4 * 4, '='), bytes, out int written)
            && written == bytes.Length
            ? bytes
            : null;
    }
}
