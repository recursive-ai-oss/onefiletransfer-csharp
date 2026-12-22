using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Policy;
using RecursiveAI.OneCrypto.Wire.Cms;

namespace RecursiveAI.OneFileTransfer.As2;

/// <summary>Message digests for signatures and integrity checks. MD5 is not offered.</summary>
public enum As2DigestAlgorithm
{
    /// <summary>SHA-1. Legacy: a partner profile has to allow it by name.</summary>
    Sha1,

    /// <summary>SHA-256, the default.</summary>
    Sha256,

    /// <summary>SHA-384.</summary>
    Sha384,

    /// <summary>SHA-512.</summary>
    Sha512,
}

/// <summary>Content-encryption algorithms.</summary>
public enum As2ContentCipher
{
    /// <summary>Triple DES CBC. Legacy, and only for opening messages: it cannot be used to send.</summary>
    TripleDesCbc,

    /// <summary>AES-128 CBC.</summary>
    Aes128Cbc,

    /// <summary>AES-192 CBC.</summary>
    Aes192Cbc,

    /// <summary>AES-256 CBC, the default. Streams in bounded memory.</summary>
    Aes256Cbc,

    /// <summary>AES-128 GCM. Held in memory while it is sealed or opened.</summary>
    Aes128Gcm,

    /// <summary>AES-192 GCM. Held in memory while it is sealed or opened.</summary>
    Aes192Gcm,

    /// <summary>AES-256 GCM. Held in memory while it is sealed or opened.</summary>
    Aes256Gcm,
}

/// <summary>How the content key is encrypted to a partner's RSA certificate. EC certificates always use ECDH (RFC 5753).</summary>
public enum As2KeyTransport
{
    /// <summary>
    /// RSAES-PKCS1-v1_5 (RFC 3370), the default: the scheme AS2 products can be relied on to open. Incoming messages may
    /// always use it.
    /// </summary>
    Pkcs1V15,

    /// <summary>RSAES-OAEP with SHA-256 (RFC 3560). The stronger scheme; choose it for a partner known to open it.</summary>
    OaepSha256,
}

internal static class As2Algorithms
{
    // RFC 3279 §2.1 and RFC 5754 §2.
    private static readonly (As2DigestAlgorithm Digest, string Oid, string Name)[] Digests =
    [
        (As2DigestAlgorithm.Sha1, "1.3.14.3.2.26", "sha1"),
        (As2DigestAlgorithm.Sha256, "2.16.840.1.101.3.4.2.1", "sha-256"),
        (As2DigestAlgorithm.Sha384, "2.16.840.1.101.3.4.2.2", "sha-384"),
        (As2DigestAlgorithm.Sha512, "2.16.840.1.101.3.4.2.3", "sha-512"),
    ];

    public static string Oid(As2DigestAlgorithm d) => Digests[(int)d].Oid;

    /// <summary>The micalg token. RFC 4130 §7.4.3 spells SHA-1 <c>sha1</c>; RFC 8551 §3.5.3.2 gives the SHA-2 names.</summary>
    public static string Name(As2DigestAlgorithm d) => Digests[(int)d].Name;

    public static As2DigestAlgorithm? FromOid(string oid)
    {
        foreach (var d in Digests)
        {
            if (d.Oid == oid)
            {
                return d.Digest;
            }
        }

        return null;
    }

    /// <summary>Reads a micalg token in either spelling: with or without the hyphen, in any case.</summary>
    public static As2DigestAlgorithm? FromName(string name) => name.Trim().Replace("-", string.Empty, StringComparison.Ordinal).ToUpperInvariant() switch
    {
        "SHA1" => As2DigestAlgorithm.Sha1,
        "SHA256" => As2DigestAlgorithm.Sha256,
        "SHA384" => As2DigestAlgorithm.Sha384,
        "SHA512" => As2DigestAlgorithm.Sha512,
        _ => null,
    };

    public static HashAlgorithmName HashName(As2DigestAlgorithm d) => d switch
    {
        As2DigestAlgorithm.Sha1 => HashAlgorithmName.SHA1,
        As2DigestAlgorithm.Sha256 => HashAlgorithmName.SHA256,
        As2DigestAlgorithm.Sha384 => HashAlgorithmName.SHA384,
        _ => HashAlgorithmName.SHA512,
    };

    public static async Task<byte[]> HashAsync(As2DigestAlgorithm d, Stream content, CancellationToken cancellationToken)
    {
        using var hash = IncrementalHash.CreateHash(HashName(d));
        byte[] buffer = new byte[64 * 1024];
        int n;
        while ((n = await content.ReadAsync(buffer, cancellationToken).ConfigureAwait(false)) > 0)
        {
            hash.AppendData(buffer, 0, n);
        }

        return hash.GetHashAndReset();
    }

    public static string Oid(As2ContentCipher c) => c switch
    {
        As2ContentCipher.TripleDesCbc => "1.2.840.113549.3.7",
        As2ContentCipher.Aes128Cbc => CmsOids.Aes128Cbc,
        As2ContentCipher.Aes192Cbc => CmsOids.Aes192Cbc,
        As2ContentCipher.Aes256Cbc => CmsOids.Aes256Cbc,
        As2ContentCipher.Aes128Gcm => CmsOids.Aes128Gcm,
        As2ContentCipher.Aes192Gcm => CmsOids.Aes192Gcm,
        _ => CmsOids.Aes256Gcm,
    };

    public static As2ContentCipher? CipherFromOid(string oid)
    {
        foreach (As2ContentCipher c in Enum.GetValues<As2ContentCipher>())
        {
            if (Oid(c) == oid)
            {
                return c;
            }
        }

        return null;
    }

    public static bool IsAuthenticated(As2ContentCipher c) => c >= As2ContentCipher.Aes128Gcm;

    /// <summary>The library policy, with new SHA-1 signatures allowed for a partner that was configured to need them.</summary>
    public static CryptoPolicy SigningPolicy(As2DigestAlgorithm d) => d != As2DigestAlgorithm.Sha1
        ? CryptoPolicy.Standard
        : CryptoPolicy.Standard with
        {
            HashRules = [.. CryptoPolicy.Standard.HashRules.Select(static r => r.Name == "SHA-1" ? r with { RejectNew = false } : r)],
        };
}
