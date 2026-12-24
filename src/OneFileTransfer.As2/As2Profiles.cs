using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneFileTransfer.Limits;

namespace RecursiveAI.OneFileTransfer.As2;

/// <summary>
/// One of our certificates with its RSA or ECDSA private key, used to sign what we send and to open what is encrypted to us.
/// The certificate and key stay the caller's: dispose them after the profile is no longer in use.
/// <para>
/// An RSA private key that can be exported is also kept as bytes in this object's memory for as long as it lives, so that it
/// can be loaded in the way that evens out the timing of PKCS #1 v1.5 decryption. One that cannot is used where it is, and a
/// small difference in timing remains: partners should then encrypt to it with RSA-OAEP. <see cref="HasEvenDecryptionTiming"/>
/// tells which applies. A key in a token cannot be exported, and neither, on Windows and macOS, can one from a PKCS#12 file
/// loaded without <see cref="X509KeyStorageFlags.Exportable"/>, which <see cref="X509CertificateLoader"/> leaves out
/// unless asked: load such a file with <see cref="FromPkcs12File"/> or <see cref="FromPkcs12"/>.
/// </para>
/// <para>
/// Opening what is encrypted to an elliptic-curve certificate needs key agreement. Windows binds a certificate that may sign to
/// signing only, so there the key is exported and imported again for agreement, which its export policy has to allow:
/// <see cref="FromPkcs12File"/> and <see cref="FromPkcs12"/> load a PKCS#12 file so.
/// </para>
/// </summary>
public sealed class As2KeyPair
{
    private readonly X509Certificate2 _certificate;

    // The RSA private key in PKCS #8, or null when there is no RSA key or it cannot be exported. OneCrypto evens out the
    // timing of PKCS #1 v1.5 decryption only for a key it has loaded from bytes itself.
    private readonly byte[]? _rsaKey;

    /// <summary>Wraps a certificate that has its private key.</summary>
    /// <param name="certificate">An RSA or ECDSA certificate with a private key.</param>
    /// <exception cref="ArgumentException">
    /// There is no private key, it is of another kind, or it is an elliptic-curve key that cannot be used for key agreement.
    /// </exception>
    public As2KeyPair(X509Certificate2 certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        if (!certificate.HasPrivateKey)
        {
            throw new ArgumentException("The certificate has no private key.", nameof(certificate));
        }

        using RSA? rsa = certificate.GetRSAPrivateKey();
        using ECDsa? ec = certificate.GetECDsaPrivateKey();
        if (rsa is null && ec is null)
        {
            throw new ArgumentException("AS2 needs an RSA or ECDSA key.", nameof(certificate));
        }

        // Found out here and not at the first message a partner encrypts to us.
        if (rsa is null)
        {
            using ECDiffieHellman? agreement = KeyAgreement(certificate);
            if (agreement is null)
            {
                throw new ArgumentException(
                    "The elliptic-curve key cannot be used to decrypt: Windows needs it to be exportable. "
                    + "Load the certificate with X509KeyStorageFlags.Exportable, or use an RSA certificate.",
                    nameof(certificate));
            }
        }

        _certificate = certificate;
        _rsaKey = rsa is null ? null : Export(rsa);
        HasEvenDecryptionTiming = rsa is null || _rsaKey is not null;
        Parsed = Certificate.Parse(certificate.RawData);
    }

    /// <summary>
    /// Loads a certificate and its key from a PKCS#12 (.pfx) file, allowing the key to be exported in memory, which the even
    /// decryption timing and, on Windows, an elliptic-curve key need. The certificate is <see cref="PublicCertificate"/>;
    /// dispose it when the profile is no longer in use.
    /// </summary>
    /// <param name="path">The file.</param>
    /// <param name="password">Its password, or null.</param>
    /// <exception cref="CryptographicException">The file is not PKCS#12, or the password is wrong.</exception>
    /// <exception cref="ArgumentException">It holds no RSA or ECDSA private key.</exception>
    /// <exception cref="IOException">The file cannot be read.</exception>
    public static As2KeyPair FromPkcs12File(string path, string? password)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);
        return Own(X509CertificateLoader.LoadPkcs12FromFile(path, password, X509KeyStorageFlags.Exportable));
    }

    /// <summary>As <see cref="FromPkcs12File"/>, from the bytes of the file, for one kept in a secret store.</summary>
    /// <param name="pkcs12">The PKCS#12 data.</param>
    /// <param name="password">Its password, or null.</param>
    /// <exception cref="CryptographicException">The data is not PKCS#12, or the password is wrong.</exception>
    /// <exception cref="ArgumentException">It holds no RSA or ECDSA private key.</exception>
    public static As2KeyPair FromPkcs12(byte[] pkcs12, string? password)
    {
        ArgumentNullException.ThrowIfNull(pkcs12);
        return Own(X509CertificateLoader.LoadPkcs12(pkcs12, password, X509KeyStorageFlags.Exportable));
    }

    // A certificate loaded here is nobody else's to dispose if it turns out to be unusable.
    private static As2KeyPair Own(X509Certificate2 certificate)
    {
        try
        {
            return new As2KeyPair(certificate);
        }
        catch
        {
            certificate.Dispose();
            throw;
        }
    }

    /// <summary>
    /// False when the key is RSA and cannot be exported: a small difference in the timing of PKCS #1 v1.5 decryption then
    /// remains, and partners should encrypt to this certificate with RSA-OAEP. True otherwise.
    /// </summary>
    public bool HasEvenDecryptionTiming { get; }

    /// <summary>The certificate, to hand to partners.</summary>
    public X509Certificate2 PublicCertificate => _certificate;

    internal Certificate Parsed { get; }

    internal bool HasRsaKeyBytes => _rsaKey is not null;

    internal bool IsValidAt(DateTimeOffset at) => at >= Parsed.NotBefore && at <= Parsed.NotAfter;

    internal CmsSignerSpec Signer(As2DigestAlgorithm digest, out IDisposable key)
    {
        X509Signer signer;
        if (_certificate.GetRSAPrivateKey() is { } rsa)
        {
            signer = X509Signer.FromRsa(rsa, As2Algorithms.HashName(digest));
            key = rsa;
        }
        else
        {
            ECDsa ec = _certificate.GetECDsaPrivateKey()!;
            signer = X509Signer.FromECDsa(ec, As2Algorithms.HashName(digest));
            key = ec;
        }

        return new CmsSignerSpec { Certificate = Parsed, Signer = signer, DigestAlgorithm = As2Algorithms.Oid(digest) };
    }

    internal CmsDecryptionKey DecryptionKey(out IDisposable key)
    {
        // The certificate goes with the key, so that only the recipient entry naming it is opened.
        if (_rsaKey is not null)
        {
            LoadedItems loaded = Crypto.Load(_rsaKey);
            key = loaded;
            return CmsDecryptionKey.FromKey(loaded.PrivateKeys[0].Decryption!, Parsed);
        }

        // A key that stays where it is: in a token, or in a store that does not let it out.
        if (_certificate.GetRSAPrivateKey() is { } rsa)
        {
            key = rsa;
            return CmsDecryptionKey.FromRsa(rsa, Parsed);
        }

        ECDiffieHellman ec = KeyAgreement(_certificate)
            ?? throw new InvalidOperationException("The EC key cannot be used for key agreement.");
        key = ec;
        return CmsDecryptionKey.FromECDiffieHellman(ec, Parsed);
    }

    private static byte[]? Export(RSA rsa)
    {
        try
        {
            return rsa.ExportPkcs8PrivateKey();
        }
        catch (Exception e) when (e is CryptographicException or NotSupportedException)
        {
            return null;
        }
    }

    // Null when the certificate's elliptic-curve key cannot do key agreement.
    private static ECDiffieHellman? KeyAgreement(X509Certificate2 certificate)
    {
        if (certificate.GetECDiffieHellmanPrivateKey() is { } own)
        {
            return own;
        }

        using ECDsa? signing = certificate.GetECDsaPrivateKey();
        if (signing is null)
        {
            return null;
        }

        ECParameters parameters = default;
        try
        {
            parameters = signing.ExportParameters(includePrivateParameters: true);
            return ECDiffieHellman.Create(parameters);
        }
        catch (CryptographicException)
        {
            return null;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(parameters.D);
        }
    }
}

/// <summary>Our side of a trading relationship.</summary>
public sealed record As2Identity
{
    /// <summary>Our AS2 name (RFC 4130 §6.2).</summary>
    public required string Name { get; init; }

    /// <summary>
    /// Our certificates and keys, preferred first. The first one currently valid signs; all of them, expired ones included, open
    /// incoming messages, so a certificate can be rolled over without losing messages.
    /// </summary>
    public required IReadOnlyList<As2KeyPair> Keys { get; init; }

    /// <summary>
    /// The mail address put in Disposition-Notification-To. RFC 4130 §7.3 requires one and requires receivers to ignore it.
    /// </summary>
    public string MailAddress { get; init; } = "as2@example.invalid";

    /// <summary>
    /// An identity with one key, from PEM files. For a rollover, or a key that is not in a file, make the
    /// <see cref="As2KeyPair"/> objects yourself.
    /// </summary>
    /// <param name="name">Our AS2 name.</param>
    /// <param name="certificatePath">The certificate, PEM.</param>
    /// <param name="keyPath">The unencrypted private key, PEM; the certificate's file when null.</param>
    /// <exception cref="CryptographicException">The files do not hold a certificate and its key.</exception>
    /// <exception cref="IOException">A file cannot be read.</exception>
    public static As2Identity FromPemFiles(string name, string certificatePath, string? keyPath = null)
    {
        ArgumentException.ThrowIfNullOrEmpty(name);
        ArgumentException.ThrowIfNullOrEmpty(certificatePath);
        return new As2Identity { Name = name, Keys = [new As2KeyPair(X509Certificate2.CreateFromPemFile(certificatePath, keyPath))] };
    }
}

/// <summary>Where compression happens relative to signing (RFC 5402 §3).</summary>
public enum As2Compression
{
    /// <summary>No compression, the default.</summary>
    None,

    /// <summary>The payload is compressed, then signed.</summary>
    BeforeSigning,

    /// <summary>The signed message is compressed, then encrypted.</summary>
    AfterSigning,
}

/// <summary>The receipt (MDN) asked of a partner for what we send.</summary>
public enum As2ReceiptRequest
{
    /// <summary>No receipt.</summary>
    None,

    /// <summary>An unsigned receipt.</summary>
    UnsignedReceipt,

    /// <summary>A signed receipt, the default. It is the sender's proof of delivery.</summary>
    SignedReceipt,
}

/// <summary>
/// The agreement with one trading partner: who it is, which certificates are its own, how we send to it and what we require of
/// what it sends. The defaults sign and encrypt with SHA-256 and AES-256 and require both of the partner.
/// </summary>
public sealed record As2Partner
{
    /// <summary>The partner's AS2 name (RFC 4130 §6.2), compared case-sensitively.</summary>
    public required string Name { get; init; }

    /// <summary>
    /// The certificates the partner may sign with. A signature by any other certificate is refused, whatever it chains to; an
    /// expired or not yet valid one is refused too. List old and new together during a rollover.
    /// </summary>
    public required IReadOnlyList<X509Certificate2> SigningCertificates { get; init; }

    /// <summary>
    /// The certificates to encrypt to, preferred first: the first currently valid one is used. Empty means the signing
    /// certificates.
    /// </summary>
    public IReadOnlyList<X509Certificate2> EncryptionCertificates { get; init; } = [];

    /// <summary>
    /// The user whose storage receives the partner's files, looked up with a <see cref="Users.PartnerCredential"/>. Null, the
    /// default, means <see cref="Name"/>.
    /// </summary>
    public string? UserName { get; init; }

    /// <summary>
    /// The URLs this partner may ask us to post a delayed receipt to, each matched whole. Empty, the default, allows none: the
    /// URL comes from the message, and without this list anyone holding the partner's names could make the server connect
    /// anywhere.
    /// </summary>
    public IReadOnlyList<Uri> ReceiptDeliveryUrls { get; init; } = [];

    /// <summary>Where messages are sent. Used by <see cref="As2Client"/>.</summary>
    public Uri? Url { get; init; }

    /// <summary>Where the partner should post receipts later. Null, the default, asks for them in the response.</summary>
    public Uri? AsynchronousReceiptUrl { get; init; }

    /// <summary>Whether we sign. Default true.</summary>
    public bool Sign { get; init; } = true;

    /// <summary>Whether we encrypt. Default true.</summary>
    public bool Encrypt { get; init; } = true;

    /// <summary>Whether and where we compress. Default none.</summary>
    public As2Compression Compression { get; init; }

    /// <summary>The digest we sign with and ask receipts to use. Default SHA-256.</summary>
    public As2DigestAlgorithm Digest { get; init; } = As2DigestAlgorithm.Sha256;

    /// <summary>The cipher we encrypt with. Default AES-256 CBC.</summary>
    public As2ContentCipher Cipher { get; init; } = As2ContentCipher.Aes256Cbc;

    /// <summary>How the content key is encrypted to an RSA certificate. Default PKCS #1 v1.5, which partners can be relied on to open.</summary>
    public As2KeyTransport KeyTransport { get; init; }

    /// <summary>The receipt we ask for. Default signed.</summary>
    public As2ReceiptRequest Receipt { get; init; } = As2ReceiptRequest.SignedReceipt;

    /// <summary>Refuse an incoming message that is not signed. Default true. Turning it off accepts anyone who can reach the server.</summary>
    public bool RequireSigned { get; init; } = true;

    /// <summary>Refuse an incoming message that is not encrypted. Default true.</summary>
    public bool RequireEncrypted { get; init; } = true;

    /// <summary>The digests accepted from the partner, in messages and receipts. SHA-1 has to be added by name.</summary>
    public IReadOnlyList<As2DigestAlgorithm> AllowedDigests { get; init; } =
        [As2DigestAlgorithm.Sha256, As2DigestAlgorithm.Sha384, As2DigestAlgorithm.Sha512];

    /// <summary>The ciphers accepted from the partner. Triple DES has to be added by name.</summary>
    public IReadOnlyList<As2ContentCipher> AllowedCiphers { get; init; } =
    [
        As2ContentCipher.Aes128Cbc, As2ContentCipher.Aes192Cbc, As2ContentCipher.Aes256Cbc,
        As2ContentCipher.Aes128Gcm, As2ContentCipher.Aes192Gcm, As2ContentCipher.Aes256Gcm,
    ];

    /// <summary>A partner from its certificate file, with every other setting at its default. Use <c>with</c> to change one.</summary>
    /// <param name="name">The partner's AS2 name.</param>
    /// <param name="certificatePath">
    /// The partner's certificate, PEM. Only the first certificate in the file is taken, so that a file holding a chain does not
    /// make its authority a signer. During a rollover, list both in <see cref="SigningCertificates"/> yourself.
    /// </param>
    /// <param name="url">Where to send to; needed by <see cref="As2Client"/> only.</param>
    /// <exception cref="CryptographicException">The file holds no certificate.</exception>
    /// <exception cref="UriFormatException">The URL is not one.</exception>
    /// <exception cref="IOException">The file cannot be read.</exception>
    public static As2Partner FromPemFile(string name, string certificatePath, string? url = null)
    {
        ArgumentException.ThrowIfNullOrEmpty(name);
        ArgumentException.ThrowIfNullOrEmpty(certificatePath);
        var certificate = X509Certificate2.CreateFromPem(File.ReadAllText(certificatePath));
        return new As2Partner { Name = name, SigningCertificates = [certificate], Url = url is null ? null : new Uri(url) };
    }
}

/// <summary>Bounds on incoming and outgoing messages. All are on by default; sizes are bytes.</summary>
public sealed record As2Limits
{
    /// <summary>
    /// The largest HTTP body of an incoming message; 720 MiB, which a 512 MiB file fits in with a signature, encryption and
    /// base64 transfer encoding. A server also needs room for it and its decrypted copy among the
    /// unverified messages (<see cref="MaxUnverifiedBytesPerAddress"/>), so raise the two together.
    /// </summary>
    public long MaxMessageBytes { get; init; } = 720L * 1024 * 1024;

    /// <summary>
    /// What an AS2 server holds, in temporary files and memory, for all the messages whose signature has not verified yet,
    /// decrypted and decompressed copies included; 2 GiB. A message that finds no room is answered 503 with Retry-After. One
    /// that nothing ever vouches for, such as an unsigned one, counts until its request is over.
    /// </summary>
    public long MaxUnverifiedBytes { get; init; } = 2L * 1024 * 1024 * 1024;

    /// <summary>
    /// The most of <see cref="MaxUnverifiedBytes"/> one address may hold (an IPv6 /64 counts as one); 1.5 GiB. Partners behind
    /// one proxy share it.
    /// </summary>
    public long MaxUnverifiedBytesPerAddress { get; init; } = 1536L * 1024 * 1024;

    /// <summary>
    /// How long an AS2 server waits for one request to arrive whole; 1 hour. It is then dropped, so that a sender who trickles
    /// does not keep its room. <see cref="Timeout.InfiniteTimeSpan"/> turns this off.
    /// </summary>
    public TimeSpan MaxReceiveTime { get; init => field = Durations.Wait(value); } = TimeSpan.FromHours(1);

    /// <summary>The largest content any layer may decrypt or decompress to, which is what stops a compression bomb; 4 GiB.</summary>
    public long MaxContentBytes { get; init; } = 4L * 1024 * 1024 * 1024;

    /// <summary>
    /// How much larger than the message as received its content may be decompressed to before a signature has verified; 100
    /// times. It applies to compression around a signature and to unsigned messages, however they are encrypted: anyone can
    /// encrypt to our certificate. Content compressed inside a verified signature is bounded by <see cref="MaxContentBytes"/>
    /// only, as is content up to <see cref="UnverifiedExpansionAllowanceBytes"/>.
    /// </summary>
    public int MaxUnverifiedExpansionRatio { get; init; } = 100;

    /// <summary>
    /// Content up to this size may be decompressed before a signature has verified, whatever its ratio to the message; 16 MiB.
    /// It lets small documents that compress unusually well through.
    /// </summary>
    public long UnverifiedExpansionAllowanceBytes { get; init; } = 16L * 1024 * 1024;

    /// <summary>The largest AES-GCM message, which has to be held in memory; 256 MiB.</summary>
    public long MaxAuthenticatedEncryptionBytes { get; init; } = 256L * 1024 * 1024;

    /// <summary>The largest receipt; 1 MiB.</summary>
    public long MaxReceiptBytes { get; init; } = 1024 * 1024;

    /// <summary>The most attachments, or other parts of one multipart body; 100.</summary>
    public int MaxParts { get; init; } = 100;

    /// <summary>The most header bytes of one message or part; 64 KiB.</summary>
    public int MaxHeaderBytes { get; init; } = 64 * 1024;

    /// <summary>The most header fields of one message or part; 100.</summary>
    public int MaxHeaders { get; init; } = 100;
}

/// <summary>How messages are processed.</summary>
public sealed record As2Settings
{
    /// <summary>The bounds.</summary>
    public As2Limits Limits { get; init; } = new();

    /// <summary>
    /// Where content over <see cref="SpoolThresholdBytes"/> is held while a message is built or opened. It holds decrypted data,
    /// so use a directory only this service can read. Null means the system temporary directory. Files are created for the owner
    /// only and removed when the message is disposed.
    /// </summary>
    public string? SpoolDirectory { get; init; }

    /// <summary>Content up to this size stays in memory; 1 MiB.</summary>
    public int SpoolThresholdBytes { get; init; } = 1024 * 1024;

    /// <summary>The clock for certificate validity and dates.</summary>
    public TimeProvider TimeProvider { get; init; } = TimeProvider.System;

    internal static As2Settings Default { get; } = new();
}
