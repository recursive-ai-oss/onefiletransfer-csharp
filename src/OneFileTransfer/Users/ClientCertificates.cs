using System.Formats.Asn1;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace RecursiveAI.OneFileTransfer.Users;

/// <summary>
/// A certificate authority the operator trusts to vouch for client certificates. Only chains ending in one of its own roots
/// are accepted; the system's trust store plays no part, and nothing is downloaded to complete a chain.
/// </summary>
public sealed class ClientCertificateAuthority
{
    private readonly X509Certificate2Collection _roots = [];
    private readonly X509Certificate2Collection _intermediates = [];
    private readonly HashSet<string> _revoked = new(StringComparer.Ordinal);

    /// <summary>Creates the authority from its certificates.</summary>
    /// <param name="certificates">
    /// At least one self-signed CA certificate, the root, and any intermediates under it: only the client's own certificate
    /// reaches the provider, so intermediates must be listed here. They are copied.
    /// </param>
    /// <exception cref="ArgumentException">A certificate is not a CA certificate, or none is self-signed.</exception>
    public ClientCertificateAuthority(X509Certificate2Collection certificates)
    {
        ArgumentNullException.ThrowIfNull(certificates);
        foreach (X509Certificate2 certificate in certificates)
        {
            if (!certificate.Extensions.OfType<X509BasicConstraintsExtension>().Any(static e => e.CertificateAuthority))
            {
                throw new ArgumentException("Every certificate of an authority must be a CA certificate.", nameof(certificates));
            }

            bool selfSigned = certificate.SubjectName.RawData.AsSpan().SequenceEqual(certificate.IssuerName.RawData);
            (selfSigned ? _roots : _intermediates).Add(X509CertificateLoader.LoadCertificate(certificate.RawData));
        }

        if (_roots.Count == 0)
        {
            throw new ArgumentException("An authority needs a self-signed root certificate.", nameof(certificates));
        }
    }

    /// <summary>Loads an authority from a PEM file holding its root and any intermediates.</summary>
    /// <exception cref="ArgumentException">The file does not hold a usable authority.</exception>
    /// <exception cref="CryptographicException">A certificate in the file is damaged.</exception>
    public static ClientCertificateAuthority FromPemFile(string path, X509RevocationMode revocationMode = X509RevocationMode.NoCheck,
        IEnumerable<string>? revokedCertificates = null)
    {
        ArgumentNullException.ThrowIfNull(path);
        var certificates = new X509Certificate2Collection();
        certificates.ImportFromPemFile(path);
        return new ClientCertificateAuthority(certificates)
        {
            RevocationMode = revocationMode,
            RevokedCertificates = [.. revokedCertificates ?? []],
        };
    }

    /// <summary>
    /// Whether to consult revocation lists or OCSP, as the certificates say where to find them. The default is
    /// <see cref="X509RevocationMode.NoCheck"/>. With the other modes a certificate whose status cannot be established is
    /// refused, and <see cref="X509RevocationMode.Online"/> fetches over the network during a login.
    /// </summary>
    public X509RevocationMode RevocationMode { get; init; } = X509RevocationMode.NoCheck;

    /// <summary>SHA-256 fingerprints of certificates of this authority that are no longer accepted.</summary>
    /// <exception cref="FormatException">A value is not a SHA-256 fingerprint.</exception>
    public IReadOnlyList<string> RevokedCertificates
    {
        get => [.. _revoked];
        init
        {
            ArgumentNullException.ThrowIfNull(value);
            foreach (string fingerprint in value)
            {
                _revoked.Add(ClientCertificates.ParseFingerprint(fingerprint));
            }
        }
    }

    // The caller has already checked the certificate itself (ClientCertificates.IsUsable).
    internal bool Vouches(X509Certificate2 certificate, DateTimeOffset now)
    {
        if (_revoked.Contains(ClientCertificates.FingerprintOf(certificate)))
        {
            return false;
        }

        using var chain = new X509Chain();
        X509ChainPolicy policy = chain.ChainPolicy;
        policy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        policy.CustomTrustStore.AddRange(_roots);
        policy.ExtraStore.AddRange(_intermediates);
        policy.DisableCertificateDownloads = true;
        policy.RevocationMode = RevocationMode;
        policy.RevocationFlag = X509RevocationFlag.ExcludeRoot;
        policy.VerificationTime = now.LocalDateTime;
        policy.ApplicationPolicy.Add(new Oid(ClientCertificates.ClientAuthentication));
        try
        {
            return chain.Build(certificate)
                && chain.ChainElements.Count > 1
                && _roots.Any(root => root.RawData.AsSpan().SequenceEqual(chain.ChainElements[^1].Certificate.RawData));
        }
        catch (CryptographicException)
        {
            return false;
        }
        finally
        {
            foreach (X509ChainElement element in chain.ChainElements)
            {
                element.Certificate.Dispose();
            }
        }
    }
}

/// <summary>
/// One way a client certificate identifies a user: exactly this certificate, or a name in a certificate that a given authority
/// issued. A name is never enough without its authority. Every match also requires the certificate to be within its validity
/// dates, to list client authentication in its extended key usage, and not to be a CA certificate.
/// </summary>
public sealed class CertificateMatch
{
    private readonly Func<X509Certificate2, DateTimeOffset, bool> _matches;

    private CertificateMatch(Func<X509Certificate2, DateTimeOffset, bool> matches) => _matches = matches;

    /// <summary>
    /// Exactly the certificate with this SHA-256 fingerprint (64 hex digits, colons allowed), whoever issued it, self-signed
    /// included. No chain or revocation check applies: to withdraw it, remove the match.
    /// </summary>
    /// <exception cref="FormatException">Not a SHA-256 fingerprint.</exception>
    public static CertificateMatch Fingerprint(string sha256)
    {
        string expected = ClientCertificates.ParseFingerprint(sha256);
        return new((certificate, _) => ClientCertificates.FingerprintOf(certificate) == expected);
    }

    /// <summary>
    /// A certificate of <paramref name="authority"/> with exactly this subject, such as <c>CN=alice, O=Example</c>: the same
    /// attributes with the same values in the same order.
    /// </summary>
    /// <exception cref="CryptographicException">The text is not a distinguished name.</exception>
    public static CertificateMatch Subject(ClientCertificateAuthority authority, string distinguishedName)
    {
        ArgumentException.ThrowIfNullOrEmpty(distinguishedName);
        List<(string?, string?)> expected = Attributes(new X500DistinguishedName(distinguishedName));
        if (expected.Count == 0)
        {
            throw new CryptographicException("The distinguished name is empty.");
        }

        return Named(authority, certificate => Attributes(certificate.SubjectName).SequenceEqual(expected));
    }

    /// <summary>A certificate of <paramref name="authority"/> with this DNS name among its subject alternative names.</summary>
    public static CertificateMatch DnsName(ClientCertificateAuthority authority, string name) =>
        AlternativeName(authority, 2, name, static (found, expected) => string.Equals(found, expected, StringComparison.OrdinalIgnoreCase));

    /// <summary>A certificate of <paramref name="authority"/> with this e-mail address among its subject alternative names.</summary>
    public static CertificateMatch EmailAddress(ClientCertificateAuthority authority, string address) =>
        AlternativeName(authority, 1, address, static (found, expected) =>
        {
            // RFC 5280 §7.5: the domain is compared without case, the local part exactly.
            int at = expected.LastIndexOf('@') + 1;
            return found.Length == expected.Length
                && found.AsSpan(0, at).SequenceEqual(expected.AsSpan(0, at))
                && found.AsSpan(at).Equals(expected.AsSpan(at), StringComparison.OrdinalIgnoreCase);
        });

    /// <summary>A certificate of <paramref name="authority"/> with this URI among its subject alternative names.</summary>
    public static CertificateMatch UniformResourceIdentifier(ClientCertificateAuthority authority, string uri) =>
        AlternativeName(authority, 6, uri, static (found, expected) => string.Equals(found, expected, StringComparison.Ordinal));

    internal bool Matches(X509Certificate2 certificate, DateTimeOffset now) => _matches(certificate, now);

    private static CertificateMatch Named(ClientCertificateAuthority authority, Func<X509Certificate2, bool> hasName)
    {
        ArgumentNullException.ThrowIfNull(authority);
        return new((certificate, now) => hasName(certificate) && authority.Vouches(certificate, now));
    }

    // RFC 5280 §4.2.1.6: rfc822Name [1], dNSName [2] and uniformResourceIdentifier [6] are IA5Strings.
    private static CertificateMatch AlternativeName(
        ClientCertificateAuthority authority, int tag, string expected, Func<string, string, bool> equal)
    {
        ArgumentException.ThrowIfNullOrEmpty(expected);
        return Named(authority, certificate =>
        {
            if (certificate.Extensions["2.5.29.17"] is not { } extension)
            {
                return false;
            }

            try
            {
                AsnReader names = new AsnReader(extension.RawData, AsnEncodingRules.DER).ReadSequence();
                var wanted = new Asn1Tag(TagClass.ContextSpecific, tag);
                while (names.HasData)
                {
                    if (!names.PeekTag().HasSameClassAndValue(wanted))
                    {
                        names.ReadEncodedValue();
                    }
                    else if (equal(names.ReadCharacterString(UniversalTagNumber.IA5String, wanted), expected))
                    {
                        return true;
                    }
                }
            }
            catch (AsnContentException)
            {
            }

            return false;
        });
    }

    // Compared attribute by attribute, so that the string types the issuer chose do not matter.
    private static List<(string?, string?)> Attributes(X500DistinguishedName name)
    {
        var attributes = new List<(string?, string?)>();
        foreach (X500RelativeDistinguishedName part in name.EnumerateRelativeDistinguishedNames(reversed: false))
        {
            // A multi-valued part matches nothing.
            attributes.Add(part.HasMultipleElements
                ? (null, Convert.ToHexString(part.RawData.Span))
                : (part.GetSingleElementType().Value, part.GetSingleElementValue()));
        }

        return attributes;
    }
}

/// <summary>Client-certificate logins decided by your own code, for certificates that a named authority vouches for.</summary>
public sealed class ClientCertificateUserProvider : IUserAuthenticator
{
    private readonly ClientCertificateAuthority _authority;
    private readonly Func<X509Certificate2, string?, CancellationToken, ValueTask<User?>> _map;

    /// <summary>Creates the provider.</summary>
    /// <param name="authority">Who may issue the certificates.</param>
    /// <param name="map">
    /// The user of a certificate, or null. It is only given certificates that have passed every check, with the user name the
    /// peer asked for, if any; a user of another name is refused.
    /// </param>
    public ClientCertificateUserProvider(
        ClientCertificateAuthority authority,
        Func<X509Certificate2, string?, CancellationToken, ValueTask<User?>> map)
    {
        ArgumentNullException.ThrowIfNull(authority);
        ArgumentNullException.ThrowIfNull(map);
        _authority = authority;
        _map = map;
    }

    /// <summary>The clock validity dates are judged by.</summary>
    public TimeProvider TimeProvider { get; init; } = TimeProvider.System;

    /// <inheritdoc/>
    public async ValueTask<User?> AuthenticateAsync(Credential credential, TransferConnection connection, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(credential);
        DateTimeOffset now = TimeProvider.GetUtcNow();
        if (credential is not ClientCertificateCredential { Certificate: var certificate } offered
            || !ClientCertificates.IsUsable(certificate, now)
            || !_authority.Vouches(certificate, now))
        {
            return null;
        }

        User? user = await _map(certificate, offered.UserName, cancellationToken).ConfigureAwait(false);
        return offered.UserName is null || string.Equals(user?.Name, offered.UserName, StringComparison.Ordinal) ? user : null;
    }
}

/// <summary>Checks common to every client-certificate login.</summary>
internal static class ClientCertificates
{
    public const string ClientAuthentication = "1.3.6.1.5.5.7.3.2";

    public static string FingerprintOf(X509Certificate2 certificate) => certificate.GetCertHashString(HashAlgorithmName.SHA256);

    public static string ParseFingerprint(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        string hex = text.Replace(":", "", StringComparison.Ordinal).ToUpperInvariant();
        return hex.Length == 64 && hex.All(char.IsAsciiHexDigit)
            ? hex
            : throw new FormatException("A certificate fingerprint is the 64 hex digits of its SHA-256 hash.");
    }

    /// <summary>Validity dates, client-authentication usage, and not a CA. The handshake has proved possession.</summary>
    public static bool IsUsable(X509Certificate2 certificate, DateTimeOffset now)
    {
        try
        {
            const X509KeyUsageFlags Signing = X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyAgreement;
            return now.UtcDateTime >= certificate.NotBefore.ToUniversalTime()
                && now.UtcDateTime <= certificate.NotAfter.ToUniversalTime()
                && certificate.Extensions.OfType<X509EnhancedKeyUsageExtension>()
                    .Any(static e => e.EnhancedKeyUsages.Cast<Oid>().Any(static o => o.Value == ClientAuthentication))
                && certificate.Extensions.OfType<X509KeyUsageExtension>().All(static e => (e.KeyUsages & Signing) != 0)
                && !certificate.Extensions.OfType<X509BasicConstraintsExtension>().Any(static e => e.CertificateAuthority);
        }
        catch (CryptographicException)
        {
            return false;
        }
    }
}
