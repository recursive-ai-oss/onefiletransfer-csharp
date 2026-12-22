using System.Runtime.CompilerServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace RecursiveAI.OneFileTransfer.Tls;

/// <summary>Certificates as the platform's TLS can use them.</summary>
public static class TlsCertificates
{
    private static readonly ConditionalWeakTable<X509Certificate2, X509Certificate2> Stored = [];

    /// <summary>
    /// The certificates a TLS client is to offer. Windows cannot sign a handshake with a private key that exists only in memory,
    /// as <c>X509Certificate2.CreateFromPem</c> and <c>CertificateRequest.CreateSelfSigned</c> make, so there such a certificate
    /// is replaced by a copy reloaded through PKCS#12, which keeps the key in the user's key storage. One copy is made for each
    /// certificate object and lasts as long as it does. Elsewhere, and where nothing needs it, the argument is returned.
    /// </summary>
    /// <param name="certificates">The certificates, which stay the caller's; or null.</param>
    /// <exception cref="ArgumentException">On Windows, a key is only in memory and cannot be exported.</exception>
    public static X509CertificateCollection? ForClient(X509CertificateCollection? certificates)
    {
        if (certificates is null || !OperatingSystem.IsWindows())
        {
            return certificates;
        }

        var usable = new X509CertificateCollection();
        foreach (X509Certificate certificate in certificates)
        {
            usable.Add(certificate is X509Certificate2 { HasPrivateKey: true } own && HasMemoryOnlyKey(own)
                ? Stored.GetValue(own, static c => OperatingSystem.IsWindows() ? WithStoredKey(c) : c)
                : certificate);
        }

        return usable;
    }

    [SupportedOSPlatform("windows")]
    internal static bool HasMemoryOnlyKey(X509Certificate2 certificate)
    {
        using RSA? rsa = certificate.GetRSAPrivateKey();
        using ECDsa? ec = certificate.GetECDsaPrivateKey();
        return rsa is RSACng { Key.IsEphemeral: true } || ec is ECDsaCng { Key.IsEphemeral: true };
    }

    internal static X509Certificate2 WithStoredKey(X509Certificate2 certificate)
    {
        try
        {
            byte[] pkcs12 = certificate.Export(X509ContentType.Pkcs12);
            try
            {
                return X509CertificateLoader.LoadPkcs12(pkcs12, null);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(pkcs12);
            }
        }
        catch (CryptographicException e)
        {
            throw new ArgumentException(
                "Windows cannot use a private key that is only in memory for TLS, and this one cannot be exported to be stored.",
                nameof(certificate),
                e);
        }
    }
}
