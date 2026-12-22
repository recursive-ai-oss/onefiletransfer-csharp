using System.Net.Security;
using System.Runtime.Versioning;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace RecursiveAI.OneFileTransfer.Tls;

/// <summary>Whether a server asks TLS clients for a certificate.</summary>
public enum ClientCertificateMode
{
    /// <summary>Do not ask.</summary>
    None,

    /// <summary>Ask, and accept a client that has none.</summary>
    Request,

    /// <summary>Refuse the handshake without one.</summary>
    Require,
}

/// <summary>
/// The TLS setup servers share: the certificate and the protocol versions. TLS 1.2 and 1.3 only. It owns the certificate:
/// dispose it when the servers using it have stopped.
/// </summary>
public sealed class TlsSettings : IDisposable
{
    private readonly Lock _lock = new();
    private SslStreamCertificateContext? _context;

    // The certificate as handed over, where a reloaded copy is used in its place. The caller gave it up, so it is ours to dispose.
    private readonly X509Certificate2? _given;

    /// <summary>
    /// Uses a certificate that has its private key. Windows cannot serve TLS with a key that exists only in memory (as
    /// <c>CreateFromPem</c> and <c>CreateSelfSigned</c> make), so there such a certificate is reloaded through PKCS#12, which
    /// keeps the key in the user's key storage until this object is disposed; <see cref="Certificate"/> is then the reloaded
    /// copy.
    /// </summary>
    /// <param name="certificate">The server certificate. This object takes it over.</param>
    /// <param name="intermediates">Intermediate certificates to send with it.</param>
    /// <exception cref="ArgumentException">
    /// The certificate has no private key, or on Windows its key is only in memory and cannot be exported.
    /// </exception>
    public TlsSettings(X509Certificate2 certificate, X509Certificate2Collection? intermediates = null)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        if (!certificate.HasPrivateKey)
        {
            throw new ArgumentException("The certificate has no private key.", nameof(certificate));
        }

        if (OperatingSystem.IsWindows() && HasMemoryOnlyKey(certificate))
        {
            _given = certificate;
            certificate = WithStoredKey(certificate);
        }

        Certificate = certificate;
        Intermediates = intermediates;
    }

    /// <summary>The server certificate.</summary>
    public X509Certificate2 Certificate { get; }

    /// <summary>Intermediates sent in the handshake.</summary>
    public X509Certificate2Collection? Intermediates { get; }

    /// <summary>Whether to ask for a client certificate; no by default.</summary>
    public ClientCertificateMode ClientCertificates { get; init; }

    /// <summary>
    /// Decides whether a client certificate may complete the handshake. When null, its chain must validate against the system's
    /// trusted roots. A validator that accepts self-signed certificates leaves all checking to the authentication provider,
    /// which must then match the exact certificate.
    /// </summary>
    public RemoteCertificateValidationCallback? ClientCertificateValidator { get; init; }

    /// <summary>Loads a certificate and chain from a PKCS#12 (.pfx) file.</summary>
    public static TlsSettings FromPkcs12File(string path, string? password)
    {
        X509Certificate2Collection all = X509CertificateLoader.LoadPkcs12CollectionFromFile(path, password);
        return FromCollection(all);
    }

    /// <summary>
    /// Loads PEM files as ACME clients write them: the certificate file may hold the chain after the server certificate.
    /// </summary>
    /// <param name="certificatePath">The certificate (chain) file.</param>
    /// <param name="keyPath">The unencrypted private key file, or null if it is in the certificate file.</param>
    public static TlsSettings FromPemFiles(string certificatePath, string? keyPath = null)
    {
        ArgumentNullException.ThrowIfNull(certificatePath);
        return FromPem(File.ReadAllText(certificatePath), File.ReadAllText(keyPath ?? certificatePath));
    }

    /// <summary>Loads PEM text: a certificate, optionally followed by its chain, and an unencrypted private key.</summary>
    public static TlsSettings FromPem(string certificatePem, string keyPem)
    {
        ArgumentNullException.ThrowIfNull(certificatePem);
        ArgumentNullException.ThrowIfNull(keyPem);
        var chain = new X509Certificate2Collection();
        chain.ImportFromPem(certificatePem);
        var certificate = X509Certificate2.CreateFromPem(certificatePem, keyPem);
        // The first certificate in the file is the server's own.
        if (chain.Count > 0)
        {
            chain[0].Dispose();
            chain.RemoveAt(0);
        }

        return new TlsSettings(certificate, chain);
    }

    /// <summary>Finds a certificate with a private key in a certificate store.</summary>
    /// <exception cref="ArgumentException">No such certificate with a key.</exception>
    public static TlsSettings FromStore(string thumbprint, StoreName storeName = StoreName.My, StoreLocation storeLocation = StoreLocation.CurrentUser)
    {
        ArgumentException.ThrowIfNullOrEmpty(thumbprint);
        using var store = new X509Store(storeName, storeLocation);
        store.Open(OpenFlags.ReadOnly);
        foreach (X509Certificate2 found in store.Certificates.Find(X509FindType.FindByThumbprint, thumbprint, validOnly: false))
        {
            if (found.HasPrivateKey)
            {
                return new TlsSettings(found);
            }

            found.Dispose();
        }

        throw new ArgumentException("No certificate with a private key has that thumbprint.", nameof(thumbprint));
    }

    /// <summary>Options for <see cref="SslStream.AuthenticateAsServerAsync(SslServerAuthenticationOptions, CancellationToken)"/>.</summary>
    public SslServerAuthenticationOptions CreateServerOptions()
    {
        lock (_lock)
        {
            // Offline: a server must not fetch certificates over the network while starting.
            _context ??= SslStreamCertificateContext.Create(Certificate, Intermediates, offline: true);
        }

        return new SslServerAuthenticationOptions
        {
            ServerCertificateContext = _context,
            EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
            ClientCertificateRequired = ClientCertificates != ClientCertificateMode.None,
            RemoteCertificateValidationCallback = ClientCertificates == ClientCertificateMode.None ? null : Validate,
            AllowRenegotiation = false,
        };
    }

    /// <inheritdoc/>
    public void Dispose()
    {
        Certificate.Dispose();
        _given?.Dispose();
        if (Intermediates is not null)
        {
            foreach (X509Certificate2 intermediate in Intermediates)
            {
                intermediate.Dispose();
            }
        }
    }

    [SupportedOSPlatform("windows")]
    private static bool HasMemoryOnlyKey(X509Certificate2 certificate)
    {
        using RSA? rsa = certificate.GetRSAPrivateKey();
        using ECDsa? ec = certificate.GetECDsaPrivateKey();
        return rsa is RSACng { Key.IsEphemeral: true } || ec is ECDsaCng { Key.IsEphemeral: true };
    }

    private static X509Certificate2 WithStoredKey(X509Certificate2 certificate)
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
                "Windows cannot serve TLS with a private key that is only in memory, and this one cannot be exported to be stored.",
                nameof(certificate),
                e);
        }
    }

    private static TlsSettings FromCollection(X509Certificate2Collection all)
    {
        for (int i = 0; i < all.Count; i++)
        {
            if (all[i].HasPrivateKey)
            {
                X509Certificate2 leaf = all[i];
                all.RemoveAt(i);
                return new TlsSettings(leaf, all);
            }
        }

        foreach (X509Certificate2 certificate in all)
        {
            certificate.Dispose();
        }

        throw new ArgumentException("The file holds no certificate with a private key.");
    }

    private bool Validate(object sender, X509Certificate? certificate, X509Chain? chain, SslPolicyErrors errors)
    {
        if (certificate is null)
        {
            return ClientCertificates == ClientCertificateMode.Request;
        }

        return ClientCertificateValidator?.Invoke(sender, certificate, chain, errors) ?? errors == SslPolicyErrors.None;
    }
}
