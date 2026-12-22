using System.Net.Security;
using System.Security.Authentication;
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

    /// <summary>
    /// Uses a certificate that has its private key. On Windows the key must not be an in-memory one (as
    /// <c>CreateFromPem</c> and <c>CreateSelfSigned</c> make); <see cref="FromPem"/> handles that itself.
    /// </summary>
    /// <param name="certificate">The server certificate. This object takes it over.</param>
    /// <param name="intermediates">Intermediate certificates to send with it.</param>
    /// <exception cref="ArgumentException">The certificate has no private key.</exception>
    public TlsSettings(X509Certificate2 certificate, X509Certificate2Collection? intermediates = null)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        if (!certificate.HasPrivateKey)
        {
            throw new ArgumentException("The certificate has no private key.", nameof(certificate));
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
        if (OperatingSystem.IsWindows())
        {
            // SChannel cannot use a key that exists only in memory, so it goes through a PKCS#12 round trip.
            using X509Certificate2 ephemeral = certificate;
            certificate = X509CertificateLoader.LoadPkcs12(ephemeral.Export(X509ContentType.Pkcs12), null);
        }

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
        if (Intermediates is not null)
        {
            foreach (X509Certificate2 intermediate in Intermediates)
            {
                intermediate.Dispose();
            }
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
