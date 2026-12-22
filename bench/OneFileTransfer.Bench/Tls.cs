using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Threading.Tasks;

namespace OneFileTransfer.Bench;

/// <summary>The client's side of TLS, the same for both servers: one protocol version, one cipher suite, one pinned certificate.</summary>
internal sealed class Tls(X509Certificate2 pinned)
{
    private readonly Lock _gate = new();
    private readonly SortedSet<string> _negotiated = [];

    /// <summary>The protocol and cipher suite of every handshake since the last call.</summary>
    public string TakeNegotiated()
    {
        lock (_gate)
        {
            string seen = string.Join(", ", _negotiated);
            _negotiated.Clear();
            return seen;
        }
    }

    public SslClientAuthenticationOptions Options()
    {
        var options = new SslClientAuthenticationOptions
        {
            TargetHost = "localhost",
            // A client on macOS is not offered TLS 1.3 by default, so both sides are measured over 1.2 there.
            EnabledSslProtocols = OperatingSystem.IsMacOS() ? SslProtocols.Tls12 : SslProtocols.Tls13,
            RemoteCertificateValidationCallback = (_, certificate, _, _) =>
                certificate is not null && certificate.GetCertHashString() == pinned.GetCertHashString(),
        };

        // Only Linux lets a client choose the suite; elsewhere the output shows which one each side negotiated.
        if (OperatingSystem.IsLinux())
        {
            options.CipherSuitesPolicy = new CipherSuitesPolicy([TlsCipherSuite.TLS_AES_256_GCM_SHA384]);
        }

        return options;
    }

    public void Record(SslStream stream)
    {
        lock (_gate)
        {
            _negotiated.Add($"{stream.SslProtocol} {stream.NegotiatedCipherSuite}");
        }
    }

    public async Task<Stream> AuthenticateAsync(Stream inner)
    {
        var stream = new SslStream(inner);
        await stream.AuthenticateAsClientAsync(Options());
        Record(stream);
        return stream;
    }
}
