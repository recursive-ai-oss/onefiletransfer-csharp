using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using RecursiveAI.OneFileTransfer.Tls;

namespace OneFileTransfer.Tests;

public class TlsTests
{
    [Fact]
    public async Task ACertificateFromPemServesAHandshakeAndClientCertificatesAreChecked()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=test certificate", key, HashAlgorithmName.SHA256);
        using X509Certificate2 certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddHours(1));
        string path = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName());
        await File.WriteAllTextAsync(path, certificate.ExportCertificatePem() + "\n" + key.ExportPkcs8PrivateKeyPem());
        try
        {
            using TlsSettings plain = TlsSettings.FromPemFiles(path);
            Assert.Equal(certificate.Thumbprint, plain.Certificate.Thumbprint);
            Assert.Empty(plain.Intermediates!);
            Assert.True((await HandshakeAsync(plain, clientCertificate: null)).Item1);

            // A self-signed client certificate does not validate unless the operator says so.
            using TlsSettings strict = TlsSettings.FromPemFiles(path);

            // The client presents the reloaded certificate: Windows cannot sign with a key that only exists in memory.
            X509Certificate2 offered = plain.Certificate;
            var required = new TlsSettings(strict.Certificate) { ClientCertificates = ClientCertificateMode.Require };
            Assert.False((await HandshakeAsync(required, clientCertificate: null)).Item1);
            Assert.False((await HandshakeAsync(required, offered)).Item1);
            var mapped = new TlsSettings(strict.Certificate)
            {
                ClientCertificates = ClientCertificateMode.Require,
                ClientCertificateValidator = (_, presented, _, _) => presented!.GetCertHashString() == certificate.Thumbprint,
            };
            Assert.True((await HandshakeAsync(mapped, offered)).Item1);
        }
        finally
        {
            File.Delete(path);
        }
    }

    private static async Task<(bool, SslProtocols)> HandshakeAsync(TlsSettings settings, X509Certificate2? clientCertificate)
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var client = new TcpClient();

        // A handshake that stalls fails the test instead of hanging the run.
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        Task connect = client.ConnectAsync((IPEndPoint)listener.LocalEndpoint);
        using TcpClient accepted = await listener.AcceptTcpClientAsync();
        await connect;
        await using var server = new SslStream(accepted.GetStream());
        string expected = settings.Certificate.Thumbprint;
        await using var peer = new SslStream(client.GetStream(), false, (_, presented, _, _) => presented!.GetCertHashString() == expected);
        Task clientSide = peer.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
        {
            TargetHost = "test",
            ClientCertificates = clientCertificate is null ? null : [clientCertificate],
        }, limit.Token);
        try
        {
            await server.AuthenticateAsServerAsync(settings.CreateServerOptions(), limit.Token);
            await clientSide;
            return (true, server.SslProtocol);
        }
        catch (AuthenticationException)
        {
            accepted.Close();
            try
            {
                await clientSide;
            }
            catch (Exception e) when (e is AuthenticationException or IOException)
            {
            }

            return (false, SslProtocols.None);
        }
    }
}
