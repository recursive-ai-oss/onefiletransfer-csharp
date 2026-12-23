using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Ftp;
using RecursiveAI.OneFileTransfer.WebDav;

namespace OneFileTransfer.Tests;

// A private authority also issues certificates to people and machines that are not servers. One of those, under the server's
// name, must not pass for the server.
public sealed class TrustedRootsUsageTests
{
    [Fact]
    public async Task AClientCertificateIsNotAcceptedAsTheFtpServers()
    {
        (X509Certificate2 root, X509Certificate2 leaf) = Issue();
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        Task server = ServeAsync(listener, leaf, "220 hello\r\n");

        await Assert.ThrowsAnyAsync<FileTransferException>(() => FtpClient.ConnectAsync(new FtpClientSettings
        {
            Host = "localhost",
            Port = ((IPEndPoint)listener.LocalEndpoint).Port,
            Security = FtpSecurity.ImplicitTls,
            TrustedRoots = [root],
            ReplyTimeout = TimeSpan.FromSeconds(2),
        }));
        Assert.False(await HandshakeCompletedAsync(server), "the client finished the handshake");
    }

    [Fact]
    public async Task AClientCertificateIsNotAcceptedAsTheWebDavServers()
    {
        (X509Certificate2 root, X509Certificate2 leaf) = Issue();
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        Task server = ServeAsync(listener, leaf, "HTTP/1.1 401 no\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");

        await Assert.ThrowsAnyAsync<FileTransferException>(() => WebDavClient.ConnectAsync(new WebDavClientSettings
        {
            Url = new Uri($"https://localhost:{((IPEndPoint)listener.LocalEndpoint).Port}/"),
            UserName = "alice",
            Password = "test-password",
            TrustedRoots = [root],
        }));
        Assert.False(await HandshakeCompletedAsync(server), "the client finished the handshake and could send the password");
    }

    // The same certificates made for a server are accepted, so the refusals above are about what the certificate is for.
    [Fact]
    public async Task AServerCertificateOfTheSameAuthorityIsAccepted()
    {
        (X509Certificate2 root, X509Certificate2 leaf) = Issue("1.3.6.1.5.5.7.3.1");
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        Task server = ServeAsync(listener, leaf, "220 hello\r\n");

        Task<FtpClient> client = FtpClient.ConnectAsync(new FtpClientSettings
        {
            Host = "localhost",
            Port = ((IPEndPoint)listener.LocalEndpoint).Port,
            Security = FtpSecurity.ImplicitTls,
            TrustedRoots = [root],
            ReplyTimeout = TimeSpan.FromSeconds(2),
        });

        Assert.True(await HandshakeCompletedAsync(server));
        await Assert.ThrowsAnyAsync<FileTransferException>(() => client);
    }

    // True if the client went on to send or wait for application data over the connection.
    private static async Task<bool> HandshakeCompletedAsync(Task server)
    {
        try
        {
            await server.WaitAsync(TimeSpan.FromSeconds(10));
            return true;
        }
        catch (Exception e) when (e is IOException or System.Security.Authentication.AuthenticationException)
        {
            return false;
        }
    }

    private static async Task ServeAsync(TcpListener listener, X509Certificate2 certificate, string say)
    {
        using TcpClient client = await listener.AcceptTcpClientAsync();
        await using var tls = new SslStream(client.GetStream());
        await tls.AuthenticateAsServerAsync(new SslServerAuthenticationOptions { ServerCertificate = certificate });
        await tls.WriteAsync(Encoding.ASCII.GetBytes(say));
        if (await tls.ReadAsync(new byte[1024]) == 0)
        {
            throw new IOException("The client left without sending anything.");
        }
    }

    private static (X509Certificate2 Root, X509Certificate2 Leaf) Issue(string usage = "1.3.6.1.5.5.7.3.2")
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        using ECDsa rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var rootRequest = new CertificateRequest("CN=private test authority", rootKey, HashAlgorithmName.SHA256);
        rootRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        using X509Certificate2 root = rootRequest.CreateSelfSigned(now.AddDays(-1), now.AddDays(2));

        using ECDsa leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var leafRequest = new CertificateRequest("CN=someone", leafKey, HashAlgorithmName.SHA256);
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName("localhost");
        leafRequest.CertificateExtensions.Add(names.Build());
        leafRequest.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid(usage)], false));
        using X509Certificate2 issued = leafRequest.Create(root, now.AddDays(-1), now.AddDays(1), [1, 2, 3, 4]);
        using X509Certificate2 withKey = issued.CopyWithPrivateKey(leafKey);

        return (X509CertificateLoader.LoadCertificate(root.RawData),
            X509CertificateLoader.LoadPkcs12(withKey.Export(X509ContentType.Pkcs12), null));
    }
}
