using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using RecursiveAI.OneFileTransfer.Tls;

namespace OneFileTransfer.Tests;

public sealed class SelfSignedCertificateTests : IDisposable
{
    private readonly string _directory = Directory.CreateTempSubdirectory("self-signed-").FullName;

    public void Dispose() => Directory.Delete(_directory, recursive: true);

    private string CertificatePath => Path.Combine(_directory, "pki", "server.pem");

    private string KeyPath => Path.Combine(_directory, "pki", "server.key");

    private X509Certificate2 LoadOrCreate(params string[] names) => SelfSignedCertificate.LoadOrCreate(CertificatePath, KeyPath, names);

    [Fact]
    public async Task AMissingPairIsMadeOnceAndAClientThatTrustsTheFileConnects()
    {
        using var tls = new TlsSettings(LoadOrCreate());
        string certificate = File.ReadAllText(CertificatePath);
        string key = File.ReadAllText(KeyPath);
        using X509Certificate2 again = LoadOrCreate("other.example");

        Assert.Equal(certificate, File.ReadAllText(CertificatePath));
        Assert.Equal(key, File.ReadAllText(KeyPath));
        Assert.Equal(tls.Certificate.Thumbprint, again.Thumbprint);
        Assert.True(again.HasPrivateKey);
        Assert.DoesNotContain("PRIVATE", certificate);
        Assert.Equal([KeyPath, CertificatePath], Directory.GetFiles(Path.GetDirectoryName(KeyPath)!).Order(StringComparer.Ordinal));
        if (!OperatingSystem.IsWindows())
        {
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(KeyPath));
            Assert.Equal(default, File.GetUnixFileMode(CertificatePath) & (UnixFileMode.GroupWrite | UnixFileMode.OtherWrite));
        }

        // Trusting that file alone, for the default names, is enough.
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var client = new TcpClient();
        await client.ConnectAsync((IPEndPoint)listener.LocalEndpoint);
        using TcpClient accepted = await listener.AcceptTcpClientAsync();
        listener.Stop();
        await using var serverStream = new SslStream(accepted.GetStream());
        await using var clientStream = new SslStream(client.GetStream());
        using X509Certificate2 trusted = X509CertificateLoader.LoadCertificateFromFile(CertificatePath);
        var policy = new X509ChainPolicy { TrustMode = X509ChainTrustMode.CustomRootTrust, RevocationMode = X509RevocationMode.NoCheck };
        policy.CustomTrustStore.Add(trusted);
        await Task.WhenAll(
            serverStream.AuthenticateAsServerAsync(tls.CreateServerOptions()),
            clientStream.AuthenticateAsClientAsync(new SslClientAuthenticationOptions { TargetHost = "localhost", CertificateChainPolicy = policy }));
        Assert.True(clientStream.IsAuthenticated);
    }

    [Fact]
    public void GivenNamesAreTheOnesTheCertificateIsFor()
    {
        using X509Certificate2 certificate = LoadOrCreate("files.example.test", "10.1.2.3");

        Assert.True(certificate.MatchesHostname("files.example.test"));
        Assert.True(certificate.MatchesHostname("10.1.2.3"));
        Assert.False(certificate.MatchesHostname("localhost"));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void HalfAPairIsRefusedAndNothingIsWritten(bool keepCertificate)
    {
        LoadOrCreate().Dispose();
        string kept = keepCertificate ? CertificatePath : KeyPath;
        string removed = keepCertificate ? KeyPath : CertificatePath;
        byte[] contents = File.ReadAllBytes(kept);
        File.Delete(removed);

        InvalidDataException refused = Assert.Throws<InvalidDataException>(() => LoadOrCreate());

        Assert.Contains(removed, refused.Message);
        Assert.False(File.Exists(removed));
        Assert.Equal(contents, File.ReadAllBytes(kept));
    }

    [Fact]
    public void FilesThatAreNotAPairAreRefusedAndLeftAlone()
    {
        LoadOrCreate().Dispose();
        string otherKey = Path.Combine(_directory, "other.key");
        SelfSignedCertificate.LoadOrCreate(Path.Combine(_directory, "other.pem"), otherKey).Dispose();
        File.Copy(otherKey, KeyPath, overwrite: true);
        Assert.Throws<InvalidDataException>(() => LoadOrCreate());

        File.WriteAllText(CertificatePath, "not a certificate");
        Assert.Throws<InvalidDataException>(() => LoadOrCreate());

        Assert.Equal("not a certificate", File.ReadAllText(CertificatePath));
        Assert.Equal(File.ReadAllText(otherKey), File.ReadAllText(KeyPath));
        Assert.Throws<ArgumentException>(() => SelfSignedCertificate.LoadOrCreate(KeyPath, KeyPath));
    }

    [Fact]
    public void AKeyOthersCanReadIsRefused()
    {
        if (OperatingSystem.IsWindows())
        {
            Assert.Skip("No permission bits.");
            return;
        }

        LoadOrCreate().Dispose();
        File.SetUnixFileMode(KeyPath, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.OtherRead);

        Assert.Throws<UnauthorizedAccessException>(() => LoadOrCreate());
    }
}
