using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Ftp;
using RecursiveAI.OneFileTransfer.Stores;
using RecursiveAI.OneFileTransfer.Tls;
using RecursiveAI.OneFileTransfer.Users;

// An FTPS round trip between the client and the server over loopback, under NativeAOT.
internal static class FtpSmoke
{
    public static async Task<bool> RunAsync()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=localhost", key, HashAlgorithmName.SHA256);
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName("localhost");
        request.CertificateExtensions.Add(names.Build());
        using X509Certificate2 certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddHours(1));
        using TlsSettings tls = TlsSettings.FromPem(certificate.ExportCertificatePem(), key.ExportPkcs8PrivateKeyPem());

        var storage = Storage.Memory();
        int uploads = 0;
        await using FtpServer server = FtpServer.Listen(
            0,
            tls,
            CallbackAuthenticator.Passwords((name, password) => password == "smoke-test" ? new User(name, storage) : null),
            (_, _) =>
            {
                uploads++;
                return default;
            },
            IPAddress.Loopback);
        await using FtpClient client = await FtpClient.ConnectAsync(new FtpClientSettings
        {
            Host = "127.0.0.1",
            Port = server.LocalEndPoint.Port,
            CertificateHostName = "localhost",
            TrustedRoots = [certificate],
            UserName = "smoke",
            Password = "smoke-test",
        });

        byte[] content = RandomNumberGenerator.GetBytes(200_000);
        await client.UploadAsync(new MemoryStream(content), "file");
        bool listed = (await client.ListAsync()) is [{ Name: "file", Length: 200_000 }];
        var into = new MemoryFileStore();
        await client.DownloadAsync("file", Storage.Custom(into).Resolve("copy"));
        var back = new MemoryStream();
        await into.DownloadAsync(VirtualPath.Parse("copy/file"), back);
        return listed && uploads == 1 && back.ToArray().AsSpan().SequenceEqual(content);
    }
}
