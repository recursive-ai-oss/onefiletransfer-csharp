// Fetches a partner's outbox over FTPS. Try it against the FtpsServer sample.
using System.Security.Cryptography.X509Certificates;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Ftp;

await using var client = await FtpClient.ConnectAsync(new FtpClientSettings
{
    Host = "127.0.0.1",
    Port = 2121,
    UserName = "alice",
    Password = "sample-password", // The sample users' password. Take real ones from your secret store.
    // Only for a self-signed certificate like the sample's: trust exactly this one. Leave it out for a public certificate.
    TrustedRoots = [X509CertificateLoader.LoadCertificateFromFile("server.pem")],
});

// Files land in incoming/alice, the folder of the name we logged in with. Storage.S3 or any other storage works the same.
var result = await client.DownloadDirectoryAsync("outbox", Storage.Local("incoming"));
Console.WriteLine($"Fetched {result.Files} files, {result.BytesTransferred} bytes.");
