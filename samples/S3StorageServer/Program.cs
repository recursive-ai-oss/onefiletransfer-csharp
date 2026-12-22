using System.Net;
using System.Security.Cryptography.X509Certificates;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Ftp;
using RecursiveAI.OneFileTransfer.Stores;
using RecursiveAI.OneFileTransfer.Tls;
using RecursiveAI.OneFileTransfer.Users;

// A self-signed certificate, made in server.pem and server.key on the first run. Clients have to be told to trust server.pem.
using var tls = new TlsSettings(SelfSignedCertificate.LoadOrCreate("server.pem", "server.key"));

// alice's files are the objects under customers/alice/ in the bucket "uploads", bob's under customers/bob/.
// The S3Server sample stands in for S3 here. Its certificate is self-signed, so it is named as the one to trust. For AWS,
// leave out the settings and the endpoint: credentials then come from the usual AWS places.
// The keys are alice's from users.json.
var roots = new X509Certificate2Collection();
roots.ImportFromPemFile("server.pem");
var s3 = new S3ClientSettings
{
    Credentials = AwsCredentialProviders.Static("SAMPLEALICE", "sample-secret-alice-not-for-real-use"),
    TrustedRoots = roots,
};
var storage = Storage.S3("uploads", "customers/{user}", s3, endpoint: "https://127.0.0.1:9100");
var users = StaticUserProvider.FromJsonFile("users.json", storage);

await using var server = FtpServer.Listen(2121, tls, auth: users,
    onUpload: (user, path, stream) => Console.WriteLine($"{user.Name} uploaded {path}"),
    address: IPAddress.Loopback);

Console.WriteLine($"FTPS on {server.LocalEndPoint}. Ctrl+C stops.");
await server.RunAsync();
