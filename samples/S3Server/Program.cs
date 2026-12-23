using System.Net;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.S3;
using RecursiveAI.OneFileTransfer.Tls;
using RecursiveAI.OneFileTransfer.Users;

// Clients sign with the access keys in users.json. A bucket is a folder: files/<user>/<bucket>.
var users = StaticUserProvider.FromJsonFile("users.json", Storage.Local("files"));

// The two buckets the S3StorageServer and SftpPull samples store into.
Directory.CreateDirectory("files/alice/uploads");
Directory.CreateDirectory("files/alice/inbound");

// A self-signed certificate, made in server.pem and server.key on the first run. Clients have to be told to trust server.pem.
using var tls = new TlsSettings(SelfSignedCertificate.LoadOrCreate("server.pem", "server.key"));

await using var server = S3Server.Listen(9100, tls, auth: users,
    onUpload: (user, path, stream) => Console.WriteLine($"{user.Name} uploaded {path}"),
    address: IPAddress.Loopback);

Console.WriteLine($"S3 on https://localhost:{server.LocalEndPoint.Port}. Ctrl+C stops.");
await server.RunAsync();
