using System.Net;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Ftp;
using RecursiveAI.OneFileTransfer.Tls;
using RecursiveAI.OneFileTransfer.Users;

using var tls = TlsSettings.FromPemFiles("server.pem", "server.key");

// alice's files are the objects under customers/alice/ in the bucket "uploads", bob's under customers/bob/.
// Credentials come from the usual AWS places: environment variables, ~/.aws, or the machine's role.
// The endpoint is a MinIO on this machine, over plain HTTP, which is only safe on loopback. For AWS, leave it out.
var storage = Storage.S3("uploads", "customers/{user}", endpoint: "http://127.0.0.1:9000");
var users = StaticUserProvider.FromJsonFile("users.json", storage);

await using var server = FtpServer.Listen(2121, tls, auth: users,
    onUpload: (user, path, stream) => Console.WriteLine($"{user.Name} uploaded {path}"),
    address: IPAddress.Loopback);

Console.WriteLine($"FTPS on {server.LocalEndPoint}. Ctrl+C stops.");
await server.RunAsync();
