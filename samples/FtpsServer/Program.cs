using System.Net;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Ftp;
using RecursiveAI.OneFileTransfer.Tls;
using RecursiveAI.OneFileTransfer.Users;

// Run from the samples folder: the files named here are relative to it.
using var tls = TlsSettings.FromPemFiles("server.pem", "server.key");

// Each user in users.json gets a folder of their own: files/<name>.
var users = StaticUserProvider.FromJsonFile("users.json", Storage.Local("files"));

await using var server = FtpServer.Listen(2121, tls, auth: users,
    onUpload: (user, path, stream) => Console.WriteLine($"{user.Name} uploaded {path}, {stream.Length} bytes"),
    address: IPAddress.Loopback); // Leave this out to serve the network.

Console.WriteLine($"FTPS on {server.LocalEndPoint}. Ctrl+C stops.");
await server.RunAsync();
