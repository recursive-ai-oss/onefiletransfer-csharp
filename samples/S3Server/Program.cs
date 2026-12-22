using System.Net;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.S3;
using RecursiveAI.OneFileTransfer.Tls;
using RecursiveAI.OneFileTransfer.Users;

using var tls = TlsSettings.FromPemFiles("server.pem", "server.key");

// Clients sign with the access keys in users.json. A bucket is a folder: files/<user>/<bucket>.
var users = StaticUserProvider.FromJsonFile("users.json", Storage.Local("files"));

await using var server = S3Server.Listen(9100, tls, users,
    onUpload: (upload, cancel) =>
    {
        Console.WriteLine($"{upload.User.Name} uploaded {upload.Path}");
        return ValueTask.CompletedTask;
    },
    address: IPAddress.Loopback);

Console.WriteLine($"S3 on https://localhost:{server.LocalEndPoint.Port}. Ctrl+C stops.");
await Task.Delay(Timeout.Infinite);
