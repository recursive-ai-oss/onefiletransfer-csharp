using System.Net;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Ftp;
using RecursiveAI.OneFileTransfer.Stores;
using RecursiveAI.OneFileTransfer.Tls;
using RecursiveAI.OneFileTransfer.Users;

using var tls = TlsSettings.FromPemFiles("server.pem", "server.key");

// For AWS, leave the settings out. These point at a MinIO on this machine, over plain HTTP, which is only safe on loopback.
var s3 = new S3ClientSettings { Endpoint = new Uri("http://127.0.0.1:9000") };

// alice's files are the objects under customers/alice/ in the bucket "uploads", bob's under customers/bob/.
// Credentials come from the usual AWS places: environment variables, ~/.aws, or the machine's role.
var storage = Storage.S3("uploads", "customers/{user}", s3);
var users = StaticUserProvider.FromJsonFile("users.json", storage);

await using var server = FtpServer.Listen(2121, tls, users,
    onUpload: (upload, cancel) =>
    {
        Console.WriteLine($"{upload.User.Name} uploaded {upload.Path}");
        return ValueTask.CompletedTask;
    },
    address: IPAddress.Loopback);

Console.WriteLine($"FTPS on {server.LocalEndPoint}. Ctrl+C stops.");
await Task.Delay(Timeout.Infinite);
