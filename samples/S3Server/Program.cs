using System.Net;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.S3;
using RecursiveAI.OneFileTransfer.Users;

// Clients sign with the access keys in users.json. A bucket is a folder: files/<user>/<bucket>.
var users = StaticUserProvider.FromJsonFile("users.json", Storage.Local("files"));

// The two buckets the S3StorageServer and SftpPull samples store into.
Directory.CreateDirectory("files/alice/uploads");
Directory.CreateDirectory("files/alice/inbound");

// Plain HTTP, which is only safe because this listens on this machine alone: anyone on the path could read the files.
// Before serving others, pass tls: new TlsSettings(...) as the other servers do.
await using var server = S3Server.Listen(9100, tls: null, auth: users,
    onUpload: (user, path, stream) => Console.WriteLine($"{user.Name} uploaded {path}"),
    address: IPAddress.Loopback);

Console.WriteLine($"S3 on http://localhost:{server.LocalEndPoint.Port}. Ctrl+C stops.");
await server.RunAsync();
