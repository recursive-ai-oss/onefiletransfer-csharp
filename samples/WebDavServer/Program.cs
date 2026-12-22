using System.Net;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Tls;
using RecursiveAI.OneFileTransfer.Users;
using RecursiveAI.OneFileTransfer.WebDav;

// A desktop opens a share only when it trusts the certificate: use one from a real authority, or add yours to the system.
using var tls = TlsSettings.FromPemFiles("server.pem", "server.key");
var users = StaticUserProvider.FromJsonFile("users.json", Storage.Local("files"));

await using var server = WebDavServer.Listen(8443, tls, users,
    onUpload: (upload, cancel) =>
    {
        Console.WriteLine($"{upload.User.Name} saved {upload.Path}");
        return ValueTask.CompletedTask;
    },
    address: IPAddress.Loopback);

Console.WriteLine($"WebDAV on https://localhost:{server.LocalEndPoint.Port}/. Ctrl+C stops.");
await Task.Delay(Timeout.Infinite);
