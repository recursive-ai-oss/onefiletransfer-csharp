using System.Net;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Tls;
using RecursiveAI.OneFileTransfer.Users;
using RecursiveAI.OneFileTransfer.WebDav;

// A desktop opens https://localhost:8443/ (davs:// in some file managers) only when it trusts the certificate: it may ask,
// or want server.pem added to the system. Serving others, use a certificate from an authority: TlsSettings.FromPemFiles.
// A self-signed certificate, made in server.pem and server.key on the first run. Clients have to be told to trust server.pem.
using var tls = new TlsSettings(SelfSignedCertificate.LoadOrCreate("server.pem", "server.key"));
var users = StaticUserProvider.FromJsonFile("users.json", Storage.Local("files"));

await using var server = WebDavServer.Listen(8443, tls, auth: users,
    onUpload: (user, path, stream) => Console.WriteLine($"{user.Name} saved {path}"),
    address: IPAddress.Loopback);

Console.WriteLine($"WebDAV on https://localhost:{server.LocalEndPoint.Port}/. Ctrl+C stops.");
await server.RunAsync();
