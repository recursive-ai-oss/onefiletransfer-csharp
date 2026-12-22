// An FTPS server that refuses programs, whatever they are named.
using System.Net;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Ftp;
using RecursiveAI.OneFileTransfer.Tls;
using RecursiveAI.OneFileTransfer.Users;

// A self-signed certificate, made in server.pem and server.key on the first run. Clients have to be told to trust server.pem.
using var tls = new TlsSettings(SelfSignedCertificate.LoadOrCreate("server.pem", "server.key"));
var users = StaticUserProvider.FromJsonFile("users.json", Storage.Local("files"));

await using var server = FtpServer.Listen(2121, tls, auth: users,
    onUpload: (user, path, stream) => Console.WriteLine($"Accepted {path} from {user.Name}"),
    // Runs when the whole file has arrived and before anyone can see it. False refuses it: nothing is stored.
    preCommit: async (user, path, stream) =>
    {
        var start = new byte[4];
        var read = await stream.ReadAtLeastAsync(start, start.Length, throwOnEndOfStream: false);
        var isProgram = start.AsSpan(0, read).StartsWith("MZ"u8) || start.AsSpan(0, read).StartsWith("\u007fELF"u8);
        if (isProgram)
        {
            Console.WriteLine($"Refused {path} from {user.Name}");
        }

        return !isProgram;
    },
    address: IPAddress.Loopback);

Console.WriteLine($"FTPS on {server.LocalEndPoint}. Ctrl+C stops.");
await server.RunAsync();
