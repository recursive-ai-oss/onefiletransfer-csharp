// An FTPS server that refuses programs, whatever they are named.
using System.Net;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Events;
using RecursiveAI.OneFileTransfer.Ftp;
using RecursiveAI.OneFileTransfer.Sessions;
using RecursiveAI.OneFileTransfer.Tls;
using RecursiveAI.OneFileTransfer.Users;

using var tls = TlsSettings.FromPemFiles("server.pem", "server.key");

var events = new TransferEvents
{
    // Runs when the whole file has arrived and before anyone can see it. False refuses it: nothing is stored.
    PreCommit = async (upload, cancel) =>
    {
        await using var content = await upload.OpenReadAsync(cancel);
        var start = new byte[4];
        var read = await content.ReadAtLeastAsync(start, start.Length, throwOnEndOfStream: false, cancel);
        var isProgram = start.AsSpan(0, read).StartsWith("MZ"u8) || start.AsSpan(0, read).StartsWith("\u007fELF"u8);
        if (isProgram)
        {
            Console.WriteLine($"Refused {upload.Path} from {upload.User.Name}");
        }

        return !isProgram;
    },
    OnUpload = (upload, cancel) =>
    {
        Console.WriteLine($"Accepted {upload.Path} from {upload.User.Name}");
        return ValueTask.CompletedTask;
    },
};

// The pre-commit hook is set on the host, which Listen makes for you; here we make it ourselves.
var host = new TransferHost(new TransferHostSettings
{
    Authenticator = StaticUserProvider.FromJsonFile("users.json", Storage.Local("files")),
    Events = events,
});
await using var server = FtpServer.Start(new FtpServerSettings
{
    Host = host,
    EndPoint = new IPEndPoint(IPAddress.Loopback, 2121),
    Tls = tls,
});

Console.WriteLine($"FTPS on {server.LocalEndPoint}. Ctrl+C stops.");
await Task.Delay(Timeout.Infinite);
