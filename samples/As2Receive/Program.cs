// Globex, the receiving partner.
using System.Net;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.As2;
using RecursiveAI.OneFileTransfer.Tls;

// Each partner keeps its own key and gives the other its certificate. To try both on one machine, this makes both pairs on
// the first run; real partners never see each other's keys.
SelfSignedCertificate.LoadOrCreate("acme.pem", "acme.key").Dispose();
SelfSignedCertificate.LoadOrCreate("globex.pem", "globex.key").Dispose();

var us = As2Identity.FromPemFiles("Globex", "globex.pem", "globex.key");

// From a partner we hold the certificate only. Unsigned or unencrypted messages are refused unless the profile allows them.
var acme = As2Partner.FromPemFile("Acme", "acme.pem");

// Each partner's files go to a folder of its own: files/Acme.
// Plain HTTP is usual for AS2, since each message is itself signed and encrypted. Pass tls: for HTTPS.
await using var server = As2Server.Listen(4080, us, [acme], Storage.Local("files"),
    onUpload: (user, path, stream) => Console.WriteLine($"{user.Name} sent {path}, {stream.Length} bytes"),
    address: IPAddress.Loopback,
    // Remembers what was received across restarts, so that a message sent again is not stored twice.
    stateDirectory: "as2-state");

Console.WriteLine($"AS2 on {server.LocalEndPoint}. Ctrl+C stops.");
await server.RunAsync();
