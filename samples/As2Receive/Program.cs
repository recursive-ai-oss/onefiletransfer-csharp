// Globex, the receiving partner.
using System.Net;
using System.Security.Cryptography.X509Certificates;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.As2;
using RecursiveAI.OneFileTransfer.Users;

using var ourCertificate = X509Certificate2.CreateFromPemFile("globex.pem", "globex.key");
var us = new As2Identity { Name = "Globex", Keys = [new As2KeyPair(ourCertificate)] };

// From a partner we hold the certificate only. Unsigned or unencrypted messages are refused unless the profile allows them.
var acme = new As2Partner { Name = "Acme", SigningCertificates = [X509CertificateLoader.LoadCertificateFromFile("acme.pem")] };

// A partner's files go to the user of the same name: files/Acme.
var users = new StaticUserProvider([new StaticUser("Acme", Storage.Local("files"))]);

// Plain HTTP is usual for AS2, since each message is itself signed and encrypted. Pass tls: for HTTPS.
await using var server = As2Server.Listen(4080, us, [acme], users,
    onUpload: (upload, cancel) =>
    {
        Console.WriteLine($"{upload.User.Name} sent {upload.Path}, {upload.Entry.Length} bytes");
        return ValueTask.CompletedTask;
    },
    address: IPAddress.Loopback);

Console.WriteLine($"AS2 on {server.LocalEndPoint}. Ctrl+C stops.");
await Task.Delay(Timeout.Infinite);
