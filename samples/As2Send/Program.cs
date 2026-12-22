// Acme, the sending partner.
using System.Security.Cryptography.X509Certificates;
using RecursiveAI.OneFileTransfer.As2;

if (args is not [var file])
{
    Console.Error.WriteLine("usage: As2Send <file>");
    return 2;
}

using var ourCertificate = X509Certificate2.CreateFromPemFile("acme.pem", "acme.key");
var us = new As2Identity { Name = "Acme", Keys = [new As2KeyPair(ourCertificate)] };
var globex = new As2Partner
{
    Name = "Globex",
    Url = new Uri("http://127.0.0.1:4080/"),
    SigningCertificates = [X509CertificateLoader.LoadCertificateFromFile("globex.pem")],
};

// Signed, encrypted, and a signed receipt asked for: the defaults of a partner profile.
var result = await As2Client.SendFileAsync(us, globex, file);

// Delivered means the receipt's signature and its digest of what arrived were both checked.
if (result.IsDelivered)
{
    Console.WriteLine($"Delivered {result.MessageId}, receipt verified.");
    return 0;
}

Console.Error.WriteLine($"Not delivered: {result.Receipt?.Failure?.Message ?? "no receipt"}");
return 1;
