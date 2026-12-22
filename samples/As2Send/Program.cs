// Acme, the sending partner.
using RecursiveAI.OneFileTransfer.As2;

if (args is not [var file])
{
    Console.Error.WriteLine("usage: As2Send <file>");
    return 2;
}

var us = As2Identity.FromPemFiles("Acme", "acme.pem", "acme.key");
var globex = As2Partner.FromPemFile("Globex", "globex.pem", url: "http://127.0.0.1:4080/");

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
