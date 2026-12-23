using System.Collections.Concurrent;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.As2;
using RecursiveAI.OneFileTransfer.Events;
using RecursiveAI.OneFileTransfer.Interop;
using RecursiveAI.OneFileTransfer.Sessions;
using RecursiveAI.OneFileTransfer.Stores;
using RecursiveAI.OneFileTransfer.Users;

// Usage: As2Host <peer> <work-directory> <our-port> <peer-url> [<peer-receipt-url>]
// Serves as "ofx" and sends to the peer named. <work-directory>/certs holds ofx.pem, ofx.key and <peer>.pem.
// With a peer receipt URL (openas2) it asks for and gives delayed receipts too. What the peer sends is expected in
// the partner's directory under <work-directory>/inbox; the calling script makes the peer send.
if (args.Length < 4)
{
    Console.Error.WriteLine("usage: As2Host <peer> <work-directory> <our-port> <peer-url> [<peer-receipt-url>]");
    return 64;
}

string peer = args[0];
string work = Path.GetFullPath(args[1]);
int port = int.Parse(args[2], System.Globalization.CultureInfo.InvariantCulture);
var peerUrl = new Uri(args[3]);
Uri? peerReceiptUrl = args.Length > 4 ? new Uri(args[4]) : null;
string certificates = Path.Combine(work, "certs");
using var key = X509Certificate2.CreateFromPemFile(Path.Combine(certificates, "ofx.pem"), Path.Combine(certificates, "ofx.key"));
using var peerCertificate = X509CertificateLoader.LoadCertificateFromFile(Path.Combine(certificates, peer + ".pem"));
var identity = new As2Identity { Name = "ofx", Keys = [new As2KeyPair(key)] };

// The peer sends under one name per way of sending, so that each has its own directory here.
string[] names = peerReceiptUrl is null ? [peer] : [peer, peer + "-async", peer + "-zip", peer + "-zipafter", peer + "-async-zip"];
As2Partner[] partners =
[
    .. names.Select(name => new As2Partner
    {
        Name = name,
        SigningCertificates = [peerCertificate],
        ReceiptDeliveryUrls = peerReceiptUrl is null ? [] : [peerReceiptUrl],
    }),
];
// On disk, so that a restart of this program is a restart of a server that keeps what it received.
using var store = new As2FileStore(Path.Combine(work, "state"));
var uploads = new ConcurrentQueue<string>();
var receipts = new ConcurrentDictionary<string, TaskCompletionSource<As2ReceiptEvent>>();
// What arrives, and what our client sends from, is on local disk or the target the environment names.
Storage inbox = InteropTarget.Create(Storage.Local(Path.Combine(work, "inbox")));
Storage outbox = InteropTarget.Create(Storage.Local(Path.Combine(work, "outbox"), "{user}"));
Console.WriteLine($"target: {InteropTarget.Name}");
var users = new StaticUserProvider(names.Select(n => new StaticUser(n, inbox)));
Directory.CreateDirectory(Path.Combine(work, "inbox"));
await using As2Server server = As2Server.Start(new As2ServerSettings
{
    Host = new TransferHost(new TransferHostSettings
    {
        Authenticator = users,
        Audit = a => Console.WriteLine($"  audit {a.Action} {a.Outcome} {a.UserName} {a.Path} {a.Detail}"),
        Events = new TransferEvents
        {
            OnUpload = (e, _) =>
            {
                uploads.Enqueue(e.User.Name + e.Path.Value);
                return default;
            },
        },
    }),
    Identity = identity,
    Partners = partners,
    EndPoint = new IPEndPoint(IPAddress.Loopback, port),
    Store = store,
    OnError = e => Console.WriteLine($"  server error: {e.Message} {e.InnerException?.Message}"),
    OnReceipt = (e, _) =>
    {
        receipts.GetOrAdd(e.Sent.MessageId, _ => new()).TrySetResult(e);
        return default;
    },
});
Console.WriteLine($"serving on {server.LocalEndPoint}");
if (Environment.GetEnvironmentVariable("AS2HOST_SERVE_ONLY") is not null)
{
    await server.RunAsync();
    return 0;
}

int failures = 0;
As2Partner to = partners[0] with { Url = peerUrl };
var ourUrl = new Uri($"http://127.0.0.1:{port}/receipt");
var sends = new List<(string Name, As2Partner Partner)>
{
    ("default", to),

    // pyas2lib cannot open RSA-OAEP and says so.
    (peer == "pyas2" ? "oaep-unopened" : "oaep", to with { KeyTransport = As2KeyTransport.OaepSha256 }),
};
if (peerReceiptUrl is not null)
{
    sends.Add(("async", to with { AsynchronousReceiptUrl = ourUrl }));
    sends.Add(("zip", to with { Compression = As2Compression.BeforeSigning }));
    sends.Add(("zipafter", to with { Compression = As2Compression.AfterSigning }));
    sends.Add(("async-zip", to with { Compression = As2Compression.BeforeSigning, AsynchronousReceiptUrl = ourUrl }));
    // OpenAS2 does not open AES-GCM yet answers "processed": only the integrity check shows it, and it must.
    sends.Add(("gcm-unopened", to with { Cipher = As2ContentCipher.Aes256Gcm }));
}

if (peer == "pyas2")
{
    sends.Add(("zip", to with { Compression = As2Compression.BeforeSigning }));
}

foreach ((string name, As2Partner partner) in sends)
{
    // Binary content with line ends of both kinds, so that any rewriting on either side shows in the integrity check.
    byte[] content = [.. Encoding.ASCII.GetBytes("ISA*00*~\r\nGS*PO~\n"), .. RandomNumberGenerator.GetBytes(200_000)];
    string file = "ofx-" + name + ".edi";
    try
    {
        using var client = new As2Client(new As2ClientSettings { Identity = identity, Partner = partner, Store = store, MaxAttempts = 1, Timeout = TimeSpan.FromSeconds(30) });
        await new StoredFiles(outbox, identity.Name).WriteAsync(file, new MemoryStream(content));
        As2SendResult result = await client.SendAsync(outbox, file);
        MessageDispositionNotification? receipt = result.Receipt;
        if (result.IsReceiptPending)
        {
            receipt = (await receipts.GetOrAdd(result.MessageId, _ => new()).Task.WaitAsync(TimeSpan.FromSeconds(30))).Receipt;
        }

        Check(
            name.EndsWith("-unopened", StringComparison.Ordinal)
                ? receipt is { IsDelivered: false, IsSigned: true }
                : receipt is { IsDelivered: true, IsSigned: true },
            $"send {name}: {(receipt is null ? "no receipt" : $"signed={receipt.IsSigned} {receipt.Disposition} mic={receipt.ReceivedContentMic?.Algorithm} {receipt.Failure?.Message}")}");
        if (!name.EndsWith("-unopened", StringComparison.Ordinal))
        {
            File.WriteAllBytes(Path.Combine(work, "sent-" + file), content);
        }
    }
    catch (Exception e)
    {
        Check(false, $"send {name}: {e.GetType().Name} {e.Message}");
    }
}

// Tell the script to make the peer send, then wait for one file under each name.
File.WriteAllText(Path.Combine(work, "ready"), string.Empty);
DateTime deadline = DateTime.UtcNow.AddSeconds(60);
while (uploads.Count < names.Length && DateTime.UtcNow < deadline)
{
    await Task.Delay(200);
}

foreach (string name in names)
{
    string? upload = uploads.FirstOrDefault(u => u.StartsWith(name + "/", StringComparison.Ordinal));
    byte[] expected = File.Exists(Path.Combine(work, "outgoing", name)) ? File.ReadAllBytes(Path.Combine(work, "outgoing", name)) : [];
    bool same = upload is not null && expected.Length > 0 && await new StoredFiles(inbox, name).HoldsAsync(upload[(name.Length + 1)..], expected);
    Check(same, $"receive from {name}: {upload ?? "nothing arrived"}");
}

// Delayed receipts go out after the response; give the last one time to be taken.
await Task.Delay(3000);
Console.WriteLine(failures == 0 ? "all passed" : $"{failures} failed");
return failures == 0 ? 0 : 1;

void Check(bool passed, string what)
{
    failures += passed ? 0 : 1;
    Console.WriteLine((passed ? "ok   " : "FAIL ") + what);
}
