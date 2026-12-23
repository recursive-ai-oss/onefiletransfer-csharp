using System.Collections.Concurrent;
using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.As2;
using RecursiveAI.OneFileTransfer.Interop;
using RecursiveAI.OneFileTransfer.Events;
using RecursiveAI.OneFileTransfer.Sessions;
using RecursiveAI.OneFileTransfer.Tls;
using RecursiveAI.OneFileTransfer.Users;

// Usage: MendelsonPeer <work-directory> <part>, run by mendelson.sh, which makes the certificates, the files mendelson sends
// (outgoing/m1.edi to m5.edi) and configures mendelson. The two sides take turns through marker files in the work directory.
// We are "ofx" at ofx.test, mendelson is "mendelson" at mendelson.test, both loopback. Our HTTP server is on 14090, the HTTPS one on 14091; mendelson has 8080 and 8443.
string work = Path.GetFullPath(args[0]);
string part = args[1];
string[] fromPeer = part switch
{
    "all" => ["m1", "m2", "m3", "m4"],
    "receive-http" => ["m1", "m2"],
    "receive-https-sync" => ["m3"],
    "receive-https-async" => ["m4"],
    _ => [],
};
string certificates = Path.Combine(work, "certs");

X509Certificate2 Load(string name) => X509CertificateLoader.LoadCertificateFromFile(Path.Combine(certificates, name + ".pem"));
X509Certificate2 LoadKey(string name) =>
    X509Certificate2.CreateFromPemFile(Path.Combine(certificates, name + ".pem"), Path.Combine(certificates, name + ".key"));

using var key = LoadKey("ofx");
using var intruderKey = LoadKey("intruder");
using var peerCertificate = Load("mendelson");
using var peerTls = Load("mendelson-tls");
var identity = new As2Identity { Name = "ofx", Keys = [new As2KeyPair(key)] };

// Over TLS only the certificate made for mendelson's listener is taken, and only for the address it names.
SocketsHttpHandler Pinned() => new()
{
    AllowAutoRedirect = false,
    UseCookies = false,
    SslOptions = new SslClientAuthenticationOptions
    {
        RemoteCertificateValidationCallback = (_, certificate, _, errors) =>
            certificate is not null && (errors & SslPolicyErrors.RemoteCertificateNameMismatch) == 0
            && certificate.GetRawCertData().AsSpan().SequenceEqual(peerTls.RawData),
    },
};

var peerPlain = new Uri("http://mendelson.test:8080/as2/HttpReceiver");
var peerSecure = new Uri("https://mendelson.test:8443/as2/HttpReceiver");
var partner = new As2Partner
{
    Name = "mendelson",
    SigningCertificates = [peerCertificate],
    ReceiptDeliveryUrls = [peerPlain, peerSecure],
};

var store = new As2MemoryStore();
var uploads = new ConcurrentQueue<string>();
var audits = new ConcurrentQueue<string>();
var receipts = new ConcurrentDictionary<string, TaskCompletionSource<As2ReceiptEvent>>();
// What arrives, and what our client sends from, is on local disk or the target the environment names.
Directory.CreateDirectory(Path.Combine(work, "inbox"));
Storage inbox = InteropTarget.Create(Storage.Local(Path.Combine(work, "inbox")));
Storage outbox = InteropTarget.Create(Storage.Local(Path.Combine(work, "outbox"), "{user}"));
var arrived = new StoredFiles(inbox, "mendelson");
Console.WriteLine($"target: {InteropTarget.Name}");
As2ServerSettings Settings(int port, TlsSettings? tls) => new()
{
    Host = new TransferHost(new TransferHostSettings
    {
        Authenticator = new StaticUserProvider([new StaticUser("mendelson", inbox)]),
        Audit = a =>
        {
            string line = $"{(tls is null ? "http" : "https")} {a.Action} {a.Outcome} {a.UserName} {a.Path} {a.Detail}";
            audits.Enqueue(line);
            Console.WriteLine("  audit " + line);
        },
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
    Partners = [partner],
    EndPoint = new IPEndPoint(IPAddress.Loopback, port),
    Tls = tls,
    Store = store,
    ReceiptDeliveryHandler = Pinned(),
    OnError = e => Console.WriteLine($"  server error: {e.Message} {e.InnerException?.Message}"),
    OnReceipt = (e, _) =>
    {
        receipts.GetOrAdd(e.Sent.MessageId, _ => new()).TrySetResult(e);
        return default;
    },
};

using var ourTls = TlsSettings.FromPemFiles(Path.Combine(certificates, "tls.pem"), Path.Combine(certificates, "tls.key"));
await using As2Server server = As2Server.Start(Settings(14090, null));
await using As2Server secureServer = As2Server.Start(Settings(14091, ourTls));
Console.WriteLine($"serving on {server.LocalEndPoint} and, with TLS, {secureServer.LocalEndPoint}");
File.WriteAllText(Path.Combine(work, "serving"), string.Empty);

int failures = 0;
if (!await MarkerAsync("configured"))
{
    Console.WriteLine("FAIL mendelson was never configured");
    return 1;
}

// Our side sends. A name, how to send, the server mendelson posts to, and where it is to post a delayed receipt.
(string Name, As2Partner Partner, As2Identity From)[] sends =
[
    ("o1-http-sync", partner with { Url = peerPlain }, identity),
    ("o2-http-sync-zip-before", partner with { Url = peerPlain, Compression = As2Compression.BeforeSigning }, identity),
    ("o3-http-sync-zip-after", partner with { Url = peerPlain, Compression = As2Compression.AfterSigning }, identity),
    ("o4-http-async-zip", partner with { Url = peerPlain, Compression = As2Compression.BeforeSigning, AsynchronousReceiptUrl = new Uri("http://ofx.test:14090/receipt") }, identity),
    ("o5-https-sync-zip", partner with { Url = peerSecure, Compression = As2Compression.BeforeSigning }, identity),
    ("o6-https-async-zip", partner with { Url = peerSecure, Compression = As2Compression.BeforeSigning, AsynchronousReceiptUrl = new Uri("https://ofx.test:14091/receipt") }, identity),
    ("o7-wrong-signer", partner with { Url = peerPlain }, new As2Identity { Name = "ofx", Keys = [new As2KeyPair(intruderKey)] }),
];

foreach ((string name, As2Partner to, As2Identity from) in part is "all" or "send" ? sends : [])
{
    bool refused = name.EndsWith("wrong-signer", StringComparison.Ordinal);
    byte[] content = [.. Encoding.ASCII.GetBytes($"ISA*00*{name}~\r\nGS*PO~\n"), .. RandomNumberGenerator.GetBytes(200_000)];
    try
    {
        using var client = new As2Client(new As2ClientSettings
        {
            Identity = from,
            Partner = to,
            Store = store,
            HttpHandler = new Keep(to.Url == peerSecure ? Pinned() : new SocketsHttpHandler { AllowAutoRedirect = false, UseCookies = false }, Path.Combine(work, name + ".reply")),
            MaxAttempts = 1,
            Timeout = TimeSpan.FromSeconds(60),
        });
        await new StoredFiles(outbox, from.Name).WriteAsync(name + ".edi", new MemoryStream(content));
        As2SendResult result = await client.SendAsync(outbox, name + ".edi");
        MessageDispositionNotification? receipt = result.Receipt;
        if (result.IsReceiptPending)
        {
            receipt = (await receipts.GetOrAdd(result.MessageId, _ => new()).Task.WaitAsync(TimeSpan.FromSeconds(60))).Receipt;
        }

        string seen = receipt is null
            ? "no receipt"
            : $"signed={receipt.IsSigned} {receipt.Disposition} mic={receipt.ReceivedContentMic?.Algorithm} {receipt.Failure?.Message}";
        if (refused)
        {
            // mendelson's error receipt puts bare line feeds into its readable part and signs the form with CRLF, so its
            // signature does not match what it sends. What it says is read from the reply as it came; our client has to report
            // the send as not delivered whatever it makes of the signature.
            string? stored = await FindAsync(content, TimeSpan.FromSeconds(3));
            bool said = File.ReadAllText(Path.Combine(work, name + ".reply")).Contains("processed/error: authentication-failed", StringComparison.Ordinal);
            Check(
                said && receipt is { IsDelivered: false } && stored is null,
                $"send {name}: mendelson answered authentication-failed={said}; we report delivered={receipt?.IsDelivered}: {receipt?.Failure?.Message}; file at mendelson: {stored ?? "none"}");
        }
        else
        {
            string? stored = await FindAsync(content, TimeSpan.FromSeconds(30));
            Check(
                receipt is { IsDelivered: true, IsSigned: true, ReceivedContentMic: not null } && stored is not null
                    && result.IsReceiptPending == (to.AsynchronousReceiptUrl is not null),
                $"send {name}: {seen} delayed={result.IsReceiptPending} same bytes at mendelson={stored is not null}");
        }
    }
    catch (Exception e)
    {
        Check(false, $"send {name}: {e.GetType().Name} {e.Message}");
    }
}

File.WriteAllText(Path.Combine(work, "sent"), string.Empty);
if (!await MarkerAsync("peer-sent"))
{
    Console.WriteLine("FAIL mendelson did not finish sending");
    return 1;
}

// What mendelson sent: m1 to m4 are to have arrived with their bytes; m5 was signed with a key we do not know.
foreach (string name in fromPeer)
{
    byte[] expected = File.ReadAllBytes(Path.Combine(work, "outgoing", name + ".edi"));
    string? upload = null;
    foreach (string u in uploads)
    {
        if (await arrived.HoldsAsync(u[(u.IndexOf('/') + 1)..], expected))
        {
            upload = u;
            break;
        }
    }

    Check(upload is not null, $"receive {name}: {upload ?? "nothing with these bytes arrived"}");
}

if (part is "all" or "receive-wrong-signer")
{
    byte[] foreign = File.ReadAllBytes(Path.Combine(work, "outgoing", "m5.edi"));
    bool kept = false;
    foreach (string found in (await arrived.ListAsync("")).Keys)
    {
        kept |= await arrived.HoldsAsync(found, foreign);
    }
    string? refusal = audits.FirstOrDefault(a => a.Contains("Login Denied", StringComparison.Ordinal) && a.Contains("signer", StringComparison.Ordinal));
    Check(!kept && refusal is not null && uploads.Count == fromPeer.Length, $"receive m5 (wrong signer): kept={kept} uploads={uploads.Count} refusal: {refusal ?? "none seen"}");
}

Console.WriteLine(failures == 0 ? "all passed" : $"{failures} failed");
return failures == 0 ? 0 : 1;

async Task<bool> MarkerAsync(string name)
{
    DateTime end = DateTime.UtcNow.AddMinutes(5);
    while (!File.Exists(Path.Combine(work, name)))
    {
        if (DateTime.UtcNow > end)
        {
            return false;
        }

        await Task.Delay(500);
    }

    return true;
}

// The file mendelson stored with exactly these bytes, or null.
async Task<string?> FindAsync(byte[] content, TimeSpan patience)
{
    string received = Path.Combine(work, "app", "messages", "mycompany", "inbox");
    DateTime end = DateTime.UtcNow + patience;
    while (true)
    {
        string? found = Directory.Exists(received)
            ? Directory.EnumerateFiles(received, "*", SearchOption.AllDirectories)
                .FirstOrDefault(f => new FileInfo(f).Length == content.Length && File.ReadAllBytes(f).AsSpan().SequenceEqual(content))
            : null;
        if (found is not null || DateTime.UtcNow > end)
        {
            return found is null ? null : Path.GetRelativePath(work, found);
        }

        await Task.Delay(500);
    }
}

void Check(bool passed, string what)
{
    failures += passed ? 0 : 1;
    Console.WriteLine((passed ? "ok   " : "FAIL ") + what);
}

// What came back over HTTP is kept, headers and body, so that a receipt can be looked at.
internal sealed class Keep(HttpMessageHandler inner, string file) : DelegatingHandler(inner)
{
    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        HttpResponseMessage response = await base.SendAsync(request, cancellationToken);
        await response.Content.LoadIntoBufferAsync(cancellationToken);
        var headers = string.Concat(response.Content.Headers.Concat(response.Headers).Select(h => h.Key + ": " + string.Join(", ", h.Value) + "\r\n"));
        await File.WriteAllBytesAsync(file, [.. Encoding.ASCII.GetBytes(headers + "\r\n"), .. await response.Content.ReadAsByteArrayAsync(cancellationToken)], cancellationToken);
        return response;
    }
}
