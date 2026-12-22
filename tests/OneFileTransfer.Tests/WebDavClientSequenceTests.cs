using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Sessions;
using RecursiveAI.OneFileTransfer.Tls;
using RecursiveAI.OneFileTransfer.Users;
using RecursiveAI.OneFileTransfer.WebDav;

namespace OneFileTransfer.Tests;

/// <summary>
/// The requests desktop clients are publicly described as making to save a file, replayed: each ends with the new content and
/// no lock or temporary file left. The clients themselves are a separate check on their own systems.
/// </summary>
public sealed class WebDavClientSequenceTests
{
    private const string Times = "<?xml version=\"1.0\" encoding=\"utf-8\" ?><D:propertyupdate xmlns:D=\"DAV:\" xmlns:Z=\"urn:schemas-microsoft-com:\"><D:set><D:prop>"
        + "<Z:Win32CreationTime>Tue, 22 Dec 2026 08:00:00 GMT</Z:Win32CreationTime><Z:Win32LastAccessTime>Tue, 22 Dec 2026 08:00:00 GMT</Z:Win32LastAccessTime>"
        + "<Z:Win32LastModifiedTime>Tue, 22 Dec 2026 08:00:00 GMT</Z:Win32LastModifiedTime><Z:Win32FileAttributes>00000020</Z:Win32FileAttributes>"
        + "</D:prop></D:set></D:propertyupdate>";

    private static (string, string) If(WebDavRig rig, string path, string token) => ("If", $"<{rig.Url(path)}> ({token})");

    private static async Task Ok(WebDavRig rig, string method, string path, object? body = null, params (string, string)[] headers)
    {
        var reply = await rig.Send(method, path, body, headers: headers);
        Assert.True(reply.Status is >= 200 and < 300, $"{method} {path}: {reply.Status} {reply.Body}");
    }

    private static async Task AssertEnds(WebDavRig rig, string path, string content, params string[] files)
    {
        Assert.Equal(content, await rig.Read(path));
        Assert.Equal(files, await rig.Files());
        foreach (string file in files)
        {
            Assert.False(await rig.IsLocked("/" + Uri.EscapeDataString(file)));
        }

        Assert.Empty(rig.Errors);
    }

    // Windows Explorer copying a file onto a mapped drive: an empty PUT, a lock, the content, then the file times.
    [Fact]
    public async Task ExplorerCopiesAFileIn()
    {
        await using var rig = new WebDavRig();
        await Ok(rig, "OPTIONS", "/");
        await Ok(rig, "PROPFIND", "/", null, ("Depth", "0"), ("Translate", "f"));
        Assert.Equal(404, await rig.Status("PROPFIND", "/report.txt", headers: ("Depth", "0")));
        await Ok(rig, "PUT", "/report.txt", Array.Empty<byte>(), ("Translate", "f"));
        await Ok(rig, "PROPFIND", "/report.txt", null, ("Depth", "0"));
        string token = await rig.Lock("/report.txt", depth: "0", timeout: "Second-3600");
        await Ok(rig, "PROPPATCH", "/report.txt", Times, If(rig, "/report.txt", token));
        await Ok(rig, "PUT", "/report.txt", "the report", ("If", $"({token})"), ("Translate", "f"));
        await Ok(rig, "PROPPATCH", "/report.txt", Times, ("If", $"({token})"));
        await Ok(rig, "UNLOCK", "/report.txt", null, ("Lock-Token", token));
        await Ok(rig, "PROPFIND", "/", null, ("Depth", "1"));
        await AssertEnds(rig, "/report.txt", "the report", "report.txt");
    }

    // macOS Finder: an empty file first, a lock, then a chunked body whose length is in X-Expected-Entity-Length, and
    // metadata in a ._ file beside it.
    [Fact]
    public async Task FinderSavesAFile()
    {
        await using var rig = new WebDavRig();
        await Ok(rig, "PROPFIND", "/", null, ("Depth", "1"));
        foreach (string path in new[] { "/notes.txt", "/._notes.txt" })
        {
            await Ok(rig, "PUT", path, Array.Empty<byte>());
            string token = await rig.Lock(path, depth: "0", timeout: "Second-600");
            var saved = await rig.Send("PUT", path, "saved " + path, chunked: true, headers: [("If", $"({token})"), ("X-Expected-Entity-Length", (6 + path.Length).ToString(System.Globalization.CultureInfo.InvariantCulture))]);
            Assert.Equal(204, saved.Status);
            await Ok(rig, "UNLOCK", path, null, ("Lock-Token", token));
        }

        // Fewer bytes than announced is a broken upload, not a shorter file.
        var cut = await rig.Send("PUT", "/notes.txt", "half", chunked: true, headers: ("X-Expected-Entity-Length", "100"));
        Assert.Equal(400, cut.Status);
        await AssertEnds(rig, "/notes.txt", "saved /notes.txt", "._notes.txt", "notes.txt");
    }

    // Office opening a document by its URL: it holds a lock while the document is open and refreshes it.
    [Fact]
    public async Task OfficeSavesByUrl()
    {
        await using var rig = new WebDavRig();
        await Ok(rig, "PUT", "/plan.docx", "first");
        await Ok(rig, "HEAD", "/plan.docx");
        string token = await rig.Lock("/plan.docx", depth: "0", timeout: "Second-3600");
        await Ok(rig, "GET", "/plan.docx");
        Assert.Equal(423, await rig.Status("PUT", "/plan.docx", "someone else", "bob"));
        rig.Time.Now += TimeSpan.FromMinutes(50);
        await Ok(rig, "LOCK", "/plan.docx", null, ("If", $"({token})"), ("Timeout", "Second-3600"));
        rig.Time.Now += TimeSpan.FromMinutes(50);
        await Ok(rig, "PUT", "/plan.docx", "second", ("If", $"({token})"));
        await Ok(rig, "UNLOCK", "/plan.docx", null, ("Lock-Token", token));
        await AssertEnds(rig, "/plan.docx", "second", "plan.docx");
    }

    // Word saving on a mapped drive: it writes a temporary file, renames the original out of the way, renames the new one
    // into its place and deletes the old, with an owner file (~$) beside the document while it is open.
    [Fact]
    public async Task WordSavesThroughRenames()
    {
        await using var rig = new WebDavRig();
        await Ok(rig, "PUT", "/plan.docx", "first");
        string held = await rig.Lock("/plan.docx", depth: "0");
        await Ok(rig, "PUT", "/~%24plan.docx", "owner");
        await Ok(rig, "PUT", "/~WRD0001.tmp", Array.Empty<byte>());
        string temporary = await rig.Lock("/~WRD0001.tmp", depth: "0");
        await Ok(rig, "PUT", "/~WRD0001.tmp", "second", ("If", $"({temporary})"));
        await Ok(rig, "UNLOCK", "/~WRD0001.tmp", null, ("Lock-Token", temporary));
        await Ok(rig, "UNLOCK", "/plan.docx", null, ("Lock-Token", held));
        await Ok(rig, "MOVE", "/plan.docx", null, ("Destination", rig.Url("/~WRL0001.tmp")), ("Overwrite", "F"));
        await Ok(rig, "MOVE", "/~WRD0001.tmp", null, ("Destination", rig.Url("/plan.docx")), ("Overwrite", "F"));
        await Ok(rig, "DELETE", "/~WRL0001.tmp");
        await Ok(rig, "DELETE", "/~%24plan.docx");
        await AssertEnds(rig, "/plan.docx", "second", "plan.docx");
    }

    [Fact]
    public async Task AMappedClientCertificateLogsInWithoutAPassword()
    {
        using X509Certificate2 server = HttpRig.SelfSigned("server");
        using X509Certificate2 client = Stored(HttpRig.SelfSigned("alice"));
        using X509Certificate2 stranger = Stored(HttpRig.SelfSigned("mallory"));
        using var tls = new TlsSettings(server)
        {
            ClientCertificates = ClientCertificateMode.Request,
            // Both reach the provider, which is what has to tell them apart.
            ClientCertificateValidator = (_, presented, _, _) =>
                presented!.GetCertHashString() == client.Thumbprint || presented.GetCertHashString() == stranger.Thumbprint,
        };
        string thumbprint = client.Thumbprint;
        Storage storage = Storage.Memory();
        await using WebDavServer dav = WebDavServer.Listen(
            0,
            tls,
            new CallbackAuthenticator((credential, _, _) => new(
                credential is ClientCertificateCredential presented && presented.Certificate.Thumbprint == thumbprint ? new User("alice", storage) : null)),
            address: IPAddress.Loopback);

        foreach ((X509Certificate2 offered, HttpStatusCode expected) in new[] { (client, HttpStatusCode.MultiStatus), (stranger, HttpStatusCode.Unauthorized) })
        {
            using var handler = new SocketsHttpHandler
            {
                UseProxy = false,
                SslOptions = new SslClientAuthenticationOptions
                {
                    ClientCertificates = [offered],
                    LocalCertificateSelectionCallback = (_, _, _, _, _) => offered,
                    RemoteCertificateValidationCallback = (_, presented, _, _) => presented!.GetCertHashString() == server.Thumbprint,
                },
            };
            using var http = new HttpClient(handler);
            using var request = new HttpRequestMessage(
                new HttpMethod("PROPFIND"), $"https://127.0.0.1:{dav.LocalEndPoint.Port}/");
            request.Headers.Add("Depth", "0");
            using var reply = await http.SendAsync(request);
            Assert.Equal(expected, reply.StatusCode);
        }
    }

    // A client signs with its own key, and Windows cannot sign with one that only exists in memory.
    private static X509Certificate2 Stored(X509Certificate2 made)
    {
        using (made)
        {
            return X509CertificateLoader.LoadPkcs12(made.Export(X509ContentType.Pkcs12), null);
        }
    }

    [Fact]
    public void PlaintextHasToBeAskedFor()
    {
        var host = new TransferHost(new TransferHostSettings { Authenticator = CallbackAuthenticator.Passwords((_, _) => null) });
        Assert.Throws<ArgumentException>(() => WebDavServer.Start(new WebDavServerSettings { Host = host, EndPoint = new IPEndPoint(IPAddress.Loopback, 0) }));
    }
}
