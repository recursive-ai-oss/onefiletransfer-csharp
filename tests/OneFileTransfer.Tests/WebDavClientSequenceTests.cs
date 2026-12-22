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
/// The requests desktop clients make to save and manage files, replayed: each ends with the new content and no lock or
/// temporary file left. The Windows sequences (Explorer, Notepad, a copy within a share) are as recorded from Windows 11
/// build 26300 (Microsoft-WebDAV-MiniRedir/10.0.26300), the LibreOffice ones from LibreOffice 26.2.6 on Linux, and the
/// macOS ones from the WebDAV client of macOS 27.0.1; the file bodies are stand-ins. The Office ones are reconstructed
/// from public descriptions and have not been checked against Office.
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

    private const string LockInfo = "<?xml version=\"1.0\" encoding=\"utf-8\" ?><D:lockinfo xmlns:D=\"DAV:\"><D:lockscope><D:exclusive/></D:lockscope>"
        + "<D:locktype><D:write/></D:locktype></D:lockinfo>";

    // The Windows client sends no Depth with LOCK.
    private static async Task<string> WindowsLock(WebDavRig rig, string path)
    {
        var reply = await rig.Send("LOCK", path, LockInfo, headers: [("Timeout", "Second-3600"), ("Translate", "f")]);
        Assert.True(reply.Status is 200, $"LOCK {path}: {reply.Status} {reply.Body}");
        return reply.Headers["Lock-Token"];
    }

    // What follows the lock, both for a new file and for one saved over: the content is sent after a HEAD.
    private static async Task WindowsWrites(WebDavRig rig, string path, string content, string token)
    {
        await Ok(rig, "HEAD", path);
        await Ok(rig, "PUT", path, content, ("If", $"({token})"), ("Translate", "f"));
        await Ok(rig, "PROPPATCH", path, Times, ("If", $"({token})"), ("Translate", "f"));
        await Ok(rig, "UNLOCK", path, null, ("Lock-Token", token));
    }

    private static async Task WindowsCreates(WebDavRig rig, string path, string content)
    {
        Assert.Equal(404, await rig.Status("PROPFIND", path, headers: ("Depth", "0")));
        await Ok(rig, "PROPFIND", "/", null, ("Depth", "0"), ("Translate", "f"));
        await Ok(rig, "PUT", path, Array.Empty<byte>(), ("Translate", "f"));
        string token = await WindowsLock(rig, path);
        await Ok(rig, "PROPPATCH", path, Times, ("If", $"({token})"), ("Translate", "f"));
        await WindowsWrites(rig, path, content, token);
    }

    // Explorer pasting a file into a mapped drive.
    [Fact]
    public async Task ExplorerCopiesAFileIn()
    {
        await using var rig = new WebDavRig();
        await Ok(rig, "OPTIONS", "/", null, ("Translate", "f"));
        await Ok(rig, "PROPFIND", "/", null, ("Depth", "0"), ("Translate", "f"));
        Assert.Equal(404, await rig.Status("PROPFIND", "/Desktop.ini", headers: ("Depth", "0")));
        await Ok(rig, "PROPFIND", "/", null, ("Depth", "1"));
        await WindowsCreates(rig, "/pasted%20%23%20%25%20%2B%20.txt", "pasted");
        await AssertEnds(rig, "/pasted%20%23%20%25%20%2B%20.txt", "pasted", "pasted # % + .txt");
    }

    // Explorer making a folder, naming it, renaming a file and deleting one.
    [Fact]
    public async Task ExplorerManagesFilesAndFolders()
    {
        await using var rig = new WebDavRig();
        await WindowsCreates(rig, "/old.txt", "content");
        await WindowsCreates(rig, "/gone.txt", "content");
        await Ok(rig, "MKCOL", "/New%20folder");
        await Ok(rig, "PROPPATCH", "/New%20folder", Times, ("Translate", "f"));
        await Ok(rig, "MOVE", "/New%20folder", null, ("Destination", rig.Url("/%2B%20%C3%A9")), ("Overwrite", "F"), ("Translate", "f"));
        await Ok(rig, "MOVE", "/old.txt", null, ("Destination", rig.Url("/new%20%23.txt")), ("Overwrite", "F"), ("Translate", "f"));
        await Ok(rig, "DELETE", "/gone.txt");
        await Ok(rig, "PROPFIND", "/%2B%20%C3%A9", null, ("Depth", "0"));
        await AssertEnds(rig, "/new%20%23.txt", "content", "+ \u00E9", "new #.txt");
    }

    // Notepad saving a file it opened from a mapped drive writes it in place: no empty PUT, temporary file or rename.
    [Fact]
    public async Task NotepadSavesInPlace()
    {
        await using var rig = new WebDavRig();
        await WindowsCreates(rig, "/note.txt", "first line");
        await Ok(rig, "GET", "/note.txt", null, ("Translate", "f"));
        string token = await WindowsLock(rig, "/note.txt");
        await WindowsWrites(rig, "/note.txt", "first line, second line", token);
        await AssertEnds(rig, "/note.txt", "first line, second line", "note.txt");
    }

    // Copying within the share does not use COPY: the client reads the file and writes it again.
    [Fact]
    public async Task WindowsCopiesWithinAShare()
    {
        await using var rig = new WebDavRig();
        await WindowsCreates(rig, "/a.txt", "content");
        await Ok(rig, "GET", "/a.txt", null, ("Translate", "f"));
        await WindowsCreates(rig, "/b.txt", "content");
        await AssertEnds(rig, "/b.txt", "content", "a.txt", "b.txt");
    }

    // LibreOffice 26.2 opening a document by its https address, as recorded: it locks with Depth 0 and asks for 180 seconds,
    // refreshes and saves with an If that names no resource, and keeps the lock until the document is closed.
    private const string LibreOfficeLock = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<lockinfo xmlns=\"DAV:\"><lockscope><exclusive/></lockscope>"
        + "<locktype><write/></locktype><owner>LibreOffice - </owner></lockinfo>";

    private static Task<WebDavRig.Reply> LibreOfficeLocks(WebDavRig rig, string path, string user = "alice") =>
        rig.Send("LOCK", path, LibreOfficeLock, user, headers: [("Depth", "0"), ("Timeout", "Second-180")]);

    private static async Task LibreOfficeSaves(WebDavRig rig, string path, string content, string token)
    {
        // It looks at the parent collection as if it were a file; the refusal does not stop it.
        Assert.Equal(405, await rig.Status("HEAD", "/"));
        Assert.Equal(405, await rig.Status("GET", "/", headers: ("Range", "bytes=0-0")));
        await Ok(rig, "PUT", path, content, ("If", $"({token})"));
    }

    [Fact]
    public async Task LibreOfficeSavesAndSavesAs()
    {
        await using var rig = new WebDavRig();
        await Ok(rig, "PUT", "/letter.odt", "first");
        await Ok(rig, "GET", "/letter.odt");
        var locked = await LibreOfficeLocks(rig, "/letter.odt");
        Assert.Equal(200, locked.Status);
        string token = locked.Headers["Lock-Token"];
        await LibreOfficeSaves(rig, "/letter.odt", "second", token);
        await Ok(rig, "LOCK", "/letter.odt", null, ("If", $"({token})"), ("Timeout", "Second-180"));
        await LibreOfficeSaves(rig, "/letter.odt", "third", token);

        // Save As: the new name is locked before it exists, and the old one is released after the upload.
        Assert.Equal(404, await rig.Status("PROPFIND", "/copy.odt", headers: ("Depth", "0")));
        var created = await LibreOfficeLocks(rig, "/copy.odt");
        Assert.Equal(201, created.Status);
        string copy = created.Headers["Lock-Token"];
        await LibreOfficeSaves(rig, "/copy.odt", "fourth", copy);
        await Ok(rig, "UNLOCK", "/letter.odt", null, ("Lock-Token", token));
        await Ok(rig, "UNLOCK", "/copy.odt", null, ("Lock-Token", copy));

        Assert.Equal("third", await rig.Read("/letter.odt"));
        await AssertEnds(rig, "/copy.odt", "fourth", "copy.odt", "letter.odt");
    }

    // A second person opening the same document: the refused lock is what makes LibreOffice offer it read-only.
    [Fact]
    public async Task LibreOfficeTellsASecondUserThatTheDocumentIsLocked()
    {
        await using var rig = new WebDavRig();
        await Ok(rig, "PUT", "/letter.odt", "first");
        string token = (await LibreOfficeLocks(rig, "/letter.odt")).Headers["Lock-Token"];
        Assert.Equal(423, (await LibreOfficeLocks(rig, "/letter.odt", "bob")).Status);
        Assert.Equal("first", (await rig.Send("GET", "/letter.odt", user: "bob")).Body);
        await LibreOfficeSaves(rig, "/letter.odt", "second", token);
        await Ok(rig, "UNLOCK", "/letter.odt", null, ("Lock-Token", token));
        await AssertEnds(rig, "/letter.odt", "second", "letter.odt");
    }

    // The macOS WebDAV client (WebDAVFS 3.0.0 on macOS 27.0.1), as recorded under a mounted volume: a new file is an empty
    // PUT, and content goes up under a lock of Depth 0 for 600 seconds, with an If that names no resource.
    private const string MacLock = "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<D:lockinfo xmlns:D=\"DAV:\">\n<D:lockscope><D:exclusive/></D:lockscope>\n"
        + "<D:locktype><D:write/></D:locktype>\n<D:owner>\n<D:href>http://www.apple.com/webdav_fs/</D:href>\n</D:owner>\n</D:lockinfo>\n";

    private static async Task MacWrites(WebDavRig rig, string path, string? content)
    {
        var locked = await rig.Send("LOCK", path, MacLock, headers: [("Depth", "0"), ("Timeout", "Second-600")]);
        Assert.Equal(200, locked.Status);
        string token = locked.Headers["Lock-Token"];
        if (content is not null)
        {
            await Ok(rig, "PUT", path, content, ("If", $"({token})"));
        }

        // Some locks are released again with nothing written.
        await Ok(rig, "UNLOCK", path, null, ("Lock-Token", token));
    }

    private static async Task MacCreates(WebDavRig rig, string path, string content)
    {
        Assert.Equal(404, await rig.Status("PROPFIND", path, headers: ("Depth", "0")));
        await Ok(rig, "PUT", path, Array.Empty<byte>());
        await MacWrites(rig, path, content);
    }

    // Writing a file, setting an extended attribute (kept in a ._ file beside it) and saving over both.
    [Fact]
    public async Task TheMacOsClientWritesAFileAndItsAttributeFile()
    {
        await using var rig = new WebDavRig();
        await Ok(rig, "PROPFIND", "/", null, ("Depth", "1"));
        await MacCreates(rig, "/note.txt", "first");
        await MacCreates(rig, "/._note.txt", "attributes");
        await MacWrites(rig, "/._note.txt", null);
        await MacWrites(rig, "/note.txt", "second");
        await AssertEnds(rig, "/note.txt", "second", "._note.txt", "note.txt");

        await Ok(rig, "DELETE", "/note.txt");
        await Ok(rig, "DELETE", "/._note.txt");
        Assert.Empty(await rig.Files());
    }

    // A save through a temporary file, and a folder renamed and deleted: it names the folder with a trailing slash and
    // deletes its members first.
    [Fact]
    public async Task TheMacOsClientRenamesOverAFileAndMovesAFolder()
    {
        await using var rig = new WebDavRig();
        await MacCreates(rig, "/note.txt", "old");
        await MacCreates(rig, "/.note.tmp", "new");
        await Ok(rig, "MOVE", "/.note.tmp", null, ("Destination", rig.Url("/note.txt")));
        await Ok(rig, "MKCOL", "/folder");
        await MacCreates(rig, "/folder/copy.bin", "copy");
        await Ok(rig, "MOVE", "/folder/", null, ("Destination", rig.Url("/renamed%20folder")));
        await Ok(rig, "PROPFIND", "/renamed%20folder/", null, ("Depth", "1"));
        await Ok(rig, "DELETE", "/renamed%20folder/copy.bin");
        await Ok(rig, "DELETE", "/renamed%20folder/");
        await AssertEnds(rig, "/note.txt", "new", "note.txt");
    }

    // Finder is publicly described as uploading in chunks with the length in X-Expected-Entity-Length. That has not been
    // recorded here: the macOS client states Content-Length for writes through a mounted volume.
    [Fact]
    public async Task AChunkedUploadShorterThanItsStatedLengthIsRefused()
    {
        await using var rig = new WebDavRig();
        var whole = await rig.Send("PUT", "/notes.txt", "whole", chunked: true, headers: ("X-Expected-Entity-Length", "5"));
        Assert.Equal(201, whole.Status);
        var cut = await rig.Send("PUT", "/notes.txt", "half", chunked: true, headers: ("X-Expected-Entity-Length", "100"));
        Assert.Equal(400, cut.Status);
        await AssertEnds(rig, "/notes.txt", "whole", "notes.txt");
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
