using System.Net.Sockets;
using System.Xml.Linq;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Auditing;

namespace OneFileTransfer.Tests;

public sealed class WebDavTests
{
    private static readonly XNamespace D = "DAV:";
    private static readonly XNamespace Z = "urn:schemas-microsoft-com:";

    [Fact]
    public async Task FilesAndCollectionsRoundTrip()
    {
        await using var rig = new WebDavRig();
        var options = await rig.Send("OPTIONS", "/");
        Assert.Equal(("1, 2", "DAV"), (options.Headers["DAV"], options.Headers["MS-Author-Via"]));

        Assert.Equal(201, await rig.Status("MKCOL", "/a%20dir/"));
        Assert.Equal(405, await rig.Status("MKCOL", "/a%20dir/"));
        Assert.Equal(409, await rig.Status("MKCOL", "/no/parent"));
        Assert.Equal(415, await rig.Status("MKCOL", "/other", "<x/>"));
        Assert.Equal(409, await rig.Status("PUT", "/no/parent", "x"));
        Assert.Equal(405, await rig.Status("PUT", "/a%20dir", "x"));
        Assert.Equal(201, await rig.Status("PUT", "/a%20dir/%C3%A9.txt", "one"));
        var replaced = await rig.Send("PUT", "/a%20dir/%C3%A9.txt", "0123456789");
        Assert.Equal(204, replaced.Status);
        Assert.Equal(["/a dir/\u00e9.txt", "/a dir/\u00e9.txt"], rig.Uploads);

        var got = await rig.Send("GET", "/a%20dir/%C3%A9.txt");
        Assert.Equal(("0123456789", replaced.Headers["ETag"], "sandbox"), (got.Body, got.Headers["ETag"], got.Headers["Content-Security-Policy"]));
        var part = await rig.Send("GET", "/a%20dir/%C3%A9.txt", headers: ("Range", "bytes=2-4"));
        Assert.Equal((206, "234", "bytes 2-4/10"), (part.Status, part.Body, part.Headers["Content-Range"]));
        var head = await rig.Send("HEAD", "/a%20dir/%C3%A9.txt");
        Assert.Equal((200, "", "10"), (head.Status, head.Body, head.Headers["Content-Length"]));
        Assert.Equal(304, await rig.Status("GET", "/a%20dir/%C3%A9.txt", headers: ("If-None-Match", got.Headers["ETag"])));
        Assert.Equal(412, await rig.Status("PUT", "/a%20dir/%C3%A9.txt", "x", headers: ("If-None-Match", "*")));
        Assert.Equal(400, await rig.Status("PUT", "/a%20dir/%C3%A9.txt", "x", headers: ("Content-Range", "bytes 0-0/10")));

        Assert.Equal(201, await rig.Status("COPY", "/a%20dir", headers: ("Destination", rig.Url("/copy/"))));
        Assert.Equal(412, await rig.Status("COPY", "/a%20dir", headers: [("Destination", "/copy"), ("Overwrite", "F")]));
        Assert.Equal(204, await rig.Status("COPY", "/a%20dir", headers: ("Destination", "/copy")));
        Assert.Equal(201, await rig.Status("COPY", "/a%20dir", headers: [("Destination", "/shallow"), ("Depth", "0")]));
        Assert.Equal(201, await rig.Status("MOVE", "/copy/%C3%A9.txt", headers: ("Destination", "/moved.txt")));
        Assert.Equal(201, await rig.Status("PUT", "/b", "b"));
        Assert.Equal(204, await rig.Status("MOVE", "/moved.txt", headers: ("Destination", "/b")));
        Assert.Equal("0123456789", await rig.Read("/b"));

        // A file replaces a collection, and a collection a file.
        Assert.Equal(204, await rig.Status("COPY", "/b", headers: ("Destination", "/shallow")));
        Assert.Equal(204, await rig.Status("MOVE", "/copy", headers: ("Destination", "/shallow")));
        Assert.Equal(204, await rig.Status("DELETE", "/a%20dir/"));
        Assert.Equal(404, await rig.Status("DELETE", "/a%20dir/"));
        Assert.Equal(404, await rig.Status("GET", "/a%20dir/%C3%A9.txt"));
        Assert.Equal(405, await rig.Status("GET", "/"));
        Assert.Equal(405, await rig.Status("POST", "/b", "x"));
        Assert.Equal(403, await rig.Status("DELETE", "/"));
        Assert.Equal(["b", "shallow"], await rig.Files());
        Assert.Empty(rig.Errors);
    }

    [Theory]
    [InlineData("MOVE", "/d/inner", "/d", 409)]
    [InlineData("COPY", "/d", "/d/inner/x", 409)]
    [InlineData("MOVE", "/d", "/d", 403)]
    [InlineData("MOVE", "/d", "/", 403)]
    [InlineData("MOVE", "/d", "/missing/x", 409)]
    [InlineData("MOVE", "/missing", "/d", 404)]
    public async Task ATransferThatWouldDestroyItsSourceChangesNothing(string method, string source, string destination, int status)
    {
        await using var rig = new WebDavRig();
        await rig.Status("MKCOL", "/d");
        await rig.Status("MKCOL", "/d/inner");
        await rig.Status("PUT", "/d/inner/f", "f");

        Assert.Equal(status, await rig.Status(method, source, headers: ("Destination", destination)));
        Assert.Equal("f", await rig.Read("/d/inner/f"));
    }

    [Fact]
    public async Task PropFindAnswersEveryForm()
    {
        await using var rig = new WebDavRig(quota: 1000);
        await rig.Status("MKCOL", "/d");
        await rig.Status("PUT", "/d/f%20%26.txt", "hello");

        var all = await rig.Send("PROPFIND", "/", headers: ("Depth", "1"));
        Assert.Equal(207, all.Status);
        Assert.Equal(["/", "/d/"], WebDavRig.Hrefs(all));
        Assert.DoesNotContain("quota", all.Body);
        var child = await rig.Send("PROPFIND", "/d", "<propfind xmlns='DAV:'><allprop/></propfind>", headers: ("Depth", "1"));
        Assert.Equal(["/d/", "/d/f%20%26.txt"], WebDavRig.Hrefs(child));
        XElement file = XDocument.Parse(child.Body).Descendants(D + "response").Last();
        Assert.Equal("5", file.Descendants(D + "getcontentlength").Single().Value);
        Assert.Equal("f &.txt", file.Descendants(D + "displayname").Single().Value);

        var names = await rig.Send("PROPFIND", "/d/f%20%26.txt", "<propfind xmlns='DAV:'><propname/></propfind>", headers: ("Depth", "0"));
        Assert.Contains("getcontentlength", names.Body);
        Assert.DoesNotContain(">5<", names.Body);

        var named = await rig.Send(
            "PROPFIND",
            "/",
            "<propfind xmlns='DAV:' xmlns:x='x:'><prop><quota-used-bytes/><quota-available-bytes/><x:none/></prop></propfind>",
            headers: ("Depth", "0"));
        XDocument quota = XDocument.Parse(named.Body);
        Assert.Equal(("5", "995"), (quota.Descendants(D + "quota-used-bytes").Single().Value, quota.Descendants(D + "quota-available-bytes").Single().Value));
        Assert.Contains("404 Not Found", named.Body);

        var infinite = await rig.Send("PROPFIND", "/");
        Assert.Equal(403, infinite.Status);
        Assert.Contains("propfind-finite-depth", infinite.Body);
        Assert.Equal(404, await rig.Status("PROPFIND", "/nothing", headers: ("Depth", "0")));

        await using var open = new WebDavRig(configure: s => s with { AllowInfiniteDepth = true, PathBase = "/dav" });
        await open.Status("MKCOL", "/dav/d");
        await open.Status("PUT", "/dav/d/f", "x");
        Assert.Equal(["/dav/", "/dav/d/", "/dav/d/f"], WebDavRig.Hrefs(await open.Send("PROPFIND", "/dav")));
        Assert.Equal(404, await open.Status("GET", "/d/f"));
        Assert.Equal(404, await open.Status("GET", "/davd"));
        Assert.Equal(403, await open.Status("COPY", "/dav/d/f", headers: ("Destination", "/outside")));
    }

    [Fact]
    public async Task PropertiesAreKeptFollowTheResourceAndAreNeverHalfSet()
    {
        await using var rig = new WebDavRig();
        await rig.Status("PUT", "/f", "x");
        const string Open = "<D:propertyupdate xmlns:D='DAV:' xmlns:Z='urn:schemas-microsoft-com:' xmlns:x='x:'>";
        var set = await rig.Send(
            "PROPPATCH",
            "/f",
            Open + "<D:set><D:prop><Z:Win32LastModifiedTime>Sun, 06 Nov 1994 08:49:37 GMT</Z:Win32LastModifiedTime>"
            + "<Z:Win32FileAttributes>00000020</Z:Win32FileAttributes><x:colour><x:is>blue</x:is></x:colour></D:prop></D:set></D:propertyupdate>");
        Assert.Equal(207, set.Status);
        Assert.Contains("200 OK", set.Body);
        Assert.DoesNotContain("403", set.Body);

        await rig.Status("COPY", "/f", headers: ("Destination", "/copy"));
        await rig.Status("MOVE", "/f", headers: ("Destination", "/g"));
        foreach (string path in new[] { "/copy", "/g" })
        {
            XDocument got = XDocument.Parse((await rig.Send("PROPFIND", path, headers: ("Depth", "0"))).Body);
            Assert.Equal("00000020", got.Descendants(Z + "Win32FileAttributes").Single().Value);
            Assert.Equal("blue", got.Descendants((XNamespace)"x:" + "colour").Single().Value);
        }

        var mixed = await rig.Send(
            "PROPPATCH", "/g", Open + "<D:set><D:prop><x:new>1</x:new><D:getetag>mine</D:getetag></D:prop></D:set></D:propertyupdate>");
        Assert.Contains("403 Forbidden", mixed.Body);
        Assert.Contains("424 Failed Dependency", mixed.Body);
        Assert.DoesNotContain("200 OK", mixed.Body);
        var large = await rig.Send(
            "PROPPATCH", "/g", Open + $"<D:set><D:prop><x:big>{new string('a', 5000)}</x:big></D:prop></D:set></D:propertyupdate>");
        Assert.Contains("507 Insufficient Storage", large.Body);
        Assert.DoesNotContain("x:new", (await rig.Send("PROPFIND", "/g", headers: ("Depth", "0"))).Body);

        await rig.Status("PROPPATCH", "/g", Open + "<D:remove><D:prop><x:colour/></D:prop></D:remove></D:propertyupdate>");
        Assert.DoesNotContain("blue", (await rig.Send("PROPFIND", "/g", headers: ("Depth", "0"))).Body);

        // A new file of the same name does not inherit them.
        await rig.Status("DELETE", "/g");
        await rig.Status("PUT", "/g", "again");
        Assert.DoesNotContain("Win32", (await rig.Send("PROPFIND", "/g", headers: ("Depth", "0"))).Body);
    }

    [Fact]
    public async Task ARejectedUploadLeavesTheOldFileAndRaisesNothing()
    {
        await using var rig = new WebDavRig(async e =>
        {
            using var reader = new StreamReader(await e.OpenReadAsync());
            return await reader.ReadToEndAsync() != "bad";
        });
        Assert.Equal(201, await rig.Status("PUT", "/f", "good"));
        Assert.Equal(403, await rig.Status("PUT", "/f", "bad"));
        Assert.Equal("good", await rig.Read("/f"));
        Assert.Equal(["/f"], rig.Uploads);
        Assert.Equal(["f"], await rig.Files());
    }

    [Fact]
    public async Task PermissionsAreEnforced()
    {
        await using var rig = new WebDavRig();
        await rig.Status("PUT", "/f", "x");
        await rig.Status("MKCOL", "/d");
        (string, string)[] to = [("Destination", "/to")];
        const string Patch = "<propertyupdate xmlns='DAV:'><set><prop><x xmlns='x:'>1</x></prop></set></propertyupdate>";
        foreach ((string method, string path, object? body, (string, string)[] headers) in new (string, string, object?, (string, string)[])[]
        {
            ("PUT", "/f", "y", []), ("PUT", "/new", "y", []), ("DELETE", "/f", null, []), ("DELETE", "/d", null, []),
            ("MKCOL", "/e", null, []), ("MOVE", "/f", null, to), ("COPY", "/f", null, to), ("PROPPATCH", "/f", Patch, []),
            ("LOCK", "/f", WebDavRig.LockInfo(), []), ("LOCK", "/unused", WebDavRig.LockInfo(), []),
        })
        {
            Assert.Equal((method, path, 403), (method, path, await rig.Status(method, path, body, "reader", headers)));
        }

        Assert.Equal(403, await rig.Status("DELETE", "/f", user: "keeper"));
        Assert.Equal(403, await rig.Status("MOVE", "/f", user: "keeper", headers: to));
        Assert.Equal(403, await rig.Status("COPY", "/f", user: "keeper", headers: ("Destination", "/d")));
        Assert.Equal(403, await rig.Status("PROPFIND", "/", user: "blind", headers: ("Depth", "1")));
        Assert.Equal(207, await rig.Status("PROPFIND", "/f", user: "blind", headers: ("Depth", "0")));
        Assert.Equal(["d", "f"], await rig.Files());
        Assert.Contains(rig.Audit, e => e is { Outcome: AuditOutcome.Denied, UserName: "reader", Action: AuditAction.Delete });
    }

    // Sent raw: a client library would tidy these before they left.
    [Theory]
    [InlineData("GET /../x")]
    [InlineData("GET /d/../../x")]
    [InlineData("GET /d/%2e%2e/x")]
    [InlineData("GET /d/./f")]
    [InlineData("GET /%2e%2e%2fx")]
    [InlineData("GET /d%2Ff")]
    [InlineData("GET /d%5c..%5cx")]
    [InlineData("GET /d\\x")]
    [InlineData("GET //x")]
    [InlineData("PUT /../x")]
    [InlineData("DELETE /..")]
    [InlineData("PROPFIND /%2e%2e/")]
    [InlineData("GET http://elsewhere.test/f")]
    [InlineData("COPY /f|/../x")]
    [InlineData("COPY /f|/d/%2e%2e/%2e%2e/x")]
    [InlineData("COPY /f|/d%2f..%2f..%2fx")]
    [InlineData("MOVE /f|http://elsewhere.test/x")]
    [InlineData("MOVE /f|http://127.0.0.1:1@elsewhere.test/x")]
    [InlineData("COPY /f|../x")]
    public async Task PathsThatReachOutsideTheShareAreRefused(string line)
    {
        await using var rig = new WebDavRig();
        await rig.Status("PUT", "/f", "x");
        string[] parts = line.Split('|');
        using var client = new TcpClient("127.0.0.1", rig.Server.LocalEndPoint.Port);
        NetworkStream stream = client.GetStream();
        string destination = parts.Length > 1 ? $"Destination: {parts[1]}\r\n" : "";
        await stream.WriteAsync(Encoding.ASCII.GetBytes(
            $"{parts[0]} HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Basic {WebDavRig.Basic("alice")}\r\nDepth: infinity\r\n{destination}Content-Length: 0\r\nConnection: close\r\n\r\n"));
        using var reader = new StreamReader(stream);
        string reply = await reader.ReadToEndAsync();

        string status = reply.Split(' ')[1];
        Assert.True(status is "400" or "403" or "502", reply);
        Assert.Equal(["f"], await rig.Files());
        if (status != "400")
        {
            Assert.Contains(rig.Audit, e => e is { Action: AuditAction.ResolvePath, Outcome: AuditOutcome.Denied });
        }
    }

    [Theory]
    [InlineData("COPY", "/f", "/")]
    [InlineData("MOVE", "/f", "/")]
    [InlineData("MOVE", "/", "/g")]
    public async Task MovingOrCopyingTheRootOrOntoItIsRefusedAndAudited(string method, string source, string destination)
    {
        await using var rig = new WebDavRig();
        await rig.Status("PUT", "/f", "x");

        Assert.Equal(403, await rig.Status(method, source, headers: ("Destination", destination)));

        Assert.Contains(rig.Audit, e => e is { Action: AuditAction.ResolvePath, Outcome: AuditOutcome.Denied });
    }

    [Theory]
    [InlineData("<!DOCTYPE p [<!ENTITY a 'aaaaaaaaaa'>]><propfind xmlns='DAV:'><allprop/></propfind>")]
    [InlineData("<!DOCTYPE p SYSTEM 'file:///etc/hostname'><propfind xmlns='DAV:'><allprop/></propfind>")]
    [InlineData("<propfind xmlns='DAV:'>")]
    [InlineData("not xml")]
    [InlineData("<other/>")]
    [InlineData("<propfind xmlns='DAV:'/>")]
    [InlineData("\u0000\u0001")]
    public async Task HostileDocumentsAreRefused(string document)
    {
        await using var rig = new WebDavRig();
        foreach (string method in new[] { "PROPFIND", "PROPPATCH", "LOCK" })
        {
            Assert.Equal(400, await rig.Status(method, "/", document, headers: ("Depth", "0")));
        }

        Assert.Empty(rig.Errors);
    }

    [Fact]
    public async Task SizesDepthsAndHeadersAreBounded()
    {
        await using var rig = new WebDavRig();
        string deep = "<propfind xmlns='DAV:'>" + string.Concat(Enumerable.Repeat("<a>", 5000)) + string.Concat(Enumerable.Repeat("</a>", 5000)) + "</propfind>";
        string wide = "<propfind xmlns='DAV:'>" + string.Concat(Enumerable.Repeat("<a/>", 20_000)) + "</propfind>";
        Assert.Equal(400, await rig.Status("PROPFIND", "/", deep, headers: ("Depth", "0")));
        Assert.Equal(400, await rig.Status("PROPFIND", "/", wide, headers: ("Depth", "0")));
        Assert.Equal(413, await rig.Status("PROPFIND", "/", new byte[2_000_000], headers: ("Depth", "0")));
        Assert.Equal(400, await rig.Status("PROPFIND", "/", headers: ("Depth", "2")));
        foreach (string header in new[]
        {
            "x", "(", "()", "(<a>", "<a>", "(Not)", "([x])", "(<a>) <b>", "(<a>) <b> (<c>)", "<%> (<a>)",
            "(" + string.Concat(Enumerable.Repeat("<a> ", 65)) + ")",
        })
        {
            Assert.Equal((header, 400), (header, await rig.Status("GET", "/", headers: ("If", header))));
        }

        Assert.Equal(400, await rig.Status("COPY", "/x"));
        Assert.Equal(400, await rig.Status("COPY", "/x", headers: [("Destination", "/y"), ("Overwrite", "maybe")]));
        Assert.Equal(400, await rig.Status("UNLOCK", "/x"));
        Assert.Equal(400, await rig.Status("LOCK", "/x", WebDavRig.LockInfo(), headers: ("Depth", "1")));
        Assert.Empty(rig.Errors);
    }
}
