using System.Globalization;
using System.Net;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Clients;
using RecursiveAI.OneFileTransfer.WebDav;
using RecursiveAI.OneFileTransfer.WebDav.Client;

namespace OneFileTransfer.Fuzz;

internal static class WebDavTargets
{
    public static IEnumerable<FuzzTarget> All =>
    [
        new("webdav-server", Server, ServerSeeds),
        new("webdav-documents", Documents, DocumentSeeds),
        new("webdav-client", Client, ClientSeeds),
    ];

    private const string LockInfo = "<?xml version=\"1.0\"?><D:lockinfo xmlns:D=\"DAV:\"><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype><D:owner><D:href>me</D:href></D:owner></D:lockinfo>";

    private const string PropPatch = "<D:propertyupdate xmlns:D=\"DAV:\" xmlns:x=\"urn:x\" xmlns:Z=\"urn:schemas-microsoft-com:\"><D:set><D:prop><x:note a=\"1\">hi <x:b/></x:note><Z:Win32FileAttributes>00000020</Z:Win32FileAttributes></D:prop></D:set><D:remove><D:prop><x:gone/></D:prop></D:remove></D:propertyupdate>";

    private const string PropFind = "<D:propfind xmlns:D=\"DAV:\" xmlns:x=\"urn:x\"><D:prop><D:resourcetype/><D:getcontentlength/><D:quota-available-bytes/><D:lockdiscovery/><x:note/></D:prop></D:propfind>";

    private static IEnumerable<byte[]> ServerSeeds() => ((string[][])[
        ((string[])[ "OPTIONS /\n\n", "PROPFIND /\nDepth: 1\n\n", "MKCOL /n\n\n", "PUT /n/a\n\nbody", "GET /n/a\nRange: bytes=1-2\n\n", "HEAD /n/a\n\n", "DELETE /n\n\n" ]),
        ((string[])[ "PROPPATCH /f\n\n" + PropPatch, "PROPFIND /f\nDepth: 0\n\n" + PropFind, "COPY /f\nDestination: /c\nOverwrite: F\n\n", "MOVE /c\nHost: h\nDestination: https://h/d/c\nOverwrite: T\n\n", "PROPFIND /d\nDepth: infinity\n\n" ]),
        ((string[])[ "LOCK /f\nTimeout: Second-600\nDepth: 0\n\n" + LockInfo, "PUT /f\n\nrefused", "PUT /f\nIf: (<{lock}>)\n\nallowed", "LOCK /f\nIf: (<{lock}> [{etag}])\nTimeout: Infinite, Second-5\n\n", "UNLOCK /f\nLock-Token: <{lock}>\n\n" ]),
        ((string[])[ "LOCK /d\nDepth: infinity\n\n" + LockInfo, "MOVE /d/g\nDestination: /g\nIf: </d> (<{lock}>) (Not <DAV:no-lock>)\n\n", "DELETE /d\nHost: h\nIf: <https://h/d> (<{lock}>)\n\n" ]),
        ((string[])[ "PUT /n.filepart\n\nnew", "DELETE /f\n\n", "MOVE /n.filepart\nDestination: /f\n\n", "COPY /d\nDestination: /d/inside\n\n", "GET /%2e%2e/secret\n\n", "COPY /f\nDestination: /%2e%2e%2fsecret\n\n" ]),
    ]).Select(requests => Fuzzing.Bytes(string.Join("\n~\n", requests)));

    // Requests of one client against the handler, with what one response gave available to the next.
    private static void Server(byte[] data)
    {
        var sandbox = new Sandbox();
        var handler = new WebDavHandler(new WebDavServerSettings
        {
            Host = sandbox.Host,
            EndPoint = new IPEndPoint(IPAddress.Loopback, 0),
            AllowInfiniteDepth = true,
            OnError = sandbox.Report,
        });
        var remembered = new Dictionary<string, string>(StringComparer.Ordinal) { ["{lock}"] = "none", ["{etag}"] = "\"none\"" };
        foreach (byte[] record in Fuzzing.Split(data, "\n~\n", 16))
        {
            if (ScriptedRequest.Read(record, remembered) is not { } request)
            {
                continue;
            }

            if (request.Header("Authorization") is null)
            {
                request.Headers.Add(("Authorization", "Basic " + Convert.ToBase64String(Fuzzing.Bytes("alice:" + Sandbox.Password))));
            }

            if (request.ToExchange() is not { } exchange)
            {
                continue;
            }

            // A refusal comes out as a typed failure, which the HTTP server turns into a status.
            if (!Fuzzing.Typed(() => Fuzzing.Wait(handler.HandleAsync(exchange))))
            {
                continue;
            }

            string body = Fuzzing.Text(exchange.Response);
            Fuzzing.Require(request.Method == "GET" || !body.Contains(Sandbox.Outside, StringComparison.Ordinal), "another's file in a reply");
            Fuzzing.Require(request.Method != "GET" || body != Sandbox.Outside || request.Body.Length > 0, "another's file served");
            if (exchange.ResponseHeaders["Lock-Token"] is { } token)
            {
                remembered["{lock}"] = token.Trim('<', '>');
            }

            if (exchange.ResponseHeaders["ETag"] is { } tag)
            {
                remembered["{etag}"] = tag;
            }

            // What the server writes, our client reads.
            if (exchange.StatusCode == 207)
            {
            Fuzzing.Require(DavReplies.Parse(new MemoryStream(exchange.Response)) is not null, "an unreadable multistatus");
            }
        }

        sandbox.Check();
    }

    private static IEnumerable<byte[]> DocumentSeeds() => ((string[])[
        LockInfo, PropPatch, PropFind,
        "<D:multistatus xmlns:D=\"DAV:\"><D:response><D:href>/d/a%20b</D:href><D:propstat><D:prop><D:getcontentlength>3</D:getcontentlength><D:resourcetype><D:collection/></D:resourcetype></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response></D:multistatus>",
        "</a> (<urn:uuid:1> [\"e\"]) (Not <DAV:no-lock> [W/\"f\"])",
        "(<opaquelocktoken:x>)",
    ]).Select(Fuzzing.Bytes);

    // The XML bodies both ends read, and the If field.
    private static void Documents(byte[] data)
    {
        Typed(() => Dav.Parse(data));
        Typed(() => DavReplies.Parse(new MemoryStream(data)));
        Typed(() => IfHeader.Parse(Fuzzing.Text(data)));

        static void Typed(Action parse)
        {
            try
            {
                parse();
            }
            catch (Exception e) when (e is FileTransferException or DavException)
            {
            }
        }
    }

    private static IEnumerable<byte[]> ClientSeeds()
    {
        static string Entry(string href, bool directory) =>
            $"<D:response><D:href>{href}</D:href><D:propstat><D:prop><D:resourcetype>{(directory ? "<D:collection/>" : "")}</D:resourcetype><D:getcontentlength>3</D:getcontentlength><D:getlastmodified>Sun, 06 Nov 1994 08:49:37 GMT</D:getlastmodified><D:getetag>\"e\"</D:getetag><D:quota-available-bytes>9</D:quota-available-bytes><D:quota-used-bytes>1</D:quota-used-bytes></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>";

        static string Multi(params string[] entries) => "207\nContent-Type: application/xml\n\n<D:multistatus xmlns:D=\"DAV:\">" + string.Concat(entries) + "</D:multistatus>";

        yield return Fuzzing.Bytes(string.Join(
            "\n~\n",
            Multi(Entry("/", true)),
            Multi(Entry("/", true), Entry("/f", false), Entry("/d/", true)),
            Multi(Entry("/f", false)),
            Multi(Entry("/", true)),
            Multi(Entry("/d/", true), Entry("/d/g", false)),
            "200\nETag: \"e\"\nContent-Length: 3\n\nabc",
            "201\n\n",
            "200\nLock-Token: <urn:uuid:1>\n\n<D:prop xmlns:D=\"DAV:\"><D:lockdiscovery><D:activelock><D:lockscope><D:exclusive/></D:lockscope><D:timeout>Second-9</D:timeout><D:locktoken><D:href>urn:uuid:1</D:href></D:locktoken></D:activelock></D:lockdiscovery></D:prop>",
            "204\n\n"));
        yield return Fuzzing.Bytes(string.Join("\n~\n", Multi(Entry("/", true)), Multi(Entry("/", true)), Multi(Entry("/g", false)), Multi(Entry("/", true)), Multi(Entry("/d/", true), Entry("/d/..%2fx", false), Entry("http://elsewhere/d/h", false))));
        yield return Fuzzing.Bytes("301\nLocation: http://elsewhere/\n\n\n~\n401\nWWW-Authenticate: Basic\n\n");
        yield return Fuzzing.Bytes("200\n\n\n~\n507\n\nfull");
    }

    // Our client against a server that answers whatever it likes, one scripted response for each request.
    private static void Client(byte[] data)
    {
        var sandbox = new Sandbox();
        Fuzzing.Wait(Task.Run(async () =>
        {
            var settings = new WebDavClientSettings
            {
                Url = new Uri("https://server.test/"),
                UserName = "alice",
                Password = Sandbox.Password,
                HttpHandler = new ScriptedHandler(data),
                MaxFileBytes = Sandbox.MaxFileBytes,
                MaxListingEntries = 100,
                MaxDirectoryDepth = 3,
            };
            WebDavClient? client = null;
            if (await Fuzzing.TypedAsync(async () => client = await WebDavClient.ConnectAsync(settings)))
            {
                await using (client!)
                {
                    await Fuzzing.TypedAsync(() => client!.ListAsync(""));
                    await Fuzzing.TypedAsync(() => client!.GetEntryAsync("f"));
                    await Fuzzing.TypedAsync(() => client!.GetSpaceAsync());
                    await Fuzzing.TypedAsync(() => client!.DownloadDirectoryAsync("d", Storage.Custom(sandbox.Store, "home/u"), "copy"));
                    await Fuzzing.TypedAsync(() => client!.UploadAsync(TransferSource.FromStream(new MemoryStream([1, 2, 3])), "up"));
                    WebDavLock? held = null;
                    await Fuzzing.TypedAsync(async () => held = await client!.LockAsync("up"));
                    if (held is not null)
                    {
                        await Fuzzing.TypedAsync(() => client!.UnlockAsync(held));
                    }
                }
            }
        }));
        sandbox.Check();
    }
}
