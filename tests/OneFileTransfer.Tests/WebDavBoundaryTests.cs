using System.Net.Sockets;
using System.Text;

namespace OneFileTransfer.Tests;

public sealed class WebDavBoundaryTests
{
    private const string Windows = "urn:schemas-microsoft-com:";

    private static string Set(string ns, string name, string value) =>
        $"<propertyupdate xmlns='DAV:'><set><prop><{name} xmlns='{ns}'>{value}</{name}></prop></set></propertyupdate>";

    private static async Task<string> Patch(WebDavRig rig, string path, string body, string user = "alice")
    {
        var reply = await rig.Send("PROPPATCH", path, body, user);
        Assert.Equal(207, reply.Status);
        return reply.Body.Contains("507", StringComparison.Ordinal) ? "507" : reply.Body.Contains("200 OK", StringComparison.Ordinal) ? "200" : reply.Body;
    }

    private static async Task<bool> Holds(WebDavRig rig, string path, string marker) =>
        (await rig.Send("PROPFIND", path, headers: ("Depth", "0"))).Body.Contains(marker, StringComparison.Ordinal);

    [Fact]
    public async Task AUserIsStoppedAtThePropertyBudgetAndNobodyElseIs()
    {
        await using var rig = new WebDavRig(configure: s => s with { MaxPropertyBytesPerUser = 20_000 });
        string large = new('v', 3000);
        for (int i = 0; i < 5; i++)
        {
            await rig.Status("PUT", $"/f{i}", "x");
        }

        Assert.Equal("200", await Patch(rig, "/f0", Set("x:", "a", "kept" + large)));
        Assert.Equal("200", await Patch(rig, "/f1", Set("x:", "a", large)));
        Assert.Equal("200", await Patch(rig, "/f2", Set("x:", "a", large)));
        Assert.Equal("507", await Patch(rig, "/f3", Set("x:", "a", large)));
        Assert.False(await Holds(rig, "/f3", "vvv"));
        Assert.True(await Holds(rig, "/f0", "kept"));

        // The Windows properties do not push out anything else either.
        Assert.Equal("507", await Patch(rig, "/f3", Set(Windows, "Win32FileAttributes", large)));

        // A copy counts against whoever makes it, and another user has a budget of their own.
        Assert.Equal(201, await rig.Status("COPY", "/f0", user: "bob", headers: ("Destination", "/bobs")));
        Assert.True(await Holds(rig, "/bobs", "kept"));
        Assert.Equal("200", await Patch(rig, "/f4", Set("x:", "a", large), "bob"));

        // Room comes back with a removal, and shrinking a value is always possible.
        Assert.Equal("200", await Patch(rig, "/f1", Set("x:", "a", "small")));
        await rig.Status("DELETE", "/f2");
        Assert.Equal("200", await Patch(rig, "/f3", Set("x:", "a", large)));
    }

    [Fact]
    public async Task TheWindowsFileTimesOfOneUserMakeRoomOnlyForThatUser()
    {
        await using var rig = new WebDavRig(configure: s => s with { MaxPropertyBytesPerUser = 6_000, MaxPropertyBytes = 9_000 });
        string time = Set(Windows, "Win32CreationTime", "Wed, 01 Jan 2025 00:00:00 GMT");
        for (int i = 0; i < 20; i++)
        {
            await rig.Status("PUT", $"/f{i}", "x");
            Assert.Equal("200", await Patch(rig, $"/f{i}", time));
        }

        Assert.False(await Holds(rig, "/f0", "Win32CreationTime"));
        Assert.True(await Holds(rig, "/f19", "Win32CreationTime"));

        // The total is now nearly full of alice's: bob gets what is left and is then refused, and hers stay.
        int accepted = 0;
        await rig.Status("PUT", "/b", "x", "bob");
        while (accepted < 20)
        {
            await rig.Status("PUT", $"/b{accepted}", "x", "bob");
            if (await Patch(rig, $"/b{accepted}", Set("x:", "a", new string('v', 500)), "bob") == "507")
            {
                break;
            }

            accepted++;
        }

        Assert.InRange(accepted, 1, 5);
        Assert.True(await Holds(rig, "/f19", "Win32CreationTime"));
    }

    [Fact]
    public async Task PropertiesBelowACollectionFollowItAndLeaveItsNeighboursAlone()
    {
        await using var rig = new WebDavRig();
        await rig.Status("MKCOL", "/d");
        foreach (string path in new[] { "/d/f", "/d0", "/d.txt" })
        {
            await rig.Status("PUT", path, "x");
            await Patch(rig, path, Set("x:", "a", "mark"));
        }

        Assert.Equal(201, await rig.Status("MOVE", "/d", headers: ("Destination", "/e")));
        Assert.True(await Holds(rig, "/e/f", "mark"));
        Assert.Equal(204, await rig.Status("DELETE", "/e"));
        await rig.Status("MKCOL", "/e");
        await rig.Status("PUT", "/e/f", "x");
        Assert.False(await Holds(rig, "/e/f", "mark"));
        Assert.True(await Holds(rig, "/d0", "mark"));
        Assert.True(await Holds(rig, "/d.txt", "mark"));
    }

    [Fact]
    public async Task NothingIsEvaluatedOrShownBeforeAuthentication()
    {
        await using var rig = new WebDavRig();
        await rig.Status("PUT", "/f", "x");
        string token = await rig.Lock("/f");
        foreach (string head in new[]
        {
            "PROPFIND /f", $"GET /f\r\nIf: ({token})", "GET /f\r\nIf: (", "COPY /f\r\nDestination: http://elsewhere.test/x",
            "MOVE /f\r\nDestination: /%2e%2e/x", $"UNLOCK /f\r\nLock-Token: {token}", "LOCK /f", "GET /%2e%2e/x",
        })
        {
            string[] lines = head.Split("\r\n", 2);
            using var client = new TcpClient("127.0.0.1", rig.Server.LocalEndPoint.Port);
            NetworkStream stream = client.GetStream();
            string field = lines.Length > 1 ? lines[1] + "\r\n" : "";
            await stream.WriteAsync(Encoding.ASCII.GetBytes(
                $"{lines[0]} HTTP/1.1\r\nHost: 127.0.0.1\r\n{field}Content-Length: 0\r\nConnection: close\r\n\r\n"));
            using var reader = new StreamReader(stream);
            string reply = await reader.ReadToEndAsync();
            Assert.True(reply.StartsWith("HTTP/1.1 401 ", StringComparison.Ordinal), head + ": " + reply);
            Assert.DoesNotContain("urn:uuid", reply);
        }
    }

    [Theory]
    [InlineData("/x", 403)]
    [InlineData("/davx/y", 403)]
    [InlineData("/dav/../x", 403)]
    [InlineData("//elsewhere.test/dav/x", 403)]
    [InlineData("http://elsewhere.test/dav/x", 502)]
    [InlineData("/dav/y", 201)]
    public async Task ADestinationStaysInTheShare(string destination, int status)
    {
        await using var rig = new WebDavRig(configure: s => s with { PathBase = "/dav" });
        Assert.Equal(201, await rig.Status("PUT", "/dav/f", "x"));
        Assert.Equal(status, await rig.Status("COPY", "/dav/f", headers: ("Destination", destination)));
        Assert.Equal(status == 201 ? ["f", "y"] : ["f"], await rig.Files());
    }

    [Theory]
    [InlineData("COPY")]
    [InlineData("MOVE")]
    public async Task ReplacingACollectionRespectsOthersLocksBeneathIt(string method)
    {
        await using var rig = new WebDavRig();
        await rig.Status("MKCOL", "/src");
        await rig.Status("PUT", "/src/new", "new");
        await rig.Status("MKCOL", "/dst");
        await rig.Status("MKCOL", "/dst/sub");
        await rig.Status("PUT", "/dst/sub/f", "theirs");
        string token = await rig.Lock("/dst/sub/f");

        // Not with no token, and not with the holder's.
        foreach ((string, string)[] extra in new (string, string)[][] { [], [("If", $"<{rig.Url("/dst/sub/f")}> ({token})")] })
        {
            int status = await rig.Status(method, "/src", user: "bob", headers: [("Destination", "/dst"), .. extra]);
            Assert.Equal(423, status);
            Assert.Equal(207, (await rig.Send("DELETE", "/dst", user: "bob", headers: extra)).Status);
        }

        Assert.Equal(["dst", "dst/sub", "dst/sub/f", "src", "src/new"], await rig.Files());
        Assert.Equal(412, await rig.Status("LOCK", "/dst/sub/f", user: "bob", headers: ("If", $"({token})")));
        Assert.Equal(204, await rig.Status(method, "/src", headers: [("Destination", "/dst"), ("If", $"<{rig.Url("/dst/sub/f")}> ({token})")]));
    }
}
