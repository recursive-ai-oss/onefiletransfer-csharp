using System.Xml.Linq;

namespace OneFileTransfer.Tests;

public sealed class WebDavLockTests
{
    private const string Patch = "<propertyupdate xmlns='DAV:'><set><prop><x xmlns='x:'>1</x></prop></set></propertyupdate>";

    private static (string, string) If(string token) => ("If", $"({token})");

    [Theory]
    [InlineData("bob")]
    [InlineData("alice")]
    public async Task WithoutTheTokenNothingChanges(string other)
    {
        await using var rig = new WebDavRig();
        await rig.Status("MKCOL", "/d");
        await rig.Status("PUT", "/d/f", "mine");
        await rig.Status("PUT", "/g", "g");
        string token = await rig.Lock("/d/f");

        Assert.Equal(423, await rig.Status("PUT", "/d/f", "theirs", other));
        Assert.Equal(423, await rig.Status("DELETE", "/d/f", user: other));
        Assert.Equal(423, await rig.Status("MOVE", "/d/f", user: other, headers: ("Destination", "/x")));
        Assert.Equal(423, await rig.Status("MOVE", "/g", user: other, headers: ("Destination", "/d/f")));
        Assert.Equal(423, await rig.Status("COPY", "/g", user: other, headers: ("Destination", "/d/f")));
        Assert.Equal(423, await rig.Status("PROPPATCH", "/d/f", Patch, other));
        Assert.Equal(423, await rig.Status("LOCK", "/d/f", WebDavRig.LockInfo(), other));
        Assert.Equal(423, await rig.Status("LOCK", "/d", WebDavRig.LockInfo("shared"), other));

        // The member keeps its collection from going.
        var delete = await rig.Send("DELETE", "/d", user: other);
        Assert.Equal(207, delete.Status);
        Assert.Equal(["/d/f"], WebDavRig.Hrefs(delete));
        Assert.Equal(207, await rig.Status("MOVE", "/d", user: other, headers: ("Destination", "/e")));
        Assert.Equal("mine", await rig.Read("/d/f"));

        // Another user's token is of no use to them; their own request with the right one is.
        if (other == "bob")
        {
            Assert.Equal(423, await rig.Status("PUT", "/d/f", "theirs", other, If(token)));
            Assert.Equal(403, await rig.Status("UNLOCK", "/d/f", user: other, headers: ("Lock-Token", token)));
        }

        Assert.Equal(412, await rig.Status("PUT", "/d/f", "theirs", headers: If("<urn:uuid:00000000-0000-0000-0000-000000000000>")));
        Assert.Equal(204, await rig.Status("PUT", "/d/f", "new", headers: If(token)));
        Assert.Equal(409, await rig.Status("UNLOCK", "/g", headers: ("Lock-Token", token)));
        Assert.Equal(204, await rig.Status("UNLOCK", "/d/f", headers: ("Lock-Token", token)));
        Assert.Equal(204, await rig.Status("DELETE", "/d", user: other));
    }

    [Fact]
    public async Task ALockedCollectionGuardsItsMembership()
    {
        await using var rig = new WebDavRig();
        await rig.Status("MKCOL", "/d");
        await rig.Status("PUT", "/d/f", "f");
        await rig.Status("PUT", "/g", "g");
        string token = await rig.Lock("/d", depth: "0");

        Assert.Equal(423, await rig.Status("PUT", "/d/new", "x", "bob"));
        Assert.Equal(423, await rig.Status("MKCOL", "/d/sub", user: "bob"));
        Assert.Equal(423, await rig.Status("DELETE", "/d/f", user: "bob"));
        Assert.Equal(423, await rig.Status("MOVE", "/d/f", user: "bob", headers: ("Destination", "/x")));
        Assert.Equal(423, await rig.Status("COPY", "/g", user: "bob", headers: ("Destination", "/d/new")));
        Assert.Equal(423, await rig.Status("LOCK", "/d/new", WebDavRig.LockInfo(), "bob"));
        // The members' own content is not covered by a lock of depth 0.
        Assert.Equal(204, await rig.Status("PUT", "/d/f", "theirs", "bob"));
        Assert.Equal(201, await rig.Status("PUT", "/d/new", "x", headers: ("If", $"<{rig.Url("/d")}> ({token})")));
        Assert.Equal(["d", "d/f", "d/new", "g"], await rig.Files());

        await rig.Status("UNLOCK", "/d", headers: ("Lock-Token", token));
        token = await rig.Lock("/d");
        Assert.Equal(423, await rig.Status("PUT", "/d/f", "x", "bob"));
        Assert.Equal(204, await rig.Status("PUT", "/d/f", "x", headers: If(token)));
        Assert.Equal(204, await rig.Status("DELETE", "/d", headers: If(token)));
        Assert.False(await rig.IsLocked("/"));
        Assert.Equal(201, await rig.Status("MKCOL", "/d", user: "bob"));
    }

    [Fact]
    public async Task SharedLocksAdmitEachOfTheirHolders()
    {
        await using var rig = new WebDavRig();
        await rig.Status("PUT", "/f", "f");
        string alices = await rig.Lock("/f", scope: "shared");
        string bobs = await rig.Lock("/f", "bob", "shared");
        Assert.Equal(423, await rig.Status("LOCK", "/f", WebDavRig.LockInfo()));
        Assert.Equal(204, await rig.Status("PUT", "/f", "a", headers: If(alices)));
        Assert.Equal(204, await rig.Status("PUT", "/f", "b", "bob", If(bobs)));
        Assert.Equal(423, await rig.Status("PUT", "/f", "c"));
    }

    [Fact]
    public async Task LocksExpireUnlessRefreshed()
    {
        await using var rig = new WebDavRig();
        await rig.Status("PUT", "/f", "f");
        var taken = await rig.Send("LOCK", "/f", WebDavRig.LockInfo(), headers: ("Timeout", "Infinite, Second-100"));
        Assert.Contains("Second-3600", taken.Body);
        await rig.Status("UNLOCK", "/f", headers: ("Lock-Token", taken.Headers["Lock-Token"]));
        string token = await rig.Lock("/f", timeout: "Second-100");

        rig.Time.Now += TimeSpan.FromSeconds(99);
        Assert.Equal(412, await rig.Status("LOCK", "/f", user: "bob", headers: If(token)));
        var refreshed = await rig.Send("LOCK", "/f", headers: [If(token), ("Timeout", "Second-100")]);
        Assert.Equal((200, false), (refreshed.Status, refreshed.Headers.ContainsKey("Lock-Token")));
        Assert.Contains(token[1..^1], refreshed.Body);

        rig.Time.Now += TimeSpan.FromSeconds(99);
        Assert.Equal(423, await rig.Status("PUT", "/f", "x", "bob"));
        rig.Time.Now += TimeSpan.FromSeconds(1);
        Assert.Equal(412, await rig.Status("PUT", "/f", "x", headers: If(token)));
        Assert.Equal(412, await rig.Status("LOCK", "/f", headers: If(token)));
        Assert.Equal(204, await rig.Status("PUT", "/f", "x", "bob"));
    }

    // RFC 4918 §10.4.
    [Fact]
    public async Task IfListsAreEvaluated()
    {
        await using var rig = new WebDavRig();
        await rig.Status("PUT", "/f", "f");
        await rig.Status("PUT", "/g", "g");
        string tag = (await rig.Send("HEAD", "/f")).Headers["ETag"];
        string other = (await rig.Send("HEAD", "/g")).Headers["ETag"];
        string token = await rig.Lock("/f");
        Task<int> Get(string condition) => rig.Status("GET", "/f", headers: ("If", condition));

        Assert.Equal(200, await Get($"({token} [{tag}])"));
        Assert.Equal(412, await Get($"({token} [{other}])"));
        Assert.Equal(200, await Get($"({token} [{other}]) ([{tag}])"));
        Assert.Equal(200, await Get($"(Not <DAV:no-lock>)"));
        Assert.Equal(412, await Get($"(<DAV:no-lock>)"));
        Assert.Equal(412, await Get($"(Not {token})"));
        Assert.Equal(412, await Get($"([W/{tag}])"));
        Assert.Equal(200, await Get($"(Not [{other}] {token})"));
        Assert.Equal(200, await Get($"</g> ([{other}])"));
        Assert.Equal(412, await Get($"</g> ({token})"));
        Assert.Equal(412, await Get($"<http://elsewhere.test/g> (Not <DAV:no-lock>)"));
        Assert.Equal(403, await Get($"</%2e%2e/g> ([{other}])"));

        // Submitting a token counts however the list turns out, as long as some list holds.
        Assert.Equal(204, await rig.Status("PUT", "/f", "x", headers: ("If", $"(Not {token}) (Not <DAV:no-lock>)")));
    }

    [Fact]
    public async Task ALockOnAnUnusedNameIsAnEmptyFileUntilUnlocked()
    {
        await using var rig = new WebDavRig();
        var taken = await rig.Send("LOCK", "/new", WebDavRig.LockInfo());
        Assert.Equal(201, taken.Status);
        string token = taken.Headers["Lock-Token"];

        Assert.Equal(["/", "/new"], WebDavRig.Hrefs(await rig.Send("PROPFIND", "/", headers: ("Depth", "1"))));
        var get = await rig.Send("GET", "/new");
        Assert.Equal((200, ""), (get.Status, get.Body));
        Assert.Equal(405, await rig.Status("MKCOL", "/new", headers: If(token)));
        Assert.Equal(423, await rig.Status("PUT", "/new", "x", "bob"));
        Assert.Equal(409, await rig.Status("LOCK", "/no/parent", WebDavRig.LockInfo()));
        Assert.Empty(rig.Uploads);
        Assert.Empty(await rig.Files());

        Assert.Equal(204, await rig.Status("UNLOCK", "/new", headers: ("Lock-Token", token)));
        Assert.Equal(404, await rig.Status("GET", "/new"));

        token = await rig.Lock("/new");
        Assert.Equal(201, await rig.Status("PUT", "/new", "x", headers: If(token)));
        await rig.Status("UNLOCK", "/new", headers: ("Lock-Token", token));
        Assert.Equal("x", await rig.Read("/new"));
        Assert.Equal(["/new"], rig.Uploads);
    }

    // Such a user is told nothing about what is there: a lock on a file answers as one on a free name, as PUT does.
    [Fact]
    public async Task AUserWhoMayNotLookCannotTellALockOnAFileFromOneOnAFreeName()
    {
        await using var rig = new WebDavRig();
        await rig.Status("PUT", "/f", "f");
        foreach (string name in new[] { "/f", "/free" })
        {
            var reply = await rig.Send("LOCK", name, WebDavRig.LockInfo(), "writer");
            Assert.Equal(201, reply.Status);
            Assert.Equal(204, await rig.Status("DELETE", name, user: "writer", headers: If(reply.Headers["Lock-Token"])));
        }

        // The file the lock was taken on is deleted all the same.
        Assert.Empty(await rig.Files());
    }

    [Fact]
    public async Task LocksPerUserAreLimited()
    {
        await using var rig = new WebDavRig(configure: s => s with { MaxLocksPerUser = 2 });
        await rig.Lock("/a");
        await rig.Lock("/b");
        Assert.Equal(507, await rig.Status("LOCK", "/c", WebDavRig.LockInfo()));
        await rig.Lock("/c", "bob");
    }
}
