using RecursiveAI.OneFileTransfer;

namespace OneFileTransfer.Tests;

public class VirtualPathTests
{
    [Theory]
    [InlineData("/", "a/b", "/a/b")]
    [InlineData("/a", "b", "/a/b")]
    [InlineData("/a", "/b", "/b")]
    [InlineData("/a/b", "..", "/a")]
    [InlineData("/", "a/../b", "/b")]
    [InlineData("/", "a//b/./c/", "/a/b/c")]
    [InlineData("/a", "", "/a")]
    [InlineData("/", "/etc/passwd", "/etc/passwd")]
    [InlineData("/", ".hidden", "/.hidden")]
    [InlineData("/", "...a", "/...a")]
    [InlineData("/", "console.log", "/console.log")]
    [InlineData("/", "%2e%2e", "/%2e%2e")]
    public void ResolvesInsideTheRoot(string current, string input, string expected) =>
        Assert.Equal(expected, VirtualPath.Parse(current).Resolve(input).Value);

    public static TheoryData<string> Escapes() => new()
    {
        "..", "../x", "a/../../x", "/..", "/a/../..",
        "a\0b", "a\rb", "a\nb", "a\u007fb",
        "a\\b", "..\\x", "\\\\server\\share", "\\\\?\\C:\\x",
        "//server/share", "C:", "C:/Windows", "c:x", "file.txt:stream", "a/::$DATA",
        "CON", "con.txt", "a/NUL", "Aux.tar.gz", "COM1", "lpt9.log", "COM\u00b9", "CONIN$", "NUL .txt",
        "a.", "a ", "...", ".. ", "a/.. /b",
        "a\ud800", "\udc00a",
        new string('x', 256), new string('\u00e9', 128), string.Join('/', Enumerable.Repeat(new string('y', 200), 30)),
    };

    [Theory]
    [MemberData(nameof(Escapes), DisableDiscoveryEnumeration = true)]
    public void RefusesEscapesWithAPermissionError(string input)
    {
        PermissionDeniedException error = Assert.Throws<PermissionDeniedException>(() => VirtualPath.Root.Resolve(input));
        Assert.Equal(FailureKind.Permission, error.Kind);
        Assert.Throws<PermissionDeniedException>(() => VirtualPath.ParseRelative(input));
    }

    [Theory]
    [InlineData("/etc/passwd")]
    [InlineData("/a")]
    [InlineData("a/../b")]
    [InlineData("./a")]
    [InlineData("a//b")]
    [InlineData("")]
    public void LiteralNamesRefuseAbsoluteAndRelativeForms(string input) =>
        Assert.Throws<PermissionDeniedException>(() => VirtualPath.ParseRelative(input));

    [Fact]
    public void RandomHostileInputNeverLeavesTheRoot()
    {
        string[] pieces = ["..", ".", "/", "\\", "a", "b", ":", " ", "\0", "CON", "%2e", "\ud800", "\udc00", "~", "\u2215", "\uff0f"];
        var random = new Random(1);
        VirtualPath current = VirtualPath.Parse("/home");
        int accepted = 0;
        for (int i = 0; i < 200_000; i++)
        {
            var input = new StringBuilder();
            for (int n = random.Next(8); n > 0; n--)
            {
                input.Append(pieces[random.Next(pieces.Length)]);
            }

            VirtualPath path;
            try
            {
                path = current.Resolve(input.ToString());
            }
            catch (PermissionDeniedException)
            {
                continue;
            }

            accepted++;
            Assert.StartsWith("/", path.Value);
            Assert.Equal(path, VirtualPath.Parse(path.Value));
            if (!path.IsRoot)
            {
                Assert.All(path.Value[1..].Split('/'), name => Assert.True(VirtualPath.IsValidName(name), name));
            }

            current = accepted % 50 == 0 ? VirtualPath.Parse("/home") : path;
        }

        Assert.True(accepted > 10_000);
    }

    [Fact]
    public void ContainmentIsByWholeNames()
    {
        VirtualPath root = VirtualPath.Parse("/u/al");
        Assert.False(VirtualPath.Parse("/u/alice").IsWithin(root));
        Assert.Equal("/x", root.Combine(VirtualPath.Parse("x")).RelativeTo(root).Value);
        Assert.Throws<ArgumentException>(() => VirtualPath.Parse("/u/alice").RelativeTo(root));
    }

    [Theory]
    [InlineData("..")]
    [InlineData("a/b")]
    [InlineData("CON")]
    [InlineData("x:")]
    public void AUserNameCannotBendAStorageTemplate(string name)
    {
        Assert.Throws<PermissionDeniedException>(() => new User(name, Storage.Memory("home/{user}")));
        Assert.Throws<PermissionDeniedException>(() => new User(name, Storage.Custom(_ => null!)));
    }
}
