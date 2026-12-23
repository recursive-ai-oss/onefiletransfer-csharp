using System.Globalization;
using System.Net;
using System.Runtime.InteropServices;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Sessions;

namespace OneFileTransfer.Fuzz;

// Path resolution: for any peer input the only outcomes are a path confined to the root, or a permission error.
internal static class PathTargets
{
    public static IEnumerable<FuzzTarget> All => [new("path", Run, Seeds)];

    private static IEnumerable<byte[]> Seeds() =>
        ((string[])[ "a/b", "../x", "/a/../b", "CON.txt", "a:b", "//h/s", "dir\n../x/y.", "x/..\\y", "d/report.csv.filepart", "a.????????.partial" ])
            .Select(Encoding.Unicode.GetBytes);

    private static void Run(byte[] data)
    {
        // UTF-16 code units, so that unpaired surrogates and every control character are reachable.
        var text = new string(MemoryMarshal.Cast<byte, char>(data));
        int split = text.IndexOf('\n', StringComparison.Ordinal);
        VirtualPath current = VirtualPath.Root;
        string input = text;
        if (split >= 0)
        {
            input = text[(split + 1)..];
            Fuzzing.Typed(() => current = VirtualPath.Parse(text[..split]));
        }

        Fuzzing.Typed(() => Check(current.Resolve(input)));
        if (VirtualPath.TryParseRelative(input, out VirtualPath literal))
        {
            Check(literal);
            Fuzzing.Require(literal == VirtualPath.Root.Resolve(input), "the two forms disagree");
        }
    }

    private static void Check(VirtualPath path)
    {
        Fuzzing.Require(path.Value.StartsWith('/'), "not rooted");
        Fuzzing.Require(path == VirtualPath.Parse(path.Value), "not stable");
        VirtualPath root = VirtualPath.Parse("home/u");
        Fuzzing.Require(root.Combine(path).IsWithin(root), "left the root");
        Fuzzing.Require(root.Combine(path).RelativeTo(root) == path, "does not rebase");
        if (!path.IsRoot)
        {
            foreach (string name in path.Value[1..].Split('/'))
            {
                Fuzzing.Require(VirtualPath.IsValidName(name), "invalid name");
                Fuzzing.Require(!name.Contains('\\', StringComparison.Ordinal) && name != "..", "escape");
            }
        }

        // A name with a temporary ending stands for another in the same directory.
        var names = new TemporaryNames([".filepart", ".????????.partial"]);
        if (names.Strip(path) is { } final)
        {
            Fuzzing.Require(!final.IsRoot && final.Parent == path.Parent, "a temporary name stands for one elsewhere");
            Fuzzing.Require(path.Name.StartsWith(final.Name, StringComparison.Ordinal), "a temporary name stands for another");
        }
    }
}
