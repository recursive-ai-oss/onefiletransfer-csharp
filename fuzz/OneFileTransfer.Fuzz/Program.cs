using System;
using System.IO;
using System.Runtime.InteropServices;
using RecursiveAI.OneFileTransfer;
using SharpFuzz;

// Run by fuzz/run.sh under libFuzzer. "replay <file>..." runs saved inputs without it.
if (args.Length > 1 && args[0] == "replay")
{
    foreach (string file in args[1..])
    {
        PathTarget.Run(File.ReadAllBytes(file));
        Console.WriteLine("ok " + file);
    }

    return 0;
}

Fuzzer.LibFuzzer.Run(PathTarget.Run);
return 0;

// Path resolution: for any peer input the only outcomes are a path confined to the root, or a permission error.
internal static class PathTarget
{
    public static void Run(ReadOnlySpan<byte> data)
    {
        // UTF-16 code units, so that unpaired surrogates and every control character are reachable.
        var text = new string(MemoryMarshal.Cast<byte, char>(data));
        int split = text.IndexOf('\n', StringComparison.Ordinal);
        VirtualPath current = VirtualPath.Root;
        string input = text;
        if (split >= 0)
        {
            input = text[(split + 1)..];
            try
            {
                current = VirtualPath.Parse(text[..split]);
            }
            catch (PermissionDeniedException)
            {
            }
        }

        try
        {
            Check(current.Resolve(input));
        }
        catch (PermissionDeniedException)
        {
        }

        if (VirtualPath.TryParseRelative(input, out VirtualPath literal))
        {
            Check(literal);
            Require(literal == VirtualPath.Root.Resolve(input), "the two forms disagree");
        }
    }

    private static void Check(VirtualPath path)
    {
        Require(path.Value.StartsWith('/'), "not rooted");
        Require(path == VirtualPath.Parse(path.Value), "not stable");
        VirtualPath root = VirtualPath.Parse("home/u");
        Require(root.Combine(path).IsWithin(root), "left the root");
        Require(root.Combine(path).RelativeTo(root) == path, "does not rebase");
        if (!path.IsRoot)
        {
            foreach (string name in path.Value[1..].Split('/'))
            {
                Require(VirtualPath.IsValidName(name), "invalid name");
                Require(!name.Contains('\\', StringComparison.Ordinal) && name != "..", "escape");
            }
        }
    }

    private static void Require(bool condition, string what)
    {
        if (!condition)
        {
            throw new InvalidOperationException(what);
        }
    }
}
