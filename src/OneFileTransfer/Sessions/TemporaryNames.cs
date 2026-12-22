namespace RecursiveAI.OneFileTransfer.Sessions;

// The suffixes clients give a file while they upload it, before renaming it to its own name.
internal sealed class TemporaryNames
{
    private readonly string[] _suffixes;

    public TemporaryNames(IReadOnlyList<string> suffixes)
    {
        ArgumentNullException.ThrowIfNull(suffixes);
        _suffixes = [.. suffixes];
        foreach (string suffix in _suffixes)
        {
            if (string.IsNullOrEmpty(suffix) || suffix.Contains('/', StringComparison.Ordinal))
            {
                throw new ArgumentException("A temporary upload suffix is part of a file name: not empty and without '/'.", nameof(suffixes));
            }
        }
    }

    // The path a temporary one is for, or null when the path does not end in a suffix or nothing usable is left without it.
    public VirtualPath? Strip(VirtualPath path)
    {
        if (path.IsRoot)
        {
            return null;
        }

        string name = path.Name;
        foreach (string suffix in _suffixes)
        {
            if (name.Length > suffix.Length && EndsWith(name, suffix))
            {
                try
                {
                    return path.Parent.Combine(VirtualPath.ParseRelative(name[..^suffix.Length]));
                }
                catch (PermissionDeniedException)
                {
                    return null;
                }
            }
        }

        return null;
    }

    private static bool EndsWith(string name, string suffix)
    {
        for (int i = 1; i <= suffix.Length; i++)
        {
            if (suffix[^i] != '?' && suffix[^i] != name[^i])
            {
                return false;
            }
        }

        return true;
    }
}
