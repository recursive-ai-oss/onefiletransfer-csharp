using System.Linq;

namespace RecursiveAI.OneFileTransfer.Users;

/// <summary>
/// Finds a key file and checks that nobody but its owner can have written it, after sshd's <c>StrictModes</c>. Only permission
/// bits are checked: the base class library cannot tell who owns a file.
/// </summary>
internal static class KeyFile
{
    private const UnixFileMode OthersWrite = UnixFileMode.GroupWrite | UnixFileMode.OtherWrite;
    private const int MaxLinks = 40;

    /// <summary>
    /// The path with every symbolic link followed. <paramref name="directories"/> receives every directory passed through on
    /// the way.
    /// </summary>
    /// <exception cref="IOException">The path cannot be followed.</exception>
    public static string Follow(string path, ISet<string> directories)
    {
        string root = Path.GetPathRoot(path)!;
        string current = root;
        var names = new Stack<string>(Split(path[root.Length..]).Reverse());
        int links = 0;
        while (names.TryPop(out string? name))
        {
            directories.Add(current);
            if (name == ".")
            {
                continue;
            }

            if (name == "..")
            {
                current = Path.GetDirectoryName(current) ?? current;
                continue;
            }

            string next = Path.Join(current, name);
            if (new FileInfo(next).LinkTarget is { } target)
            {
                if (++links > MaxLinks)
                {
                    throw new IOException("Too many symbolic links.");
                }

                if (Path.IsPathRooted(target))
                {
                    root = Path.GetPathRoot(target)!;
                    current = root;
                    target = target[root.Length..];
                }

                foreach (string part in Split(target).Reverse())
                {
                    names.Push(part);
                }

                continue;
            }

            current = next;
        }

        return current;
    }

    /// <summary>
    /// Why the file may not be used, or null. The file and its directory must not be writable by group or others; neither may
    /// any other directory on the way, unless it has the sticky bit. Directories above <paramref name="stopAt"/> are not
    /// looked at. Nothing is checked on Windows.
    /// </summary>
    public static string? CheckModes(string file, IEnumerable<string> directories, string? stopAt)
    {
        if (OperatingSystem.IsWindows())
        {
            return null;
        }

        if ((File.GetUnixFileMode(file) & OthersWrite) != 0)
        {
            return "the file is writable by group or others";
        }

        string? parent = Path.GetDirectoryName(file);
        foreach (string directory in directories)
        {
            if (stopAt is not null && stopAt.StartsWith(Path.EndsInDirectorySeparator(directory) ? directory : directory + "/", StringComparison.Ordinal)
                && stopAt != directory)
            {
                continue;
            }

            UnixFileMode mode = File.GetUnixFileMode(directory);
            if ((mode & OthersWrite) != 0 && (directory == parent || (mode & UnixFileMode.StickyBit) == 0))
            {
                return "a directory holding the file is writable by group or others";
            }
        }

        return null;
    }

    /// <summary>
    /// Whether the last name of <paramref name="path"/> is on disk exactly as written. Case-insensitive file systems would
    /// otherwise give one user's file to a name that differs from theirs only in case.
    /// </summary>
    public static bool IsSpelledExactly(string path) =>
        Directory.EnumerateFileSystemEntries(Path.GetDirectoryName(path)!)
            .Any(entry => string.Equals(Path.GetFileName(entry), Path.GetFileName(path), StringComparison.Ordinal));

    private static string[] Split(string path) =>
        path.Split([Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar], StringSplitOptions.RemoveEmptyEntries);
}
