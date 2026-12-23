using System.Text;

namespace RecursiveAI.OneFileTransfer;

/// <summary>
/// A normalised, confined path: <c>/</c>-separated, starting at a root that it cannot leave. An instance can only be made by
/// parsing, which refuses every form that could escape the root, so code that receives one does not have to check again.
/// </summary>
/// <remarks>
/// The same rules apply on every protocol and every storage target, so that a name accepted by one is safe on all of them.
/// Refused with <see cref="PermissionDeniedException"/>: <c>..</c> above the root, NUL and other control characters, backslash,
/// a leading <c>//</c> (UNC form), a colon (drive letters and NTFS alternate data streams), Windows device names with or without
/// an extension, names ending in a dot or a space (Windows drops them, so two names would reach one file), unpaired surrogates,
/// names over <see cref="MaxNameBytes"/> and paths over <see cref="MaxPathBytes"/> UTF-8 bytes. Percent-decoding is the caller's
/// job and must happen exactly once, with strict UTF-8, before parsing.
/// </remarks>
public readonly struct VirtualPath : IEquatable<VirtualPath>
{
    /// <summary>The longest single name, in UTF-8 bytes.</summary>
    public const int MaxNameBytes = 255;

    /// <summary>The longest path a peer may name, in UTF-8 bytes.</summary>
    public const int MaxPathBytes = 4096;

    // Microsoft, "Naming Files, Paths, and Namespaces": reserved device names, also with any extension.
    private static readonly HashSet<string> DeviceNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$", "CLOCK$",
        "COM0", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9", "COM¹", "COM²", "COM³",
        "LPT0", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9", "LPT¹", "LPT²", "LPT³",
    };

    private readonly string? _value;

    private VirtualPath(string value) => _value = value;

    /// <summary>The root, <c>/</c>. This is also the default value.</summary>
    public static VirtualPath Root => default;

    /// <summary>The normalised form: <c>/</c>, or <c>/a/b</c> without a trailing slash.</summary>
    public string Value => _value ?? "/";

    /// <summary>True for <c>/</c>.</summary>
    public bool IsRoot => _value is null;

    /// <summary>The last name, or an empty string for the root.</summary>
    public string Name => _value is null ? "" : _value[(_value.LastIndexOf('/') + 1)..];

    /// <summary>The containing directory; the root is its own parent.</summary>
    public VirtualPath Parent
    {
        get
        {
            int slash = _value?.LastIndexOf('/') ?? 0;
            return slash <= 0 ? Root : new VirtualPath(_value![..slash]);
        }
    }

    /// <summary>Parses a path from the root. A relative path is taken as relative to the root.</summary>
    /// <exception cref="PermissionDeniedException">The path is not allowed.</exception>
    public static VirtualPath Parse(string path) => Root.Resolve(path);

    /// <summary>
    /// Resolves what a peer sent against this directory, for protocols with a working directory or URL paths. A path starting with
    /// <c>/</c> starts at this root (never at the host's file system root). <c>.</c> and repeated or trailing slashes are dropped;
    /// <c>..</c> removes a name, and is refused when there is none left to remove. An empty string is this directory.
    /// </summary>
    /// <exception cref="PermissionDeniedException">The path is not allowed.</exception>
    public VirtualPath Resolve(string path)
    {
        ArgumentNullException.ThrowIfNull(path);
        CheckCharacters(path);
        if (path.StartsWith("//", StringComparison.Ordinal))
        {
            throw Refused("UNC form");
        }

        List<string> names = [];
        if (!path.StartsWith('/') && _value is not null)
        {
            names.AddRange(_value[1..].Split('/'));
        }

        foreach (string name in path.Split('/'))
        {
            switch (name)
            {
                case "" or ".":
                    break;
                case "..":
                    if (names.Count == 0)
                    {
                        throw Refused("it climbs above the root");
                    }

                    names.RemoveAt(names.Count - 1);
                    break;
                default:
                    CheckName(name);
                    names.Add(name);
                    break;
            }
        }

        return Join(names);
    }

    /// <summary>
    /// Parses a name that must be relative and literal, such as an object key or a file name received in a message. Unlike
    /// <see cref="Resolve"/> it refuses a leading slash, <c>.</c>, <c>..</c>, empty names inside the path and an empty string.
    /// One trailing slash is allowed and dropped.
    /// </summary>
    /// <exception cref="PermissionDeniedException">The name is not allowed.</exception>
    public static VirtualPath ParseRelative(string name)
    {
        ArgumentNullException.ThrowIfNull(name);
        CheckCharacters(name);
        if (name.Length == 0 || name[0] == '/')
        {
            throw Refused(name.Length == 0 ? "empty name" : "absolute path where a relative one is required");
        }

        string[] parts = (name[^1] == '/' ? name[..^1] : name).Split('/');
        foreach (string part in parts)
        {
            CheckName(part);
        }

        return Join(parts);
    }

    /// <summary>Returns this path with one more name.</summary>
    /// <exception cref="PermissionDeniedException">The name is not allowed or contains a slash.</exception>
    public VirtualPath Append(string name)
    {
        ArgumentNullException.ThrowIfNull(name);
        CheckCharacters(name);
        if (name.Contains('/', StringComparison.Ordinal))
        {
            throw Refused("a single name may not contain a slash");
        }

        CheckName(name);
        return new VirtualPath($"{_value}/{name}");
    }

    /// <summary>
    /// Returns <paramref name="relative"/> placed under this path. Used to map a path inside a user's root to the store's path;
    /// the combined length is not checked against <see cref="MaxPathBytes"/>.
    /// </summary>
    public VirtualPath Combine(VirtualPath relative) => relative.IsRoot ? this : new VirtualPath(_value + relative._value);

    /// <summary>True when this path is <paramref name="ancestor"/> or lies under it.</summary>
    public bool IsWithin(VirtualPath ancestor) =>
        ancestor._value is null
        || (_value is not null && _value.StartsWith(ancestor._value, StringComparison.Ordinal)
            && (_value.Length == ancestor._value.Length || _value[ancestor._value.Length] == '/'));

    /// <summary>The inverse of <see cref="Combine"/>: this path as seen from <paramref name="ancestor"/>.</summary>
    /// <exception cref="ArgumentException">This path is not within <paramref name="ancestor"/>.</exception>
    public VirtualPath RelativeTo(VirtualPath ancestor)
    {
        if (!IsWithin(ancestor))
        {
            throw new ArgumentException("The path is not within the given directory.", nameof(ancestor));
        }

        if (ancestor.IsRoot)
        {
            return this;
        }

        return Value.Length == ancestor.Value.Length ? Root : new VirtualPath(Value[ancestor.Value.Length..]);
    }

    /// <summary>True when <paramref name="name"/> is acceptable as a single path name.</summary>
    public static bool IsValidName(string name)
    {
        ArgumentNullException.ThrowIfNull(name);
        return !name.Contains('/', StringComparison.Ordinal) && CharacterProblem(name) is null && NameProblem(name) is null;
    }

    /// <summary>Like <see cref="ParseRelative"/>, returning false instead of throwing.</summary>
    public static bool TryParseRelative(string name, out VirtualPath path)
    {
        try
        {
            path = ParseRelative(name);
            return true;
        }
        catch (PermissionDeniedException)
        {
            path = Root;
            return false;
        }
    }

    /// <inheritdoc/>
    public bool Equals(VirtualPath other) => string.Equals(_value, other._value, StringComparison.Ordinal);

    /// <inheritdoc/>
    public override bool Equals(object? obj) => obj is VirtualPath other && Equals(other);

    /// <inheritdoc/>
    public override int GetHashCode() => StringComparer.Ordinal.GetHashCode(Value);

    /// <inheritdoc/>
    public override string ToString() => Value;

    /// <summary>Ordinal equality.</summary>
    public static bool operator ==(VirtualPath left, VirtualPath right) => left.Equals(right);

    /// <summary>Ordinal inequality.</summary>
    public static bool operator !=(VirtualPath left, VirtualPath right) => !left.Equals(right);

    // The child of this path for a name read from a directory, or false when the name or the whole path is not allowed.
    // Unlike parsing the whole path again, only what the name adds is looked at.
    internal bool TryAppend(string name, out VirtualPath child)
    {
        child = Root;
        if (!IsValidName(name))
        {
            return false;
        }

        string value = $"{_value}/{name}";
        if (Encoding.UTF8.GetByteCount(value) > MaxPathBytes)
        {
            return false;
        }

        child = new VirtualPath(value);
        return true;
    }

    private static VirtualPath Join(IReadOnlyCollection<string> names)
    {
        if (names.Count == 0)
        {
            return Root;
        }

        string value = "/" + string.Join('/', names);
        if (Encoding.UTF8.GetByteCount(value) > MaxPathBytes)
        {
            throw Refused("the path is too long");
        }

        return new VirtualPath(value);
    }

    private static void CheckCharacters(string path)
    {
        if (CharacterProblem(path) is { } problem)
        {
            throw Refused(problem);
        }
    }

    private static void CheckName(string name)
    {
        if (NameProblem(name) is { } problem)
        {
            throw Refused(problem);
        }
    }

    private static string? CharacterProblem(string path)
    {
        // Bound the work before scanning or splitting anything a peer made very long.
        if (path.Length > MaxPathBytes)
        {
            return "the path is too long";
        }

        for (int i = 0; i < path.Length; i++)
        {
            char c = path[i];
            if (c < ' ' || c == '\u007f')
            {
                return "control character";
            }

            if (c == '\\')
            {
                return "backslash";
            }

            if (char.IsSurrogate(c))
            {
                if (!char.IsHighSurrogate(c) || i + 1 >= path.Length || !char.IsLowSurrogate(path[i + 1]))
                {
                    return "unpaired surrogate";
                }

                i++;
            }
        }

        return null;
    }

    private static string? NameProblem(string name)
    {
        if (name.Length == 0 || name is "." or "..")
        {
            return "empty or relative name";
        }

        if (name.Contains(':', StringComparison.Ordinal))
        {
            return "colon (drive letter or alternate data stream)";
        }

        if (name[^1] is '.' or ' ')
        {
            return "name ending in a dot or space";
        }

        int dot = name.IndexOf('.', StringComparison.Ordinal);
        if (DeviceNames.Contains((dot < 0 ? name : name[..dot]).TrimEnd(' ')))
        {
            return "device name";
        }

        return Encoding.UTF8.GetByteCount(name) > MaxNameBytes ? "name too long" : null;
    }

    private static PermissionDeniedException Refused(string reason) => new($"The path is not allowed: {reason}.");
}
