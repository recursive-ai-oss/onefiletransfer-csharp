using System.Globalization;
using System.Text;
using RecursiveAI.OneFileTransfer.Stores;

namespace RecursiveAI.OneFileTransfer.Ftp.Server;

[Flags]
internal enum MlsdFacts
{
    None = 0,
    Type = 1,
    Size = 2,
    Modify = 4,
    Perm = 8,
    All = Type | Size | Modify | Perm,
}

/// <summary>The lines of <c>LIST</c>, <c>MLSD</c> and <c>MLST</c>.</summary>
internal static class ListingFormat
{
    /// <summary>The <c>time-val</c> of RFC 3659 section 2.3, in UTC.</summary>
    public const string TimeFormat = "yyyyMMddHHmmss";

    /// <summary>
    /// A line in the shape of <c>ls -l</c>, which no document specifies but FTP clients parse. Owner, group and mode are
    /// placeholders; times are UTC, with the year instead of the time of day when older than half a year.
    /// </summary>
    public static string List(FileEntry entry, string name, DateTimeOffset now)
    {
        DateTimeOffset time = (entry.LastModified ?? DateTimeOffset.UnixEpoch).ToUniversalTime();
        bool recent = time > now.AddMonths(-6) && time <= now.AddDays(1);
        return string.Create(
            CultureInfo.InvariantCulture,
            $"{(entry.IsDirectory ? "drwxr-xr-x" : "-rw-r--r--")} 1 ftp ftp {entry.Length,13} {time:MMM dd} {time.ToString(recent ? "HH:mm" : " yyyy", CultureInfo.InvariantCulture)} {name}");
    }

    /// <summary>The <c>facts SP name</c> form of RFC 3659 section 7.</summary>
    public static string Machine(FileEntry entry, string name, MlsdFacts facts, Permissions permissions)
    {
        var line = new StringBuilder();
        if (facts.HasFlag(MlsdFacts.Type))
        {
            line.Append(entry.IsDirectory ? "type=dir;" : "type=file;");
        }

        if (facts.HasFlag(MlsdFacts.Size) && !entry.IsDirectory)
        {
            line.Append(CultureInfo.InvariantCulture, $"size={entry.Length};");
        }

        if (facts.HasFlag(MlsdFacts.Modify) && entry.LastModified is { } modified)
        {
            line.Append(CultureInfo.InvariantCulture, $"modify={modified.ToUniversalTime().ToString(TimeFormat, CultureInfo.InvariantCulture)};");
        }

        if (facts.HasFlag(MlsdFacts.Perm))
        {
            line.Append("perm=").Append(Perm(entry, permissions)).Append(';');
        }

        return line.Append(' ').Append(name).ToString();
    }

    // RFC 3659 section 7.5.5.
    private static string Perm(FileEntry entry, Permissions permissions)
    {
        bool write = permissions.HasFlag(Permissions.Write);
        bool delete = permissions.HasFlag(Permissions.Delete);
        bool movable = write && delete && !entry.Path.IsRoot;
        var perm = new StringBuilder(8);
        if (entry.IsDirectory)
        {
            _ = write ? perm.Append('c') : perm;
            _ = delete && !entry.Path.IsRoot ? perm.Append('d') : perm;
            _ = permissions != Permissions.None ? perm.Append('e') : perm;
            _ = movable ? perm.Append('f') : perm;
            _ = permissions.HasFlag(Permissions.List) ? perm.Append('l') : perm;
            _ = permissions.HasFlag(Permissions.CreateDirectory) ? perm.Append('m') : perm;
            _ = delete ? perm.Append('p') : perm;
        }
        else
        {
            _ = write ? perm.Append('a') : perm;
            _ = delete ? perm.Append('d') : perm;
            _ = movable ? perm.Append('f') : perm;
            _ = permissions.HasFlag(Permissions.Read) ? perm.Append('r') : perm;
            _ = write ? perm.Append('w') : perm;
        }

        return perm.ToString();
    }
}
