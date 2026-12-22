namespace RecursiveAI.OneFileTransfer.Stores;

/// <summary>Reads one profile from a shared config or credentials file.</summary>
internal static class AwsProfileFile
{
    /// <summary>Adds the profile's settings to <paramref name="values"/>, replacing earlier ones; true if the profile is there.</summary>
    public static async ValueTask<bool> ReadAsync(
        string path,
        string profile,
        bool isConfig,
        Dictionary<string, string> values,
        int maxBytes,
        CancellationToken cancellationToken)
    {
        string[] lines;
        try
        {
            var info = new FileInfo(path);
            if (!info.Exists)
            {
                return false;
            }

            if (info.Length > maxBytes)
            {
                throw new RemoteStorageException("A shared AWS file is too large.") { ErrorCode = "NoCredentials" };
            }

            lines = await File.ReadAllLinesAsync(path, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            throw new RemoteStorageException("A shared AWS file could not be read.") { ErrorCode = "NoCredentials" };
        }

        return Parse(lines, profile, isConfig, values);
    }

    /// <summary>The lines of a shared file, or none if there is no file.</summary>
    public static string[] ReadLines(string path, int maxBytes)
    {
        try
        {
            var info = new FileInfo(path);
            if (!info.Exists)
            {
                return [];
            }

            return info.Length > maxBytes
                ? throw new RemoteStorageException("A shared AWS file is too large.") { ErrorCode = "NoCredentials" }
                : File.ReadAllLines(path);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            throw new RemoteStorageException("A shared AWS file could not be read.") { ErrorCode = "NoCredentials" };
        }
    }

    /// <summary>Adds the profile's settings to <paramref name="values"/>, replacing earlier ones; true if the profile is there.</summary>
    public static bool Parse(string[] lines, string profile, bool isConfig, Dictionary<string, string> values)
    {
        bool inProfile = false;
        bool found = false;
        foreach (string line in lines)
        {
            string text = line.Trim();
            if (text.Length == 0 || text[0] is '#' or ';')
            {
                continue;
            }

            if (text[0] == '[')
            {
                int end = text.IndexOf(']', StringComparison.Ordinal);
                string section = end > 0 ? text[1..end].Trim() : "";

                // The config file says "[profile name]" except for the default; the credentials file says "[name]".
                string? name = !isConfig ? section
                    : section == "default" ? section
                    : section.StartsWith("profile ", StringComparison.Ordinal) ? section["profile ".Length..].Trim()
                    : null;
                inProfile = name == profile;
                found |= inProfile;
                continue;
            }

            // Indented lines are the sub-settings of the setting above them.
            if (!inProfile || char.IsWhiteSpace(line[0]))
            {
                continue;
            }

            int equals = text.IndexOf('=', StringComparison.Ordinal);
            if (equals > 0 && text[(equals + 1)..].Trim() is { Length: > 0 } value)
            {
                values[text[..equals].Trim()] = value;
            }
        }

        return found;
    }

    /// <summary>
    /// A setting one service has in a <c>[services name]</c> section of the config file: a line <c>s3 =</c> followed by indented
    /// <c>key = value</c> lines. Null if it is not there.
    /// </summary>
    public static string? ServiceSetting(string[] lines, string services, string service, string key)
    {
        bool inSection = false;
        bool inService = false;
        string? found = null;
        foreach (string line in lines)
        {
            string text = line.Trim();
            if (text.Length == 0 || text[0] is '#' or ';')
            {
                continue;
            }

            if (text[0] == '[')
            {
                int end = text.IndexOf(']', StringComparison.Ordinal);
                string section = end > 0 ? text[1..end].Trim() : "";
                inSection = section.StartsWith("services ", StringComparison.Ordinal) && section["services ".Length..].Trim() == services;
                inService = false;
                continue;
            }

            int equals = text.IndexOf('=', StringComparison.Ordinal);
            if (!inSection || equals <= 0)
            {
                continue;
            }

            string name = text[..equals].Trim();
            if (!char.IsWhiteSpace(line[0]))
            {
                inService = name.Equals(service, StringComparison.OrdinalIgnoreCase);
            }
            else if (inService && name.Equals(key, StringComparison.OrdinalIgnoreCase) && text[(equals + 1)..].Trim() is { Length: > 0 } value)
            {
                found = value;
            }
        }

        return found;
    }
}
