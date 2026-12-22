using System.Globalization;
using System.Text;

namespace RecursiveAI.OneFileTransfer.Users;

/// <summary>
/// Parses the password file: <c>name:hash [option=value ...]</c>, one user a line. No message repeats anything from the file,
/// since any part of a mistyped line may be a secret.
/// </summary>
internal static class PasswordFile
{
    public const int MaxLineLength = 8192;

    private static readonly char[] Blanks = [' ', '\t'];

    public static UserSet Parse(byte[] content, IReadOnlyDictionary<string, Storage> targets)
    {
        // An editor or a copy that is still writing tends to stop in the middle of a line, or before the first one.
        if (content.Length == 0 || content[^1] != '\n')
        {
            throw new UserConfigurationException(
                "the file is empty or its last line has no line end, so it may be incomplete (for no users, leave a comment line)");
        }

        ReadOnlySpan<byte> bytes = content;
        if (bytes.StartsWith("\uFEFF"u8))
        {
            bytes = bytes[3..];
        }

        var users = new List<(StaticUser, UserProblem)>();
        var encoding = new UTF8Encoding(false, throwOnInvalidBytes: true);
        for (int number = 1; !bytes.IsEmpty; number++)
        {
            int end = bytes.IndexOf((byte)'\n');
            ReadOnlySpan<byte> raw = bytes[..end];
            bytes = bytes[(end + 1)..];

            // UTF-8 takes at most four bytes a character, so this bounds the work before decoding.
            if (raw.Length > MaxLineLength * 4)
            {
                throw new UserConfigurationException("the line is too long", number);
            }

            string line;
            try
            {
                line = encoding.GetString(raw);
            }
            catch (DecoderFallbackException)
            {
                throw new UserConfigurationException("not valid UTF-8", number);
            }

            if (line.Length > MaxLineLength)
            {
                throw new UserConfigurationException("the line is too long", number);
            }

            line = line.TrimEnd('\r').Trim(Blanks);
            if (line.Length != 0 && line[0] != '#')
            {
                users.Add(ParseLine(line, number, targets));
            }
        }

        return UserSet.Build(users);
    }

    private static (StaticUser, UserProblem) ParseLine(string line, int number, IReadOnlyDictionary<string, Storage> targets)
    {
        UserProblem problem = (field, reason, inner) => new UserConfigurationException($"{field}: {reason}", number, innerException: inner);
        int colon = line.IndexOf(':', StringComparison.Ordinal);
        string[] tokens = colon < 0 ? [] : line[(colon + 1)..].Split(Blanks, StringSplitOptions.RemoveEmptyEntries);
        if (tokens.Length == 0)
        {
            throw new UserConfigurationException("expected name:hash, or name:* for a user without a password", number);
        }

        string name = line[..colon];
        string? target = null;
        string? directory = null;
        Permissions? permissions = null;
        long? quota = null;
        bool? enabled = null;
        var keys = new List<AccessKeyConfiguration>();
        var publicKeys = new List<string>();
        var certificates = new List<CertificateMatch>();
        foreach (string token in tokens.AsSpan(1))
        {
            int equals = token.IndexOf('=', StringComparison.Ordinal);
            string option = equals < 0 ? "" : token[..equals];
            string value = token[(equals + 1)..];
            bool repeated = false;
            switch (option)
            {
                case "storage":
                    repeated = target is not null;
                    target = value;
                    break;
                case "directory":
                    repeated = directory is not null;
                    directory = value;
                    break;
                case "permissions":
                    repeated = permissions is not null;
                    permissions = UserSettingsReader.ReadPermissions(value.Split(','), problem);
                    break;
                case "quota":
                    repeated = quota is not null;
                    quota = long.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out long bytes)
                        ? bytes
                        : throw problem("quota", "a whole number of bytes");
                    break;
                case "enabled":
                    repeated = enabled is not null;
                    enabled = value switch
                    {
                        "true" => true,
                        "false" => false,
                        _ => throw problem("enabled", "true or false"),
                    };
                    break;
                case "key":
                    int split = value.IndexOf(':', StringComparison.Ordinal);
                    if (split < 0)
                    {
                        throw problem("key", "expected key=<access key id>:<secret access key>");
                    }

                    keys.Add(new AccessKeyConfiguration { AccessKeyId = value[..split], SecretAccessKey = value[(split + 1)..] });
                    break;
                case "publickey":
                    // An authorized_keys line without options or comment, with ':' where its blank would be.
                    int colonAt = value.IndexOf(':', StringComparison.Ordinal);
                    if (colonAt < 0 || value.AsSpan(0, colonAt).Contains('='))
                    {
                        throw problem("publickey", "expected publickey=<key type>:<base64 key>");
                    }

                    publicKeys.Add(string.Concat(value.AsSpan(0, colonAt), " ", value.AsSpan(colonAt + 1)));
                    break;
                case "certificate":
                    try
                    {
                        certificates.Add(CertificateMatch.Fingerprint(value));
                    }
                    catch (FormatException)
                    {
                        throw problem("certificate", "expected the SHA-256 fingerprint of the certificate, 64 hex digits");
                    }

                    break;
                case "password":
                    throw problem("password", "a password in clear is not accepted; put the result of PasswordHash.Create after the name");
                default:
                    throw new UserConfigurationException(
                        "unknown option; expected storage=, directory=, permissions=, quota=, enabled=, key=, publickey= or certificate=", number);
            }

            if (repeated)
            {
                throw problem(option, "given twice");
            }
        }

        var user = new StaticUser(name, UserSettingsReader.ReadStorage(name, target, directory, targets, problem))
        {
            PasswordHash = tokens[0] == "*" ? null : tokens[0],
            AccessKeys = keys,
            AuthorizedKeys = publicKeys,
            Certificates = certificates,
            Permissions = permissions ?? Permissions.All,
            QuotaBytes = quota,
            Enabled = enabled ?? true,
        };
        return (user, problem);
    }
}
