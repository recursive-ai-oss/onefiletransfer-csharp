using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using RecursiveAI.OneFileTransfer.Stores;

namespace RecursiveAI.OneFileTransfer.Users;

/// <summary>Builds the exception for a problem with one field of one user, saying where that user was written.</summary>
internal delegate UserConfigurationException UserProblem(string field, string reason, Exception? innerException = null);

/// <summary>
/// A checked, unchanging set of users: what both the static and the password-file providers look things up in.
/// </summary>
internal sealed class UserSet
{
    private const int MaxNameLength = 256;
    private const int MaxAccessKeyLength = 256;

    private readonly Dictionary<string, Entry> _users = new(StringComparer.Ordinal);
    private readonly Dictionary<string, (AccessKey Key, bool Enabled)> _keys = new(StringComparer.Ordinal);
    private readonly byte[] _dummySalt = RandomNumberGenerator.GetBytes(16);

    // The work every password check does, per hash function: that of the costliest hash in the set.
    private long _sha256Work;
    private long _sha512Work;

    private UserSet()
    {
    }

    public static UserSet Build(IEnumerable<(StaticUser User, UserProblem Problem)> users)
    {
        var set = new UserSet();
        foreach ((StaticUser user, UserProblem problem) in users)
        {
            set.Add(user, problem);
        }

        if (set._sha256Work == 0 && set._sha512Work == 0)
        {
            set._sha256Work = PasswordHash.DefaultIterations;
        }

        return set;
    }

    /// <summary>
    /// The user a credential belongs to, or null. Refusals for an unknown name, a disabled user and a credential that is not
    /// theirs look the same.
    /// </summary>
    public User? Authenticate(
        Credential credential, TransferConnection connection, TimeProvider time, Action<HashAlgorithmName, long>? workDone) =>
        credential switch
        {
            PasswordCredential password => CheckPassword(password, workDone),
            PublicKeyCredential key => CheckPublicKey(key, connection, time),
            ClientCertificateCredential certificate => CheckCertificate(certificate, time.GetUtcNow()),
            PartnerCredential partner => Find(partner.UserName!),
            _ => null,
        };

    /// <summary><see cref="Authenticate"/>, a password waiting for its turn among the checks running.</summary>
    public async ValueTask<User?> AuthenticateAsync(
        Credential credential,
        TransferConnection connection,
        TimeProvider time,
        Action<HashAlgorithmName, long>? workDone,
        PasswordCheckGate checks,
        CancellationToken cancellationToken)
    {
        if (credential is not PasswordCredential)
        {
            return Authenticate(credential, connection, time, workDone);
        }

        using (await checks.EnterAsync(connection, cancellationToken).ConfigureAwait(false))
        {
            return Authenticate(credential, connection, time, workDone);
        }
    }

    /// <summary>The user of a name, or null when there is none or it is disabled.</summary>
    public User? Find(string name) => _users.TryGetValue(name, out Entry? entry) && entry.Enabled ? entry.User : null;

    private User? CheckPublicKey(PublicKeyCredential credential, TransferConnection connection, TimeProvider time)
    {
        if (!_users.TryGetValue(credential.UserName!, out Entry? entry) || !entry.Enabled)
        {
            return null;
        }

        foreach (AuthorizedKey key in entry.Keys)
        {
            if (credential.KeyBlob.Span.SequenceEqual(key.Blob) && key.Allows(connection, time.GetUtcNow(), time.LocalTimeZone))
            {
                return entry.User;
            }
        }

        return null;
    }

    // Without a name the certificate must belong to exactly one user.
    private User? CheckCertificate(ClientCertificateCredential credential, DateTimeOffset now)
    {
        X509Certificate2 certificate = credential.Certificate;
        if (!ClientCertificates.IsUsable(certificate, now))
        {
            return null;
        }

        IEnumerable<Entry> candidates = credential.UserName is null ? _users.Values
            : _users.TryGetValue(credential.UserName, out Entry? named) ? [named]
            : [];
        Entry? found = null;
        foreach (Entry entry in candidates)
        {
            foreach (CertificateMatch match in entry.Certificates)
            {
                if (match.Matches(certificate, now))
                {
                    if (found is not null)
                    {
                        return null;
                    }

                    found = entry;
                    break;
                }
            }
        }

        return found is { Enabled: true } ? found.User : null;
    }

    /// <summary>
    /// Checks a password. An unknown name, a disabled user, a user without a password and a wrong password all return null after
    /// the same PBKDF2 work as a success, so that neither the result nor the time says which it was.
    /// </summary>
    public User? CheckPassword(PasswordCredential credential, Action<HashAlgorithmName, long>? workDone)
    {
        _users.TryGetValue(credential.UserName!, out Entry? entry);

        // An unusable password still costs a check, against the empty string.
        byte[]? encoded = PasswordHash.TryEncodePassword(credential.Password);
        byte[] password = encoded ?? [];
        ParsedPasswordHash? hash = entry?.Hash;
        bool matches = false;
        long sha256 = _sha256Work;
        long sha512 = _sha512Work;
        if (hash is not null)
        {
            matches = hash.Matches(password);
            workDone?.Invoke(hash.Algorithm, hash.Work);
            if (hash.IsSha512)
            {
                sha512 -= hash.Work;
            }
            else
            {
                sha256 -= hash.Work;
            }
        }

        // Users hashed at different times have different iteration counts; make up the difference.
        Spend(password, sha256, HashAlgorithmName.SHA256, 32, workDone);
        Spend(password, sha512, HashAlgorithmName.SHA512, 64, workDone);
        CryptographicOperations.ZeroMemory(password);
        return matches && encoded is not null && entry!.Enabled ? entry.User : null;
    }

    public AccessKey? FindAccessKey(string accessKeyId) =>
        _keys.TryGetValue(accessKeyId, out (AccessKey Key, bool Enabled) found) && found.Enabled ? found.Key : null;

    private void Spend(byte[] password, long work, HashAlgorithmName algorithm, int length, Action<HashAlgorithmName, long>? workDone)
    {
        if (work <= 0)
        {
            return;
        }

        // A check of a multi-block hash can cost more than one call may be asked for.
        for (long left = work; left > 0; left -= PasswordHash.MaxIterations)
        {
            Rfc2898DeriveBytes.Pbkdf2(password, _dummySalt, (int)Math.Min(left, PasswordHash.MaxIterations), algorithm, length);
        }

        workDone?.Invoke(algorithm, work);
    }

    private void Add(StaticUser definition, UserProblem problem)
    {
        string name = definition.Name;
        if (!IsValidUserName(name))
        {
            throw problem(
                "name",
                "a user name has 1 to 256 characters, no control characters, ':', '{' or '}', and no space at either end");
        }

        ParsedPasswordHash? hash = null;
        if (definition.PasswordHash is { } text)
        {
            if (!ParsedPasswordHash.TryParse(text, out hash, out string? reason))
            {
                throw problem("passwordHash", reason);
            }

            if (hash.IsSha512)
            {
                _sha512Work = Math.Max(_sha512Work, hash.Work);
            }
            else
            {
                _sha256Work = Math.Max(_sha256Work, hash.Work);
            }
        }

        if (definition.QuotaBytes is < 0)
        {
            throw problem("quotaBytes", "a quota cannot be negative");
        }

        if ((definition.Permissions & ~Permissions.All) != 0)
        {
            throw problem("permissions", "unknown permission");
        }

        var keys = new List<AuthorizedKey>();
        foreach (string? line in definition.AuthorizedKeys)
        {
            if (line is null || line.AsSpan().IndexOfAny('\r', '\n') >= 0)
            {
                throw problem("authorizedKeys", "each entry is one line of an authorized_keys file");
            }

            if (!AuthorizedKey.TryParse(line, out AuthorizedKey? parsed, out string? refusal))
            {
                throw problem("authorizedKeys", refusal);
            }

            keys.Add(parsed);
        }

        CertificateMatch[] certificates = [.. definition.Certificates];
        if (Array.IndexOf(certificates, null) >= 0)
        {
            throw problem("certificates", "expected a certificate match");
        }

        User user;
        try
        {
            user = new User(name, definition.Storage) { Permissions = definition.Permissions, QuotaBytes = definition.QuotaBytes };
        }
        catch (Exception e) when (e is FileTransferException or ArgumentException or IOException or UnauthorizedAccessException)
        {
            throw problem("storage", "the storage target cannot give this user a directory", e);
        }

        if (!_users.TryAdd(name, new Entry(user, hash, keys, certificates, definition.Enabled)))
        {
            throw problem("name", "another user has the same name");
        }

        foreach (AccessKeyConfiguration? key in definition.AccessKeys)
        {
            if (!IsValidKeyPart(key?.AccessKeyId, "/,:="))
            {
                throw problem("accessKeys", "an access key id is 1 to 256 visible ASCII characters without '/', ',', ':' or '='");
            }

            if (!IsValidKeyPart(key!.SecretAccessKey, ""))
            {
                throw problem("accessKeys", "a secret access key is 1 to 256 visible ASCII characters");
            }

            if (!_keys.TryAdd(key.AccessKeyId!, (new AccessKey(key.AccessKeyId!, key.SecretAccessKey!, user), definition.Enabled)))
            {
                throw problem("accessKeys", "another access key has the same id");
            }
        }
    }

    private static bool IsValidUserName(string name)
    {
        if (name.Length is 0 or > MaxNameLength || char.IsWhiteSpace(name[0]) || char.IsWhiteSpace(name[^1]))
        {
            return false;
        }

        foreach (char c in name)
        {
            if (char.IsControl(c) || c is ':' or '{' or '}' or '\u2028' or '\u2029')
            {
                return false;
            }
        }

        return true;
    }

    private static bool IsValidKeyPart(string? text, string refused)
    {
        if (text is null || text.Length is 0 or > MaxAccessKeyLength)
        {
            return false;
        }

        foreach (char c in text)
        {
            if (c is <= ' ' or > '~' || refused.Contains(c, StringComparison.Ordinal))
            {
                return false;
            }
        }

        return true;
    }

    private sealed class Entry(
        User user, ParsedPasswordHash? hash, List<AuthorizedKey> keys, CertificateMatch[] certificates, bool enabled)
    {
        public User User { get; } = user;

        public ParsedPasswordHash? Hash { get; } = hash;

        public List<AuthorizedKey> Keys { get; } = keys;

        public CertificateMatch[] Certificates { get; } = certificates;

        public bool Enabled { get; } = enabled;
    }
}

/// <summary>Turns the settings shared by the two file formats into a <see cref="StaticUser"/>.</summary>
internal static class UserSettingsReader
{
    public const string DefaultTarget = "default";

    public static Permissions ReadPermissions(IEnumerable<string?> names, UserProblem problem)
    {
        Permissions permissions = Permissions.None;
        foreach (string? name in names)
        {
            permissions |= name switch
            {
                "read" => Permissions.Read,
                "write" => Permissions.Write,
                "overwrite" => Permissions.Overwrite,
                "delete" => Permissions.Delete,
                "list" => Permissions.List,
                "mkdir" => Permissions.CreateDirectory,
                "all" => Permissions.All,
                "none" => Permissions.None,
                _ => throw problem("permissions", "a permission is read, write, overwrite, delete, list, mkdir, all or none"),
            };
        }

        return permissions;
    }

    /// <summary>The storage for a user from a target's name and, optionally, a directory inside what the target gives them.</summary>
    public static Storage ReadStorage(
        string userName,
        string? target,
        string? directory,
        IReadOnlyDictionary<string, Storage> targets,
        UserProblem problem)
    {
        if (!targets.TryGetValue(target ?? DefaultTarget, out Storage? storage) || storage is null)
        {
            throw problem(
                "storage",
                target is null ? "no storage is named and there is no target called 'default'" : "there is no storage target of this name");
        }

        if (directory is null || userName.Length == 0)
        {
            return storage;
        }

        try
        {
            // The directory is added below the target's own, so a configuration can only narrow what a target gives.
            StorageLocation location = storage.Resolve(userName);
            VirtualPath root = location.Root.Combine(VirtualPath.ParseRelative(StorageTemplate.Expand(directory, userName)));
            return Storage.Custom(location.Store, root.Value);
        }
        catch (Exception e) when (e is FileTransferException or ArgumentException or IOException or UnauthorizedAccessException)
        {
            throw problem("directory", "not a usable relative directory for this user", e);
        }
    }
}
