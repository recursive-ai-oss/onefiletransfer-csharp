using System.Linq;
using System.Security.Cryptography;
using System.Text;
using RecursiveAI.OneFileTransfer.Stores;

namespace RecursiveAI.OneFileTransfer.Users;

/// <summary>Why an <c>authorized_keys</c> file, or a line of it, was not used.</summary>
/// <param name="Path">The file.</param>
/// <param name="Line">The line, counted from 1, or null when the whole file was refused.</param>
/// <param name="Reason">The problem. It never repeats the content of the file.</param>
public sealed record AuthorizedKeysProblem(string Path, int? Line, string Reason);

/// <summary>
/// Public-key logins from OpenSSH <c>authorized_keys</c> files (sshd(8)): one file per user, from a path template with
/// <c>{user}</c>, or one file whose keys sign in any of a set of users. The protocol has already verified that the peer holds
/// the private key; this only decides whether the key is listed and its options allow the login.
/// </summary>
/// <remarks>
/// The file is read at every attempt, so changes take effect at once. A line that is malformed, or carries an option that
/// cannot be enforced, is not used and is reported; a key that can be read on such a line does not sign in by any other line
/// of the file either, unless the line is a <c>cert-authority</c> one. The other lines still count. On Unix a file that others could have written is
/// not used at all (<see cref="StrictModes"/>).
/// </remarks>
public sealed class AuthorizedKeysUserProvider : IUserAuthenticator
{
    /// <summary>The largest key file read, in bytes.</summary>
    public const int MaxFileBytes = 16 * 1024 * 1024;

    private readonly string _template;
    private readonly Func<string, User?> _userFor;

    /// <summary>Creates the provider with your own rule for who exists.</summary>
    /// <param name="pathTemplate">
    /// The key file, such as <c>/etc/keys/{user}</c>. Without <c>{user}</c> it is one file whose keys are good for every user
    /// <paramref name="userFor"/> returns.
    /// </param>
    /// <param name="userFor">The user of a name, or null when there is none or it may not log in.</param>
    public AuthorizedKeysUserProvider(string pathTemplate, Func<string, User?> userFor)
    {
        ArgumentException.ThrowIfNullOrEmpty(pathTemplate);
        ArgumentNullException.ThrowIfNull(userFor);
        _template = Path.GetFullPath(pathTemplate);
        _userFor = userFor;
    }

    /// <summary>Creates the provider for listed users, with their storage, permissions and quota.</summary>
    /// <param name="pathTemplate">The key file; with <c>{user}</c>, one per user.</param>
    /// <param name="users">
    /// The users who may log in. A disabled one never does. Their other credentials are not used by this provider.
    /// </param>
    /// <exception cref="UserConfigurationException">A user is not valid.</exception>
    public AuthorizedKeysUserProvider(string pathTemplate, IEnumerable<StaticUser> users)
        : this(pathTemplate, new StaticUserProvider(users).Find)
    {
    }

    /// <summary>
    /// Creates the provider for whoever has a key file: each gets all permissions on <paramref name="storage"/> and no quota.
    /// </summary>
    /// <param name="pathTemplate">The key file of each user. It must contain <c>{user}</c>.</param>
    /// <param name="storage">Where the users' files live.</param>
    /// <exception cref="ArgumentException">The template has no <c>{user}</c>, which would let any name in.</exception>
    public AuthorizedKeysUserProvider(string pathTemplate, Storage storage)
        : this(pathTemplate, name => new User(name, storage))
    {
        ArgumentNullException.ThrowIfNull(storage);
        if (!pathTemplate.Contains(StorageTemplate.UserPlaceholder, StringComparison.Ordinal))
        {
            throw new ArgumentException("The template must contain {user}.", nameof(pathTemplate));
        }
    }

    /// <summary>
    /// True (the default) to refuse, on Unix, a key file that is writable by group or others, or that is in a directory that
    /// is; directories further up may be so only with the sticky bit. Who owns them is not checked. On Windows nothing is
    /// checked: restrict the files with access control lists.
    /// </summary>
    public bool StrictModes { get; init; } = true;

    /// <summary>
    /// A directory above which <see cref="StrictModes"/> does not look, as sshd stops at the home directory. Null (the default)
    /// checks up to the root.
    /// </summary>
    public string? StrictModesStopAt { get; init; }

    /// <summary>Told of files and lines that are not used, at every attempt that reads them.</summary>
    public Action<AuthorizedKeysProblem>? OnProblem { get; init; }

    /// <summary>The clock <c>expiry-time</c> is judged by; its local zone applies to times without <c>Z</c>.</summary>
    public TimeProvider TimeProvider { get; init; } = TimeProvider.System;

    /// <summary>A key's fingerprint as <c>ssh-keygen -l</c> prints it: <c>SHA256:</c> and unpadded base64.</summary>
    /// <param name="keyBlob">The key in SSH wire encoding.</param>
    public static string Fingerprint(ReadOnlySpan<byte> keyBlob) =>
        "SHA256:" + Convert.ToBase64String(SHA256.HashData(keyBlob)).TrimEnd('=');

    /// <inheritdoc/>
    public ValueTask<User?> AuthenticateAsync(Credential credential, TransferConnection connection, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(credential);
        ArgumentNullException.ThrowIfNull(connection);
        cancellationToken.ThrowIfCancellationRequested();

        // The name goes into a path, so only a single safe name gets that far.
        if (credential is not PublicKeyCredential key || !VirtualPath.IsValidName(key.UserName!) || _userFor(key.UserName!) is not { } user)
        {
            return new((User?)null);
        }

        return new(IsListed(key, connection) ? user : null);
    }

    private bool IsListed(PublicKeyCredential credential, TransferConnection connection)
    {
        string path = StorageTemplate.Expand(_template, credential.UserName!);
        byte[] content;
        try
        {
            if (!OperatingSystem.IsLinux() && !IsSpelledAsAsked(credential.UserName!))
            {
                return false;
            }

            var directories = new HashSet<string>(StringComparer.Ordinal);
            string file = KeyFile.Follow(path, directories);
            if (!File.Exists(file))
            {
                return false;
            }

            if (StrictModes && KeyFile.CheckModes(file, directories, ResolvedStop()) is { } refusal)
            {
                Report(path, null, refusal);
                return false;
            }

            using FileStream stream = File.OpenRead(file);
            content = BoundedRead.All(stream, MaxFileBytes);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or UserConfigurationException)
        {
            Report(path, null, e is UserConfigurationException ? "the file is too large" : "the file cannot be read");
            return false;
        }

        DateTimeOffset now = TimeProvider.GetUtcNow();
        bool listed = false;
        bool refused = false;
        ReadOnlySpan<char> all = Encoding.UTF8.GetString(content).AsSpan().TrimStart('\uFEFF');
        int number = 0;

        // As in sshd, a line ends at LF and nowhere else: a lone CR in a comment must not start a line of its own.
        foreach (Range range in all.Split('\n'))
        {
            number++;
            ReadOnlySpan<char> line = all[range];
            ReadOnlySpan<char> text = line.TrimStart(" \t");
            if (text.TrimEnd(" \t\r").IsEmpty || text[0] == '#')
            {
                continue;
            }

            string written = line.ToString();
            if (!AuthorizedKey.TryParse(written, out AuthorizedKey? entry, out string? reason))
            {
                List<byte[]> keys = AuthorizedKey.KeysOnRefusedLine(written);
                refused |= keys.Any(k => credential.KeyBlob.Span.SequenceEqual(k));
                Report(path, number, keys.Count == 0 ? reason : reason + "; its key is refused on every line of this file");
            }
            else if (credential.KeyBlob.Span.SequenceEqual(entry.Blob))
            {
                listed |= entry.Allows(connection, now, TimeProvider.LocalTimeZone);
            }
        }

        return listed && !refused;
    }

    private string? ResolvedStop()
    {
        if (StrictModesStopAt is not { } stop)
        {
            return null;
        }

        // Followed the same way as the file, so that the two are comparable.
        return KeyFile.Follow(Path.GetFullPath(stop), new HashSet<string>(StringComparer.Ordinal));
    }

    // Each part of the path that came from the name must be spelled that way on disk.
    private bool IsSpelledAsAsked(string userName)
    {
        for (int at = _template.IndexOf(StorageTemplate.UserPlaceholder, StringComparison.Ordinal);
            at >= 0;
            at = _template.IndexOf(StorageTemplate.UserPlaceholder, at + 1, StringComparison.Ordinal))
        {
            int end = _template.IndexOfAny([Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar], at);
            string part = StorageTemplate.Expand(end < 0 ? _template : _template[..end], userName);
            if ((File.Exists(part) || Directory.Exists(part)) && !KeyFile.IsSpelledExactly(part))
            {
                return false;
            }
        }

        return true;
    }

    private void Report(string path, int? line, string reason)
    {
        try
        {
            OnProblem?.Invoke(new AuthorizedKeysProblem(path, line, reason));
        }
        catch (Exception)
        {
            // The report must not fail the login.
        }
    }
}
