using System.Linq;
using System.Security.Cryptography;
using System.Text.Json;

namespace RecursiveAI.OneFileTransfer.Users;

/// <summary>A user given to a <see cref="StaticUserProvider"/> in code.</summary>
public sealed class StaticUser
{
    /// <summary>Describes a user.</summary>
    /// <param name="name">
    /// The user name, compared ordinally: at most 256 characters, no control characters, <c>:</c>, <c>{</c> or <c>}</c>, and no
    /// space at either end.
    /// </param>
    /// <param name="storage">Where the user's files live.</param>
    public StaticUser(string name, Storage storage)
    {
        ArgumentNullException.ThrowIfNull(name);
        ArgumentNullException.ThrowIfNull(storage);
        Name = name;
        Storage = storage;
    }

    /// <summary>The user name.</summary>
    public string Name { get; }

    /// <summary>Where the user's files live.</summary>
    public Storage Storage { get; }

    /// <summary>
    /// A hash from <see cref="Users.PasswordHash.Create"/>, never the password itself. Null (the default) means no password login.
    /// </summary>
    public string? PasswordHash { get; init; }

    /// <summary>The access keys that sign for this user. None by default.</summary>
    public IReadOnlyList<AccessKeyConfiguration> AccessKeys { get; init; } = [];

    /// <summary>What the user may do. The default is everything inside their own root.</summary>
    public Permissions Permissions { get; init; } = Permissions.All;

    /// <summary>The quota in bytes, or null (the default) for none.</summary>
    public long? QuotaBytes { get; init; }

    /// <summary>False to refuse every login of this user. The default is true.</summary>
    public bool Enabled { get; init; } = true;
}

/// <summary>
/// A fixed set of users, given in code or read once from a JSON configuration. Passwords are checked against their hashes, and
/// access keys are looked up by id. An unknown user, a disabled one and a wrong password cannot be told apart, by the result or
/// by the work done.
/// </summary>
public sealed class StaticUserProvider : IUserAuthenticator, IAccessKeyProvider
{
    /// <summary>The largest JSON configuration file read, in bytes.</summary>
    public const int MaxFileBytes = 16 * 1024 * 1024;

    private readonly UserSet _users;

    /// <summary>Creates the provider from users given in code.</summary>
    /// <exception cref="UserConfigurationException">A user is not valid, or a name or access key id is used twice.</exception>
    public StaticUserProvider(IEnumerable<StaticUser> users)
    {
        ArgumentNullException.ThrowIfNull(users);
        _users = UserSet.Build(users.Select(static (user, index) =>
        {
            ArgumentNullException.ThrowIfNull(user, nameof(users));
            return (user, (UserProblem)((field, reason, inner) =>
                new UserConfigurationException($"user {index + 1}, {field}: {reason}", innerException: inner)));
        }));
    }

    private StaticUserProvider(UserSet users) => _users = users;

    // Lets tests count the hashing done.
    internal Action<HashAlgorithmName, long>? WorkDone { get; set; }

    /// <summary>Reads users from a configuration, for example one filled by a configuration binder.</summary>
    /// <param name="configuration">The users.</param>
    /// <param name="targets">
    /// The storage targets users may name. A user who names none gets the one called <c>default</c>.
    /// </param>
    /// <exception cref="UserConfigurationException">A user is not valid; <see cref="UserConfigurationException.JsonPath"/> says which.</exception>
    public static StaticUserProvider FromConfiguration(UsersConfiguration configuration, IReadOnlyDictionary<string, Storage> targets)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        ArgumentNullException.ThrowIfNull(targets);
        if (configuration.Users is null)
        {
            throw new UserConfigurationException("expected a list of users", jsonPath: "$.users");
        }

        return new StaticUserProvider(UserSet.Build(configuration.Users.Select((user, index) => Read(user, index, targets))));
    }

    /// <summary>Reads users from JSON in UTF-8. Comments and trailing commas are allowed; unknown and repeated properties are not.</summary>
    /// <param name="utf8Json">The JSON.</param>
    /// <param name="targets">The storage targets users may name.</param>
    /// <exception cref="UserConfigurationException">The JSON or a user is not valid.</exception>
    public static StaticUserProvider FromJson(ReadOnlySpan<byte> utf8Json, IReadOnlyDictionary<string, Storage> targets)
    {
        if (utf8Json.StartsWith("\uFEFF"u8))
        {
            utf8Json = utf8Json[3..];
        }

        UsersConfiguration? configuration;
        try
        {
            configuration = JsonSerializer.Deserialize(utf8Json, UsersJsonContext.Default.UsersConfiguration);
        }
        catch (JsonException e)
        {
            // The parser's own message can quote the text, which may be part of a secret, so it is not passed on.
            throw new UserConfigurationException(
                "not valid JSON for a list of users: a syntax error, an unknown or repeated property, or a value of the wrong type",
                e.LineNumber is { } line ? (int)Math.Min(line + 1, int.MaxValue) : null,
                Printable(e.Path));
        }

        return configuration is null
            ? throw new UserConfigurationException("expected an object with a list of users", jsonPath: "$")
            : FromConfiguration(configuration, targets);
    }

    /// <summary>Reads users from a JSON file, once. See <see cref="FromJson"/>.</summary>
    /// <param name="path">The file. It may hold access-key secrets: let only the server's account read it.</param>
    /// <param name="targets">The storage targets users may name.</param>
    /// <exception cref="UserConfigurationException">The file is too large, or its content is not valid.</exception>
    /// <exception cref="IOException">The file cannot be read.</exception>
    public static StaticUserProvider FromJsonFile(string path, IReadOnlyDictionary<string, Storage> targets)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);
        using FileStream file = File.OpenRead(path);
        return FromJson(BoundedRead.All(file, MaxFileBytes), targets);
    }

    /// <summary>Reads users from a JSON file, all of them on one storage target, which is the one called <c>default</c>.</summary>
    /// <param name="path">The file.</param>
    /// <param name="storage">Where the users' files live.</param>
    public static StaticUserProvider FromJsonFile(string path, Storage storage)
    {
        ArgumentNullException.ThrowIfNull(storage);
        return FromJsonFile(path, new Dictionary<string, Storage> { [UserSettingsReader.DefaultTarget] = storage });
    }

    /// <inheritdoc/>
    public ValueTask<User?> AuthenticateAsync(Credential credential, TransferConnection connection, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(credential);
        cancellationToken.ThrowIfCancellationRequested();
        return new(credential is PasswordCredential password ? _users.Authenticate(password, WorkDone) : null);
    }

    /// <inheritdoc/>
    public ValueTask<AccessKey?> FindAccessKeyAsync(string accessKeyId, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(accessKeyId);
        cancellationToken.ThrowIfCancellationRequested();
        return new(_users.FindAccessKey(accessKeyId));
    }

    private static (StaticUser, UserProblem) Read(UserConfiguration? user, int index, IReadOnlyDictionary<string, Storage> targets)
    {
        string place = string.Create(System.Globalization.CultureInfo.InvariantCulture, $"$.users[{index}]");
        UserProblem problem = (field, reason, inner) =>
            new UserConfigurationException(reason, jsonPath: $"{place}.{field}", innerException: inner);
        if (user is null)
        {
            throw new UserConfigurationException("expected a user", jsonPath: place);
        }

        if (user.Password is not null)
        {
            throw problem("password", "a password in clear is not accepted; set passwordHash to the result of PasswordHash.Create");
        }

        string name = user.Name ?? throw problem("name", "a user needs a name");
        var result = new StaticUser(name, UserSettingsReader.ReadStorage(name, user.Storage, user.Directory, targets, problem))
        {
            PasswordHash = user.PasswordHash,
            AccessKeys = [.. user.AccessKeys ?? []],
            Permissions = user.Permissions is null ? Permissions.All : UserSettingsReader.ReadPermissions(user.Permissions, problem),
            QuotaBytes = user.QuotaBytes,
            Enabled = user.Enabled,
        };
        return (result, problem);
    }

    // A path names properties of the file, which are not to be trusted in a log line.
    private static string? Printable(string? path) =>
        path is null ? null : string.Concat(path.Take(128).Select(static c => c is >= ' ' and <= '~' ? c : '?'));
}

/// <summary>Reads a whole small file without trusting its length.</summary>
internal static class BoundedRead
{
    public static byte[] All(Stream stream, int maxBytes)
    {
        var content = new MemoryStream();
        var buffer = new byte[81920];
        int read;
        while ((read = stream.Read(buffer)) > 0)
        {
            if (content.Length + read > maxBytes)
            {
                throw new UserConfigurationException("the file is too large");
            }

            content.Write(buffer, 0, read);
        }

        return content.ToArray();
    }
}
