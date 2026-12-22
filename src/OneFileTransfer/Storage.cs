using RecursiveAI.OneFileTransfer.Stores;

namespace RecursiveAI.OneFileTransfer;

/// <summary>A store and the directory in it that belongs to one user.</summary>
/// <param name="Store">The store.</param>
/// <param name="Root">The user's directory in the store.</param>
public readonly record struct StorageLocation(IFileStore Store, VirtualPath Root);

/// <summary>
/// Where files live, possibly different per user. Templates use <c>{user}</c>, which is only ever replaced by a user name that is
/// safe as a single path name.
/// </summary>
public sealed class Storage
{
    private readonly Func<string, IFileStore> _store;
    private readonly string _prefix;

    // Where a client's transfers go. A server keeps each user in a directory of their own unless told otherwise; a client is
    // one program fetching and sending, so it uses exactly the place it was given.
    private readonly string _clientPrefix;

    private Storage(Func<string, IFileStore> store, string prefix, string? clientPrefix = null)
    {
        ArgumentNullException.ThrowIfNull(prefix);
        _store = store;
        _prefix = prefix.Trim('/');
        _clientPrefix = clientPrefix?.Trim('/') ?? _prefix;

        // Fail now, not at someone's first login, when the template itself is bad.
        StorageTemplate.ExpandPath(_prefix, "user");
    }

    /// <summary>
    /// A store held in memory, one for all users of this object. By default each user gets a directory of their own. Create it once
    /// and reuse it: each call makes a new, empty store.
    /// </summary>
    /// <param name="prefix">
    /// The directory template; an empty string makes all users share the root. By default a server's users each get <c>{user}</c>
    /// and a client uses the root.
    /// </param>
    /// <param name="capacityBytes">The most content the store holds, over all users. The default is 256 MiB.</param>
    public static Storage Memory(string? prefix = null, long capacityBytes = MemoryFileStore.DefaultCapacityBytes)
    {
        var store = new MemoryFileStore(capacityBytes);
        return new Storage(_ => store, prefix ?? StorageTemplate.UserPlaceholder, prefix ?? "");
    }

    /// <summary>
    /// A directory on disk, served by a <see cref="LocalFileStore"/>. <c>Storage.Local("/data/{user}/inbox")</c> gives each user that
    /// directory; a path without <c>{user}</c> gives each user a directory of their own under it. Links are never followed.
    /// </summary>
    /// <param name="directory">The directory or directory template. What precedes <c>{user}</c> is trusted and may hold links.</param>
    /// <param name="prefix">
    /// The directory template inside <paramref name="directory"/>; an empty string makes all users share the directory. By
    /// default a server's users each get <c>{user}</c> (or nothing more, when the directory already names the user), and a client
    /// uses the directory itself.
    /// </param>
    /// <exception cref="PermissionDeniedException">A name after <c>{user}</c> is not an allowed path name.</exception>
    public static Storage Local(string directory, string? prefix = null)
    {
        ArgumentException.ThrowIfNullOrEmpty(directory);
        string full = Path.GetFullPath(directory);
        int at = full.IndexOf(StorageTemplate.UserPlaceholder, StringComparison.Ordinal);
        string below = "";
        if (at >= 0)
        {
            // The store starts above the first name that depends on the user, so that name is checked like any other.
            int split = full.LastIndexOf(Path.DirectorySeparatorChar, at) + 1;
            below = full[split..].Replace(Path.DirectorySeparatorChar, '/').Trim('/');
            full = full[..split];
        }

        var store = new LocalFileStore(full);
        return new Storage(
            _ => store,
            $"{below}/{prefix ?? (at >= 0 ? "" : StorageTemplate.UserPlaceholder)}".Trim('/'),
            $"{below}/{prefix}".Trim('/'));
    }

    /// <summary>A store of your own. By default each of a server's users gets a directory of their own in it, and a client uses its root.</summary>
    /// <param name="store">The store.</param>
    /// <param name="prefix">The directory template; an empty string makes all users share the root.</param>
    public static Storage Custom(IFileStore store, string? prefix = null)
    {
        ArgumentNullException.ThrowIfNull(store);
        return new Storage(_ => store, prefix ?? StorageTemplate.UserPlaceholder, prefix ?? "");
    }

    /// <summary>A different store per user.</summary>
    /// <param name="storeForUser">
    /// Returns the store for a user name, which has already been checked to be a safe single name. Return the same instance for
    /// the same name each time: quota accounting and pending uploads are tracked per store instance.
    /// </param>
    /// <param name="prefix">The directory template inside that store.</param>
    public static Storage Custom(Func<string, IFileStore> storeForUser, string prefix = "")
    {
        ArgumentNullException.ThrowIfNull(storeForUser);
        return new Storage(
            name => VirtualPath.IsValidName(name)
                ? storeForUser(name)
                : throw new PermissionDeniedException("The user name cannot be used in a storage template."),
            prefix);
    }

    #region S3

    private static readonly System.Buffers.SearchValues<char> BucketNameCharacters =
        System.Buffers.SearchValues.Create("abcdefghijklmnopqrstuvwxyz0123456789.-");

    /// <summary>
    /// An S3 or S3-compatible bucket. By default each user gets a key prefix of their own in it; with <c>{user}</c> in the bucket
    /// name each user gets a bucket of their own, which must exist. A user name that does not fit a bucket name (lower-case
    /// letters, digits, dots and hyphens, 3 to 63 characters) is then refused.
    /// </summary>
    /// <param name="bucket">The bucket name or template.</param>
    /// <param name="prefix">
    /// The key prefix template. By default a server's users each get <c>{user}</c> (or none, when the bucket is already per user),
    /// and a client uses the top of the bucket.
    /// </param>
    /// <param name="settings">Region, credentials and sizes; AWS with the standard credential chain by default.</param>
    /// <param name="endpoint">
    /// The URL of an S3-compatible service, used instead of the settings' and of any configured one. Plain <c>http</c> is taken
    /// only for this machine, unless the settings allow it.
    /// </param>
    /// <exception cref="ArgumentException">The endpoint is not a usable URL.</exception>
    public static Storage S3(string bucket, string? prefix = null, S3ClientSettings? settings = null, string? endpoint = null)
    {
        ArgumentException.ThrowIfNullOrEmpty(bucket);
        if (endpoint is not null)
        {
            settings = (settings ?? new S3ClientSettings()) with { Endpoint = AwsEndpoints.Parse(endpoint, nameof(endpoint)) };
        }

        var client = new S3Client(settings);
        if (!bucket.Contains(StorageTemplate.UserPlaceholder, StringComparison.Ordinal))
        {
            var store = new S3FileStore(client, bucket);
            return new Storage(_ => store, prefix ?? StorageTemplate.UserPlaceholder, prefix ?? "");
        }

        // One store per bucket, because quota accounting and pending uploads are kept per store.
        var stores = new System.Collections.Concurrent.ConcurrentDictionary<string, S3FileStore>(StringComparer.Ordinal);
        return Custom(
            user =>
            {
                string name = StorageTemplate.Expand(bucket, user);
                return name.Length is >= 3 and <= 63 && char.IsAsciiLetterOrDigit(name[0]) && char.IsAsciiLetterOrDigit(name[^1])
                    && name.AsSpan().IndexOfAnyExcept(BucketNameCharacters) < 0
                    ? stores.GetOrAdd(name, static (n, c) => new S3FileStore(c, n), client)
                    : throw new PermissionDeniedException("The user name cannot be used in a bucket name.");
            },
            prefix ?? "");
    }

    #endregion

    #region Azure Blob

    private static readonly System.Buffers.SearchValues<char> ContainerNameCharacters =
        System.Buffers.SearchValues.Create("abcdefghijklmnopqrstuvwxyz0123456789-");

    /// <summary>
    /// An Azure Blob Storage container. By default each user gets a name prefix of their own in it; with <c>{user}</c> in the
    /// container name each user gets a container of their own, which must exist. A user name that does not fit a container name
    /// (lower-case letters, digits and single hyphens, 3 to 63 characters) is then refused.
    /// </summary>
    /// <param name="container">The container name or template.</param>
    /// <param name="prefix">The name prefix template; by default <c>{user}</c>, or none when the container is already per user. A client uses no prefix unless given one.</param>
    /// <param name="settings">
    /// Account, endpoint, credentials and sizes; the account and connection string of the environment and the credential chain by
    /// default.
    /// </param>
    /// <exception cref="ArgumentException">No account is configured, or the settings are not usable.</exception>
    public static Storage AzureBlob(string container, string? prefix = null, AzureBlobClientSettings? settings = null)
    {
        ArgumentException.ThrowIfNullOrEmpty(container);
        var client = new AzureBlobClient(settings);
        return PerContainer(
            container,
            prefix,
            name => new AzureBlobFileStore(client, name),
            static name => name.Length is >= 3 and <= 63 && name[0] != '-' && name[^1] != '-' && !name.Contains("--", StringComparison.Ordinal)
                && name.AsSpan().IndexOfAnyExcept(ContainerNameCharacters) < 0,
            "container");
    }

    #endregion

    #region Google Cloud Storage

    private static readonly System.Buffers.SearchValues<char> GcsBucketNameCharacters =
        System.Buffers.SearchValues.Create("abcdefghijklmnopqrstuvwxyz0123456789.-_");

    /// <summary>
    /// A Google Cloud Storage bucket. By default each user gets a name prefix of their own in it; with <c>{user}</c> in the
    /// bucket name each user gets a bucket of their own, which must exist. A user name that does not fit a bucket name
    /// (lower-case letters, digits, dots, hyphens and underscores, 3 to 63 characters) is then refused.
    /// </summary>
    /// <param name="bucket">The bucket name or template.</param>
    /// <param name="prefix">The name prefix template; by default <c>{user}</c>, or none when the bucket is already per user. A client uses no prefix unless given one.</param>
    /// <param name="settings">Endpoint, credentials and sizes; Google Cloud with Application Default Credentials by default.</param>
    public static Storage Gcs(string bucket, string? prefix = null, GcsClientSettings? settings = null)
    {
        ArgumentException.ThrowIfNullOrEmpty(bucket);
        var client = new GcsClient(settings);
        return PerContainer(
            bucket,
            prefix,
            name => new GcsFileStore(client, name),
            static name => name.Length is >= 3 and <= 63 && char.IsAsciiLetterOrDigit(name[0]) && char.IsAsciiLetterOrDigit(name[^1])
                && name.AsSpan().IndexOfAnyExcept(GcsBucketNameCharacters) < 0,
            "bucket");
    }

    #endregion

    // One store for a fixed name; for a name with {user}, one per name, because quota accounting and pending uploads are kept
    // per store.
    private static Storage PerContainer(string template, string? prefix, Func<string, IFileStore> create, Func<string, bool> isValid, string kind)
    {
        if (!template.Contains(StorageTemplate.UserPlaceholder, StringComparison.Ordinal))
        {
            IFileStore store = create(template);
            return new Storage(_ => store, prefix ?? StorageTemplate.UserPlaceholder, prefix ?? "");
        }

        var stores = new System.Collections.Concurrent.ConcurrentDictionary<string, IFileStore>(StringComparer.Ordinal);
        return Custom(
            user =>
            {
                string name = StorageTemplate.Expand(template, user);
                return isValid(name)
                    ? stores.GetOrAdd(name, static (n, c) => c(n), create)
                    : throw new PermissionDeniedException($"The user name cannot be used in a {kind} name.");
            },
            prefix ?? "");
    }

    /// <summary>Where a client signed in as <paramref name="userName"/> fetches to and sends from.</summary>
    internal StorageLocation ResolveForClient(string userName) => Locate(_clientPrefix, userName);

    /// <summary>The store and root for a user of a server.</summary>
    /// <exception cref="PermissionDeniedException">A template needs the name and it is not a safe path name.</exception>
    public StorageLocation Resolve(string userName) => Locate(_prefix, userName);

    private StorageLocation Locate(string prefix, string userName)
    {
        ArgumentException.ThrowIfNullOrEmpty(userName);
        VirtualPath root = StorageTemplate.ExpandPath(prefix, userName);
        return new StorageLocation(_store(userName), root);
    }
}
