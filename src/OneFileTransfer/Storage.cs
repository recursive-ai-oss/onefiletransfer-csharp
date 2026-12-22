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

    private Storage(Func<string, IFileStore> store, string prefix)
    {
        ArgumentNullException.ThrowIfNull(prefix);
        _store = store;
        _prefix = prefix.Trim('/');

        // Fail now, not at someone's first login, when the template itself is bad.
        StorageTemplate.ExpandPath(_prefix, "user");
    }

    /// <summary>
    /// A store held in memory, one for all users of this object. By default each user gets a directory of their own. Create it once
    /// and reuse it: each call makes a new, empty store.
    /// </summary>
    /// <param name="prefix">The directory template; an empty string makes all users share the root.</param>
    /// <param name="capacityBytes">The most content the store holds, over all users. The default is 256 MiB.</param>
    public static Storage Memory(string prefix = "{user}", long capacityBytes = MemoryFileStore.DefaultCapacityBytes)
    {
        var store = new MemoryFileStore(capacityBytes);
        return new Storage(_ => store, prefix);
    }

    /// <summary>
    /// A directory on disk, served by a <see cref="LocalFileStore"/>. <c>Storage.Local("/data/{user}/inbox")</c> gives each user that
    /// directory; a path without <c>{user}</c> gives each user a directory of their own under it. Links are never followed.
    /// </summary>
    /// <param name="directory">The directory or directory template. What precedes <c>{user}</c> is trusted and may hold links.</param>
    /// <param name="prefix">
    /// The directory template inside <paramref name="directory"/>. By default it is <c>{user}</c>, or nothing when the directory
    /// already names the user; an empty string makes all users share the directory.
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
        return new Storage(_ => store, $"{below}/{prefix ?? (at >= 0 ? "" : StorageTemplate.UserPlaceholder)}".Trim('/'));
    }

    /// <summary>A store of your own. By default each user gets a directory of their own in it.</summary>
    /// <param name="store">The store.</param>
    /// <param name="prefix">The directory template; an empty string makes all users share the root.</param>
    public static Storage Custom(IFileStore store, string prefix = "{user}")
    {
        ArgumentNullException.ThrowIfNull(store);
        return new Storage(_ => store, prefix);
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

    /// <summary>The store and root for a user.</summary>
    /// <exception cref="PermissionDeniedException">A template needs the name and it is not a safe path name.</exception>
    public StorageLocation Resolve(string userName)
    {
        ArgumentException.ThrowIfNullOrEmpty(userName);
        VirtualPath root = StorageTemplate.ExpandPath(_prefix, userName);
        return new StorageLocation(_store(userName), root);
    }
}
