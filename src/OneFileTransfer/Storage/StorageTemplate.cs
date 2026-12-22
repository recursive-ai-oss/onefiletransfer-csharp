namespace RecursiveAI.OneFileTransfer.Stores;

/// <summary>Expands the <c>{user}</c> placeholder in path, bucket, container and prefix templates.</summary>
public static class StorageTemplate
{
    /// <summary>The placeholder.</summary>
    public const string UserPlaceholder = "{user}";

    /// <summary>
    /// Replaces <c>{user}</c> with the user name. A template without the placeholder is returned unchanged. The name must be a
    /// single safe path name, so it cannot add directories or climb out of one. A store with further rules for a bucket or
    /// container name must check the result itself.
    /// </summary>
    /// <exception cref="PermissionDeniedException">The template has the placeholder and the name is not safe.</exception>
    public static string Expand(string template, string userName)
    {
        ArgumentNullException.ThrowIfNull(template);
        ArgumentNullException.ThrowIfNull(userName);
        if (!template.Contains(UserPlaceholder, StringComparison.Ordinal))
        {
            return template;
        }

        return VirtualPath.IsValidName(userName)
            ? template.Replace(UserPlaceholder, userName, StringComparison.Ordinal)
            : throw new PermissionDeniedException("The user name cannot be used in a storage template.");
    }

    internal static VirtualPath ExpandPath(string template, string userName) =>
        template.Length == 0 ? VirtualPath.Root : VirtualPath.ParseRelative(Expand(template, userName));
}
