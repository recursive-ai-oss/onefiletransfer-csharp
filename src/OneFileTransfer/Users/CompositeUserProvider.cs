namespace RecursiveAI.OneFileTransfer.Users;

/// <summary>
/// Asks several providers in order; the first to accept wins. A refusal by one does not stop the next, so to disable a user
/// disable them in every provider that knows them. When a provider fails with an exception, the login fails.
/// </summary>
public sealed class CompositeUserProvider : IUserAuthenticator, IAccessKeyProvider
{
    private readonly IUserAuthenticator[] _providers;

    /// <summary>Combines providers.</summary>
    /// <param name="providers">The providers, in the order to ask them. Access keys come from those that have them.</param>
    public CompositeUserProvider(params IUserAuthenticator[] providers)
    {
        ArgumentNullException.ThrowIfNull(providers);
        foreach (IUserAuthenticator provider in providers)
        {
            ArgumentNullException.ThrowIfNull(provider, nameof(providers));
        }

        _providers = [.. providers];
    }

    /// <inheritdoc/>
    public async ValueTask<User?> AuthenticateAsync(Credential credential, TransferConnection connection, CancellationToken cancellationToken)
    {
        foreach (IUserAuthenticator provider in _providers)
        {
            if (await provider.AuthenticateAsync(credential, connection, cancellationToken).ConfigureAwait(false) is { } user)
            {
                return user;
            }
        }

        return null;
    }

    /// <inheritdoc/>
    public async ValueTask<AccessKey?> FindAccessKeyAsync(string accessKeyId, CancellationToken cancellationToken)
    {
        foreach (IUserAuthenticator provider in _providers)
        {
            if (provider is IAccessKeyProvider keys
                && await keys.FindAccessKeyAsync(accessKeyId, cancellationToken).ConfigureAwait(false) is { } key)
            {
                return key;
            }
        }

        return null;
    }
}
