using System;
using System.Diagnostics.CodeAnalysis;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using RecursiveAI.OneFileTransfer.AspNetCore.Logging;
using RecursiveAI.OneFileTransfer.Users;

namespace RecursiveAI.OneFileTransfer.AspNetCore;

/// <summary>
/// Signs users in to the protocols with their ASP.NET Core Identity password, through the application's own
/// <see cref="SignInManager{TUser}"/>: lockout and the confirmation requirements of the sign-in options apply, and failures
/// count towards lockout.
/// <para>
/// A user with two-factor authentication on is refused: FTP, Basic authentication and the like carry a user name and a
/// password and nothing else, and accepting the password alone would bypass the second factor. Give such users a separate
/// credential, such as an access key, if they are to transfer files.
/// </para>
/// <para>
/// An AS2 partner, which proves itself by signing its message, is mapped to its Identity user without a password, provided
/// the user may sign in and is not locked out. Public keys and client certificates are not handled.
/// </para>
/// </summary>
/// <typeparam name="TUser">The Identity user type.</typeparam>
public sealed class IdentityUserAuthenticator<[DynamicallyAccessedMembers(DynamicallyAccessedMemberTypes.PublicParameterlessConstructor)] TUser> : IUserAuthenticator
    where TUser : class
{
    private readonly IServiceScopeFactory _scopes;
    private readonly Func<TUser, IServiceProvider, CancellationToken, ValueTask<User?>> _map;
    private readonly ILogger? _logger;

    /// <summary>Creates the authenticator.</summary>
    /// <param name="scopes">Makes the scope each sign-in runs in; the Identity managers are taken from it.</param>
    /// <param name="map">
    /// Says what a signed-in user may do: its storage, permissions and quota. Return null to refuse. It receives the services of
    /// the sign-in's scope.
    /// </param>
    /// <param name="logger">Where refusals are explained; they are never explained to the client.</param>
    public IdentityUserAuthenticator(
        IServiceScopeFactory scopes, Func<TUser, IServiceProvider, CancellationToken, ValueTask<User?>> map, ILogger? logger = null)
    {
        ArgumentNullException.ThrowIfNull(scopes);
        ArgumentNullException.ThrowIfNull(map);
        _scopes = scopes;
        _map = map;
        _logger = logger;
    }

    /// <inheritdoc/>
    public async ValueTask<User?> AuthenticateAsync(Credential credential, TransferConnection connection, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(credential);
        if (credential is not (PasswordCredential or PartnerCredential))
        {
            return null;
        }

        cancellationToken.ThrowIfCancellationRequested();
        AsyncServiceScope scope = _scopes.CreateAsyncScope();
        await using (scope.ConfigureAwait(false))
        {
            UserManager<TUser> users = scope.ServiceProvider.GetRequiredService<UserManager<TUser>>();
            SignInManager<TUser> signIn = scope.ServiceProvider.GetRequiredService<SignInManager<TUser>>();
            TUser? user = await users.FindByNameAsync(credential.UserName!).ConfigureAwait(false);
            bool accepted = credential is PasswordCredential password
                ? await CheckInTurnAsync(users, signIn, user, password.Password, connection, cancellationToken).ConfigureAwait(false)
                : user is not null && await signIn.CanSignInAsync(user).ConfigureAwait(false)
                    && !(users.SupportsUserLockout && await users.IsLockedOutAsync(user).ConfigureAwait(false));
            return accepted ? await _map(user!, scope.ServiceProvider, cancellationToken).ConfigureAwait(false) : null;
        }
    }

    // A line of its own: a sign-in also waits for the database, which must not hold up the logins of other providers.
    private static readonly PasswordCheckGate Checks = new(Environment.ProcessorCount);

    private async ValueTask<bool> CheckInTurnAsync(
        UserManager<TUser> users,
        SignInManager<TUser> signIn,
        TUser? user,
        string password,
        TransferConnection connection,
        CancellationToken cancellationToken)
    {
        using (await Checks.EnterAsync(connection, cancellationToken).ConfigureAwait(false))
        {
            return await CheckPasswordAsync(users, signIn, user, password).ConfigureAwait(false);
        }
    }

    private async ValueTask<bool> CheckPasswordAsync(UserManager<TUser> users, SignInManager<TUser> signIn, TUser? user, string password)
    {
        if (user is null)
        {
            Spend(users, password);
            return false;
        }

        // Asked before the password is looked at. SignInManager.CheckPasswordSignInAsync succeeds for such a user and leaves
        // the second factor to its caller, and here there is no way to ask for it.
        if (users.SupportsUserTwoFactor && await users.GetTwoFactorEnabledAsync(user).ConfigureAwait(false))
        {
            Spend(users, password);
            Refused("two-factor authentication is on, which a password alone does not satisfy");
            return false;
        }

        SignInResult result = await signIn.CheckPasswordSignInAsync(user, password, lockoutOnFailure: true).ConfigureAwait(false);
        if (result.Succeeded)
        {
            return true;
        }

        if (result.IsLockedOut || result.IsNotAllowed)
        {
            // No password was checked, and the answer should not come back sooner for it.
            Spend(users, password);
            Refused(result.IsLockedOut ? "the user is locked out" : "the user has not confirmed what the sign-in options require");
        }

        return false;
    }

    // Does the work of one password check, so that how long a refusal takes does not tell which names exist.
    private static void Spend(UserManager<TUser> users, string password)
    {
        try
        {
            users.PasswordHasher.HashPassword(null!, password);
        }
        catch (Exception e) when (e is NullReferenceException or ArgumentException)
        {
            // A hasher of the application's own that needs a user.
        }
    }

    private void Refused(string reason)
    {
        if (_logger is not null)
        {
            FileTransferLog.IdentitySignInRefused(_logger, reason);
        }
    }
}
