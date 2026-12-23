using System.Collections.Concurrent;
using System.Net;
using System.Net.Http;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.AspNetCore;
using RecursiveAI.OneFileTransfer.Users;

namespace OneFileTransfer.AspNetCore.Tests;

public partial class IdentityTests
{
    private const string Password = "Identity-test-password-1";

    private static Task<Rig> StartAsync(params (string Key, string Value)[] more) => Rig.StartAsync(
        app => app.MapWebDav("/dav", s => s with { CredentialCacheLifetime = TimeSpan.Zero }),
        new(more.Select(m => KeyValuePair.Create(m.Key, (string?)m.Value)))
        {
            ["FileTransfer:storage:default:type"] = "local",
            ["FileTransfer:storage:default:directory"] = "files/{user}",
            // So that the lockout under test is Identity's.
            ["FileTransfer:limits:maxLoginFailuresPerAddress"] = "1000",
        },
        services: (services, transfer) =>
        {
            services.AddAuthentication();
            services.AddSingleton<MemoryUsers>();
            services.AddIdentityCore<IdentityUser>(o =>
            {
                o.SignIn.RequireConfirmedEmail = true;
                o.Lockout.MaxFailedAccessAttempts = 3;
                o.User.AllowedUserNameCharacters = string.Empty;
            })
                .AddUserStore<MemoryUserStore>()
                .AddSignInManager();
            transfer.AddIdentityUsers<IdentityUser>((user, scope, _) =>
                new(new User(user.UserName!, scope.GetRequiredService<StorageTargets>()["default"])));
        });

    private static async Task<IdentityUser> CreateAsync(Rig rig, string name, bool confirmed = true, bool twoFactor = false)
    {
        await using AsyncServiceScope scope = rig.App.Services.CreateAsyncScope();
        var users = scope.ServiceProvider.GetRequiredService<UserManager<IdentityUser>>();
        var user = new IdentityUser(name) { EmailConfirmed = confirmed, TwoFactorEnabled = twoFactor };
        Assert.True((await users.CreateAsync(user, Password)).Succeeded);
        return user;
    }

    private static async Task<HttpStatusCode> PutAsync(Rig rig, string user, string password)
    {
        using var http = new HttpClient(Rig.TrustAll());
        using var request = new HttpRequestMessage(HttpMethod.Put, new Uri(rig.Https, "/dav/file")) { Content = new ByteArrayContent([1]) };
        request.Headers.Authorization = Rig.Basic(user, password);
        using HttpResponseMessage response = await http.SendAsync(request);
        return response.StatusCode;
    }

    [Fact]
    public async Task AnIdentityUserSignsInWithTheirPasswordIntoTheStorageTheApplicationChooses()
    {
        await using Rig rig = await StartAsync();
        await CreateAsync(rig, "carol");
        Assert.Equal(HttpStatusCode.Unauthorized, await PutAsync(rig, "carol", "wrong"));
        Assert.Equal(HttpStatusCode.Unauthorized, await PutAsync(rig, "nobody", Password));
        Assert.Equal(HttpStatusCode.Created, await PutAsync(rig, "CAROL", Password));
        Assert.True(File.Exists(System.IO.Path.Combine(rig.Root, "files", "carol", "file")));
    }

    [Fact]
    public async Task FailuresLockTheAccountAsTheyDoOnTheWebSite()
    {
        await using Rig rig = await StartAsync();
        await CreateAsync(rig, "carol");
        for (int i = 0; i < 3; i++)
        {
            await PutAsync(rig, "carol", "wrong");
        }

        Assert.Equal(HttpStatusCode.Unauthorized, await PutAsync(rig, "carol", Password));
        Assert.Contains(rig.Logs.Entries, e => e.Id.Id == 1300 && e.Message.Contains("locked out", StringComparison.Ordinal));
        Assert.DoesNotContain(Password, rig.Logs.Text, StringComparison.Ordinal);
    }

    // Identity reads an accented letter written as one code point or as two as the same user, so they share one back-off.
    [Fact]
    public async Task SpellingsOfOneNameShareItsBackOff()
    {
        const string Composed = "andr\u00e9";
        const string Decomposed = "ANDRE\u0301";
        await using Rig rig = await StartAsync(
            ("FileTransfer:limits:maxLoginFailuresPerUser", "2"),
            ("FileTransfer:limits:loginBackoff", "00:00:30"),
            ("FileTransfer:limits:maxUserLoginBackoff", "00:00:30"));
        await CreateAsync(rig, Composed);
        await PutAsync(rig, Composed, "wrong");
        await PutAsync(rig, Composed, "wrong");
        Assert.Equal(HttpStatusCode.TooManyRequests, await PutAsync(rig, Decomposed, Password));
    }

    [Theory]
    [InlineData(false, false, "confirmed")]
    [InlineData(true, true, "two-factor")]
    public async Task AnUnconfirmedOrTwoFactorUserIsRefused(bool confirmed, bool twoFactor, string reason)
    {
        await using Rig rig = await StartAsync();
        await CreateAsync(rig, "carol", confirmed, twoFactor);
        Assert.Equal(HttpStatusCode.Unauthorized, await PutAsync(rig, "carol", Password));
        Assert.Contains(rig.Logs.Entries, e => e.Id.Id == 1300 && e.Message.Contains(reason, StringComparison.Ordinal));
    }

    [Theory]
    [InlineData(true, true)]
    [InlineData(false, false)]
    public async Task AnAs2PartnerIsItsUserOnlyWhileTheUserMaySignIn(bool confirmed, bool accepted)
    {
        await using Rig rig = await StartAsync();
        await CreateAsync(rig, "carol", confirmed, twoFactor: true);
        var authenticator = new IdentityUserAuthenticator<IdentityUser>(
            rig.App.Services.GetRequiredService<IServiceScopeFactory>(),
            (user, scope, _) => new(new User(user.UserName!, scope.GetRequiredService<StorageTargets>()["default"])));
        User? user = await authenticator.AuthenticateAsync(new PartnerCredential("carol"), new("as2", null, true), default);
        Assert.Equal(accepted, user is not null);
    }

    [Fact]
    public async Task IdentityWithoutASignInManagerStopsStartup()
    {
        var error = await Assert.ThrowsAsync<InvalidOperationException>(() => Rig.StartAsync(
            settings: new() { ["FileTransfer:storage:default:type"] = "memory" },
            services: (services, transfer) =>
            {
                services.AddIdentityCore<IdentityUser>();
                transfer.AddIdentityUsers<IdentityUser>((_, _, _) => new((User?)null));
            }));
        Assert.Contains("SignInManager", error.Message, StringComparison.Ordinal);
    }

    private sealed class MemoryUsers : ConcurrentDictionary<string, IdentityUser>;

    private sealed class MemoryUserStore(MemoryUsers users)
        : IUserPasswordStore<IdentityUser>, IUserEmailStore<IdentityUser>, IUserLockoutStore<IdentityUser>, IUserTwoFactorStore<IdentityUser>
    {
        public void Dispose()
        {
        }

        public Task<IdentityResult> CreateAsync(IdentityUser user, CancellationToken cancellationToken) => SaveAsync(user);

        public Task<IdentityResult> UpdateAsync(IdentityUser user, CancellationToken cancellationToken) => SaveAsync(user);

        public Task<IdentityResult> DeleteAsync(IdentityUser user, CancellationToken cancellationToken)
        {
            users.TryRemove(user.Id, out _);
            return Task.FromResult(IdentityResult.Success);
        }

        private Task<IdentityResult> SaveAsync(IdentityUser user)
        {
            users[user.Id] = user;
            return Task.FromResult(IdentityResult.Success);
        }

        public Task<IdentityUser?> FindByIdAsync(string userId, CancellationToken cancellationToken) =>
            Task.FromResult(users.GetValueOrDefault(userId));

        public Task<IdentityUser?> FindByNameAsync(string normalizedUserName, CancellationToken cancellationToken) =>
            Task.FromResult(users.Values.FirstOrDefault(u => u.NormalizedUserName == normalizedUserName));

        public Task<IdentityUser?> FindByEmailAsync(string normalizedEmail, CancellationToken cancellationToken) =>
            Task.FromResult(users.Values.FirstOrDefault(u => u.NormalizedEmail == normalizedEmail));

        public Task<string> GetUserIdAsync(IdentityUser user, CancellationToken cancellationToken) => Task.FromResult(user.Id);

        public Task<string?> GetUserNameAsync(IdentityUser user, CancellationToken cancellationToken) => Task.FromResult(user.UserName);

        public Task SetUserNameAsync(IdentityUser user, string? userName, CancellationToken cancellationToken) => Done(user.UserName = userName);

        public Task<string?> GetNormalizedUserNameAsync(IdentityUser user, CancellationToken cancellationToken) =>
            Task.FromResult(user.NormalizedUserName);

        public Task SetNormalizedUserNameAsync(IdentityUser user, string? normalizedName, CancellationToken cancellationToken) =>
            Done(user.NormalizedUserName = normalizedName);

        public Task SetPasswordHashAsync(IdentityUser user, string? passwordHash, CancellationToken cancellationToken) =>
            Done(user.PasswordHash = passwordHash);

        public Task<string?> GetPasswordHashAsync(IdentityUser user, CancellationToken cancellationToken) => Task.FromResult(user.PasswordHash);

        public Task<bool> HasPasswordAsync(IdentityUser user, CancellationToken cancellationToken) => Task.FromResult(user.PasswordHash is not null);

        public Task SetEmailAsync(IdentityUser user, string? email, CancellationToken cancellationToken) => Done(user.Email = email);

        public Task<string?> GetEmailAsync(IdentityUser user, CancellationToken cancellationToken) => Task.FromResult(user.Email);

        public Task<bool> GetEmailConfirmedAsync(IdentityUser user, CancellationToken cancellationToken) => Task.FromResult(user.EmailConfirmed);

        public Task SetEmailConfirmedAsync(IdentityUser user, bool confirmed, CancellationToken cancellationToken) =>
            Done(user.EmailConfirmed = confirmed);

        public Task<string?> GetNormalizedEmailAsync(IdentityUser user, CancellationToken cancellationToken) => Task.FromResult(user.NormalizedEmail);

        public Task SetNormalizedEmailAsync(IdentityUser user, string? normalizedEmail, CancellationToken cancellationToken) =>
            Done(user.NormalizedEmail = normalizedEmail);

        public Task<DateTimeOffset?> GetLockoutEndDateAsync(IdentityUser user, CancellationToken cancellationToken) => Task.FromResult(user.LockoutEnd);

        public Task SetLockoutEndDateAsync(IdentityUser user, DateTimeOffset? lockoutEnd, CancellationToken cancellationToken) =>
            Done(user.LockoutEnd = lockoutEnd);

        public Task<int> IncrementAccessFailedCountAsync(IdentityUser user, CancellationToken cancellationToken) =>
            Task.FromResult(++user.AccessFailedCount);

        public Task ResetAccessFailedCountAsync(IdentityUser user, CancellationToken cancellationToken) => Done(user.AccessFailedCount = 0);

        public Task<int> GetAccessFailedCountAsync(IdentityUser user, CancellationToken cancellationToken) => Task.FromResult(user.AccessFailedCount);

        public Task<bool> GetLockoutEnabledAsync(IdentityUser user, CancellationToken cancellationToken) => Task.FromResult(user.LockoutEnabled);

        public Task SetLockoutEnabledAsync(IdentityUser user, bool enabled, CancellationToken cancellationToken) =>
            Done(user.LockoutEnabled = enabled);

        public Task SetTwoFactorEnabledAsync(IdentityUser user, bool enabled, CancellationToken cancellationToken) =>
            Done(user.TwoFactorEnabled = enabled);

        public Task<bool> GetTwoFactorEnabledAsync(IdentityUser user, CancellationToken cancellationToken) => Task.FromResult(user.TwoFactorEnabled);

        private static Task Done<T>(T assigned) => Task.CompletedTask;
    }
}
