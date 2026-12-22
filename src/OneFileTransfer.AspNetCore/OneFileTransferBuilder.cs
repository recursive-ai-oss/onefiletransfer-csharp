using System;
using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using RecursiveAI.OneFileTransfer.AspNetCore.Logging;
using RecursiveAI.OneFileTransfer.Ftp;
using RecursiveAI.OneFileTransfer.Sessions;
using RecursiveAI.OneFileTransfer.Users;

namespace RecursiveAI.OneFileTransfer.AspNetCore;

/// <summary>
/// Adds to what <see cref="OneFileTransferServiceCollectionExtensions.AddOneFileTransfer"/> reads from configuration.
/// </summary>
public sealed partial class OneFileTransferBuilder
{
    internal OneFileTransferBuilder(IServiceCollection services, IConfiguration? configuration)
    {
        Services = services;
        Configuration = configuration;
    }

    /// <summary>The application's services.</summary>
    public IServiceCollection Services { get; }

    internal IConfiguration? Configuration { get; }

    internal Dictionary<string, Storage> Targets { get; } = new(StringComparer.Ordinal);

    internal List<Func<IServiceProvider, IUserAuthenticator>> Authenticators { get; } = [];

    internal List<Func<IServiceProvider, TransferHostSettings, TransferHostSettings>> HostSettings { get; } = [];

    internal List<Func<IServiceProvider, FtpServerSettings, FtpServerSettings>> Ftp { get; } = [];

    /// <summary>
    /// Defines a storage target in code, such as one over a store of the application's own. Configured users name it; it
    /// replaces a configured target of the same name.
    /// </summary>
    public OneFileTransferBuilder AddStorage(string name, Storage storage)
    {
        ArgumentException.ThrowIfNullOrEmpty(name);
        ArgumentNullException.ThrowIfNull(storage);
        Targets[name] = storage;
        return this;
    }

    /// <summary>
    /// Adds a source of users. Configured users are asked first, then each added source in order, until one knows the
    /// credential. A source that also implements <see cref="IAccessKeyProvider"/> is asked for S3 access keys.
    /// </summary>
    public OneFileTransferBuilder AddAuthenticator(Func<IServiceProvider, IUserAuthenticator> factory)
    {
        ArgumentNullException.ThrowIfNull(factory);
        Authenticators.Add(factory);
        return this;
    }

    /// <summary>
    /// Adds ASP.NET Core Identity as a source of users; see <see cref="IdentityUserAuthenticator{TUser}"/> for what it
    /// honours. Identity, with its sign-in manager, is set up by the application.
    /// </summary>
    /// <param name="map">
    /// Says what a signed-in user may do; null refuses. It receives the services of the sign-in's scope,
    /// <see cref="StorageTargets"/> among them. Name the <see cref="User"/> after the Identity user name, not after what the
    /// client typed: names differ in case, and quotas and session limits go by name.
    /// </param>
    public OneFileTransferBuilder AddIdentityUsers<[DynamicallyAccessedMembers(DynamicallyAccessedMemberTypes.PublicParameterlessConstructor)] TUser>(
        Func<TUser, IServiceProvider, CancellationToken, ValueTask<User?>> map)
        where TUser : class
    {
        ArgumentNullException.ThrowIfNull(map);
        return AddAuthenticator(services =>
        {
            // Found now, while the application starts, and not at the first login.
            if (services.GetService<IServiceProviderIsService>() is { } registered && !registered.IsService(typeof(SignInManager<TUser>)))
            {
                throw new InvalidOperationException(
                    "Identity users need a SignInManager: add Identity, with AddSignInManager() after AddIdentityCore().");
            }

            return new IdentityUserAuthenticator<TUser>(
                services.GetRequiredService<IServiceScopeFactory>(),
                map,
                services.GetRequiredService<ILoggerFactory>().CreateLogger(FileTransferLog.Category));
        });
    }

    /// <summary>
    /// Changes the settings of the one <see cref="TransferHost"/> all protocols share, such as its events. Logging of audit
    /// events and of handler failures is added afterwards, so replacing <see cref="TransferHostSettings.Audit"/> does not
    /// turn it off.
    /// </summary>
    public OneFileTransferBuilder ConfigureHost(Func<IServiceProvider, TransferHostSettings, TransferHostSettings> configure)
    {
        ArgumentNullException.ThrowIfNull(configure);
        HostSettings.Add(configure);
        return this;
    }

    /// <summary>Runs an FTP server, or changes the one the <c>ftp</c> object of the configuration describes.</summary>
    public OneFileTransferBuilder ConfigureFtpServer(Func<IServiceProvider, FtpServerSettings, FtpServerSettings> configure)
    {
        ArgumentNullException.ThrowIfNull(configure);
        Ftp.Add(configure);
        return this;
    }
}
