using System.Linq;
using System.Net;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Encodings.Web;
using System.Threading.Tasks;
using FubarDev.FtpServer;
using FubarDev.FtpServer.AccountManagement;
using FubarDev.FtpServer.FileSystem.DotNet;
using FubarDev.WebDavServer;
using FubarDev.WebDavServer.AspNetCore;
using FubarDev.WebDavServer.FileSystem;
using FubarDev.WebDavServer.Locking;
using FubarDev.WebDavServer.Locking.InMemory;
using FubarDev.WebDavServer.Props.Store;
using FubarDev.WebDavServer.Props.Store.InMemory;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Formatters;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace OneFileTransfer.Bench;

/// <summary>
/// The FubarDev servers, set up as their documentation shows. Both leave checking a password to the application, so
/// these check it the way our servers do: the same PBKDF2 work, and for HTTP the same short memory of a login.
/// </summary>
internal static class FubarServers
{
    public static async Task<IListening> StartFtpAsync(string files, string password, X509Certificate2? certificate)
    {
        int port = ServerProcess.FreePort();
        var services = new ServiceCollection();
        services.Configure<DotNetFileSystemOptions>(o => o.RootPath = files);
        services.AddFtpServer(builder => builder.UseDotNetFileSystem());
        services.AddSingleton<IMembershipProvider>(new Membership(new PasswordCheck(password)));
        services.Configure<FtpServerOptions>(o =>
        {
            o.ServerAddress = "127.0.0.1";
            o.Port = port;
        });
        if (certificate is not null)
        {
            services.Configure<AuthTlsOptions>(o => o.ServerCertificate = certificate);
        }

        ServiceProvider provider = services.BuildServiceProvider();
        IFtpServerHost host = provider.GetRequiredService<IFtpServerHost>();
        await host.StartAsync(CancellationToken.None);
        return new FtpHost(provider, host, port);
    }

    public static async Task<IListening> StartWebDavAsync(string files, string password, X509Certificate2 certificate)
    {
        WebApplicationBuilder builder = WebApplication.CreateBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(kestrel =>
        {
            // Kestrel stops a request body at 30 MB unless told otherwise, and the XML writer of this library writes synchronously.
            kestrel.Limits.MaxRequestBodySize = null;
            kestrel.AllowSynchronousIO = true;
            kestrel.Listen(IPAddress.Loopback, 0, listen =>
            {
                listen.Protocols = HttpProtocols.Http1;
                listen.UseHttps(certificate);
            });
        });
        builder.Services.AddSingleton(new PasswordCheck(password));
        builder.Services.AddAuthentication("Basic").AddScheme<AuthenticationSchemeOptions, BasicHandler>("Basic", null);
        builder.Services
            .Configure<FubarDev.WebDavServer.FileSystem.DotNet.DotNetFileSystemOptions>(o =>
            {
                o.RootPath = files;
                o.AnonymousUserName = "anonymous";
            })
            .AddScoped<IPropertyStoreFactory, InMemoryPropertyStoreFactory>()
            .AddSingleton<IFileSystemFactory, FubarDev.WebDavServer.FileSystem.DotNet.DotNetFileSystemFactory>()
            .AddSingleton<ILockManager, InMemoryLockManager>()
            .AddMvcCore()
            .AddApplicationPart(typeof(FubarServers).Assembly)
            .AddAuthorization()
            .AddWebDav();
        AdaptXmlInput(builder.Services);

        WebApplication app = builder.Build();
        app.UseAuthentication();
        app.UseRouting();
        app.UseAuthorization();
        app.MapControllers();
        await app.StartAsync();
        return new Listening(app, new Uri(app.Urls.First()).Port);
    }

    // The library was built for ASP.NET Core 2, and on a later one the XML input formatter it registers asks for a
    // constructor that has gone. The framework's own formatter, built the way it now has to be, takes its place.
    private static void AdaptXmlInput(IServiceCollection services)
    {
        services.Remove(services.Single(d => d.ImplementationType?.Name == "WebDavXmlSerializerMvcOptionsSetup"));
        services.AddOptions<MvcOptions>().Configure(o => o.InputFormatters.Insert(0, new XmlSerializerInputFormatter(o)));
    }

    private sealed class FtpHost(ServiceProvider provider, IFtpServerHost host, int port) : IListening
    {
        public int Port => port;

        public async ValueTask DisposeAsync()
        {
            await host.StopAsync(CancellationToken.None);
            await provider.DisposeAsync();
        }
    }

    private sealed class Membership(PasswordCheck check) : IMembershipProvider
    {
        public Task<MemberValidationResult> ValidateUserAsync(string username, string password)
        {
            if (username != Servers.User || !check.Verify(password))
            {
                return Task.FromResult(new MemberValidationResult(MemberValidationStatus.InvalidLogin));
            }

            var identity = new ClaimsIdentity([new Claim(ClaimsIdentity.DefaultNameClaimType, username)], "password");
            return Task.FromResult(new MemberValidationResult(MemberValidationStatus.AuthenticatedUser, new ClaimsPrincipal(identity)));
        }
    }
}

internal sealed class PasswordCheck
{
    private readonly byte[] _salt = RandomNumberGenerator.GetBytes(16);
    private readonly byte[] _verifier;

    public PasswordCheck(string password) => _verifier = Derive(password);

    private byte[]? _accepted;
    private long _acceptedAt;

    public bool Verify(string password) => CryptographicOperations.FixedTimeEquals(Derive(password), _verifier);

    /// <summary>As <see cref="Verify"/>, remembering a login that succeeded for 30 seconds.</summary>
    public bool VerifyCached(string password)
    {
        byte[] digest = SHA256.HashData(Encoding.UTF8.GetBytes(password));
        if (_accepted is { } accepted && TimeSpan.FromMilliseconds(Environment.TickCount64 - _acceptedAt) < TimeSpan.FromSeconds(30)
            && CryptographicOperations.FixedTimeEquals(digest, accepted))
        {
            return true;
        }

        if (!Verify(password))
        {
            return false;
        }

        _acceptedAt = Environment.TickCount64;
        _accepted = digest;
        return true;
    }

    private byte[] Derive(string password) => Rfc2898DeriveBytes.Pbkdf2(
        password, _salt, RecursiveAI.OneFileTransfer.Users.PasswordHash.DefaultIterations, HashAlgorithmName.SHA256, 32);
}

internal sealed class BasicHandler(IOptionsMonitor<AuthenticationSchemeOptions> options, ILoggerFactory logger, UrlEncoder encoder, PasswordCheck check)
    : AuthenticationHandler<AuthenticationSchemeOptions>(options, logger, encoder)
{
    protected override Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        string header = Request.Headers.Authorization.ToString();
        if (header.StartsWith("Basic ", StringComparison.Ordinal))
        {
            string[] pair = Encoding.UTF8.GetString(Convert.FromBase64String(header[6..])).Split(':', 2);
            if (pair.Length == 2 && pair[0] == Servers.User && check.VerifyCached(pair[1]))
            {
                var identity = new ClaimsIdentity([new Claim(ClaimsIdentity.DefaultNameClaimType, pair[0])], Scheme.Name);
                return Task.FromResult(AuthenticateResult.Success(new AuthenticationTicket(new ClaimsPrincipal(identity), Scheme.Name)));
            }
        }

        return Task.FromResult(AuthenticateResult.NoResult());
    }

    protected override Task HandleChallengeAsync(AuthenticationProperties properties)
    {
        Response.StatusCode = 401;
        Response.Headers.WWWAuthenticate = "Basic realm=\"bench\"";
        return Task.CompletedTask;
    }
}

/// <summary>The controller the library's documentation has an application add.</summary>
[Route("{*path}")]
[Authorize]
public sealed class BenchWebDavController : WebDavControllerBase
{
    public BenchWebDavController(IWebDavContext context, IWebDavDispatcher dispatcher, ILogger<WebDavIndirectResult>? responseLogger = null)
        : base(context, dispatcher, responseLogger)
    {
    }
}
