using System.Collections.Concurrent;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using RecursiveAI.OneFileTransfer.AspNetCore;
using RecursiveAI.OneFileTransfer.Auditing;
using RecursiveAI.OneFileTransfer.Events;
using RecursiveAI.OneFileTransfer.Stores;
using RecursiveAI.OneFileTransfer.Tls;
using RecursiveAI.OneFileTransfer.Users;

namespace OneFileTransfer.AspNetCore.Tests;

internal sealed record LogEntry(string Category, LogLevel Level, EventId Id, string Message, IReadOnlyDictionary<string, object?> Fields, Exception? Error);

internal sealed class LogCollector : ILoggerProvider
{
    public ConcurrentQueue<LogEntry> Entries { get; } = new();

    /// <summary>Told of each entry once it is in <see cref="Entries"/>.</summary>
    public event Action<LogEntry>? Logged;

    public ILogger CreateLogger(string categoryName) => new Logger(this, categoryName);

    public void Dispose()
    {
    }

    /// <summary>Everything that was logged, as text.</summary>
    public string Text => string.Join('\n', Entries.Select(e => e.Message + " " + string.Join(';', e.Fields.Values) + " " + e.Error));

    private sealed class Logger(LogCollector collector, string category) : ILogger
    {
        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            var fields = new Dictionary<string, object?>();
            if (state is IEnumerable<KeyValuePair<string, object?>> pairs)
            {
                foreach ((string key, object? value) in pairs)
                {
                    fields[key] = value;
                }
            }

            var entry = new LogEntry(category, logLevel, eventId, formatter(state, exception), fields, exception);
            collector.Entries.Enqueue(entry);
            collector.Logged?.Invoke(entry);
        }
    }
}

/// <summary>An application on loopback, on Kestrel, with a TLS port and a plaintext port.</summary>
internal sealed class Rig : IAsyncDisposable
{
    public const string Password = "rig-test-password";
    public const string KeyId = "RIGTESTKEY";
    public const string Secret = "rig-test-secret-key-do-not-use";

    private static readonly string Hash = PasswordHash.Create(Password, iterations: 1000);

    private Rig(WebApplication app, string root, LogCollector logs)
    {
        App = app;
        Root = root;
        Logs = logs;
    }

    public WebApplication App { get; }

    public string Root { get; }

    public LogCollector Logs { get; }

    public Uri Https { get; private set; } = null!;

    public Uri Http { get; private set; } = null!;

    public ConcurrentQueue<string> Uploaded { get; } = new();

    public ConcurrentQueue<string> Downloaded { get; } = new();

    public static Dictionary<string, string?> Users() => new()
    {
        ["FileTransfer:storage:default:type"] = "local",
        ["FileTransfer:storage:default:directory"] = "files/{user}",
        ["FileTransfer:users:0:name"] = "alice",
        ["FileTransfer:users:0:passwordHash"] = Hash,
        ["FileTransfer:users:0:accessKeys:0:accessKeyId"] = KeyId,
        ["FileTransfer:users:0:accessKeys:0:secretAccessKey"] = Secret,
    };

    /// <summary>The one server certificate of the tests, the only one their clients accept.</summary>
    public static X509Certificate2 Certificate { get; } = new TlsSettings(ServerCertificate()).Certificate;

    public static bool IsTrusted(object sender, X509Certificate? certificate, X509Chain? chain, SslPolicyErrors errors) =>
        certificate is not null && certificate.GetRawCertData().AsSpan().SequenceEqual(Certificate.RawData);

    private static X509Certificate2 ServerCertificate()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=localhost", key, HashAlgorithmName.SHA256);
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName("localhost");
        names.AddIpAddress(IPAddress.Loopback);
        request.CertificateExtensions.Add(names.Build());
        return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddHours(1));
    }

    public static async Task<Rig> StartAsync(
        Action<WebApplication>? map = null,
        Dictionary<string, string?>? settings = null,
        Action<IServiceCollection, OneFileTransferBuilder>? services = null,
        Action<WebApplication>? middleware = null)
    {
        string root = Directory.CreateTempSubdirectory("rig").FullName;
        var logs = new LogCollector();
        WebApplicationBuilder builder = WebApplication.CreateBuilder(new WebApplicationOptions { ContentRootPath = root });
        builder.Configuration.Sources.Clear();
        builder.Configuration.AddInMemoryCollection(settings ?? Users());
        builder.Logging.ClearProviders();
        builder.Logging.SetMinimumLevel(LogLevel.Debug);
        builder.Logging.AddFilter("Microsoft.AspNetCore", LogLevel.Warning);
        builder.Logging.AddProvider(logs);
        builder.WebHost.ConfigureKestrel(kestrel =>
        {
            kestrel.Listen(IPAddress.Loopback, 0, listen => listen.UseHttps(Certificate));
            kestrel.Listen(IPAddress.Loopback, 0);
        });

        Rig? rig = null;
        var transfer = builder.Services.AddOneFileTransfer(builder.Configuration.GetSection("FileTransfer"));
        transfer.ConfigureHost((_, host) => host with
        {
            Events = new TransferEvents
            {
                OnUpload = (upload, _) =>
                {
                    rig!.Uploaded.Enqueue(upload.Path.Value);
                    return default;
                },
                OnDownload = (download, _) =>
                {
                    rig!.Downloaded.Enqueue(download.Entry.Path.Value);
                    return default;
                },
            },
        });
        services?.Invoke(builder.Services, transfer);

        WebApplication app = builder.Build();
        rig = new Rig(app, root, logs);
        try
        {
            middleware?.Invoke(app);
            map?.Invoke(app);
            await app.StartAsync();
        }
        catch
        {
            await app.DisposeAsync();
            Directory.Delete(root, recursive: true);
            throw;
        }

        var addresses = app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.Select(a => new Uri(a)).ToList();
        rig.Https = addresses.Single(a => a.Scheme == "https");
        rig.Http = addresses.Single(a => a.Scheme == "http");
        return rig;
    }

    public string FilePath(string name) => System.IO.Path.Combine(Root, "files", "alice", name);

    public static HttpClient Client(Version? version = null)
    {
        var client = new HttpClient(new VersionHandler(version ?? HttpVersion.Version11, TrustAll()));
        client.DefaultRequestHeaders.Authorization = Basic();
        return client;
    }

    public static AuthenticationHeaderValue Basic(string user = "alice", string password = Password) =>
        new("Basic", Convert.ToBase64String(Encoding.UTF8.GetBytes(user + ":" + password)));

    public static SocketsHttpHandler TrustAll() => new()
    {
        SslOptions = new SslClientAuthenticationOptions { RemoteCertificateValidationCallback = IsTrusted },
        AllowAutoRedirect = false,
        UseProxy = false,
    };

    public S3Client S3(Version? version = null, string path = "/s3", string secret = Secret) => new(new S3ClientSettings
    {
        Endpoint = new Uri(Https, path),
        Addressing = S3AddressingStyle.Path,
        Credentials = AwsCredentialProviders.Static(KeyId, secret),
        HttpHandler = new VersionHandler(version ?? HttpVersion.Version11, TrustAll()),
        PartSize = 5 * 1024 * 1024,
    });

    /// <summary>Sends bytes as they are, over TLS or not, and reads until the server closes or falls quiet.</summary>
    public async Task<string> SendRawAsync(string request, bool tls = true)
    {
        await using RawConnection connection = await ConnectAsync(tls);
        await connection.SendAsync(request);
        return await connection.ReadAsync();
    }

    public async Task<RawConnection> ConnectAsync(bool tls = true)
    {
        var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, (tls ? Https : Http).Port);
        Stream stream = client.GetStream();
        if (tls)
        {
            var secured = new SslStream(stream, false, IsTrusted);
            await secured.AuthenticateAsClientAsync("localhost");
            stream = secured;
        }

        return new RawConnection(client, stream);
    }

    public async ValueTask DisposeAsync()
    {
        await App.StopAsync();
        await App.DisposeAsync();
        Directory.Delete(Root, recursive: true);
    }
}

internal sealed class RawConnection(TcpClient client, Stream stream) : IAsyncDisposable
{
    public ValueTask SendAsync(string text) => stream.WriteAsync(Encoding.Latin1.GetBytes(text));

    public async Task<string> ReadAsync(int quietMilliseconds = 1500)
    {
        var all = new MemoryStream();
        byte[] buffer = new byte[16 * 1024];
        while (true)
        {
            using var quiet = new CancellationTokenSource(quietMilliseconds);
            try
            {
                int read = await stream.ReadAsync(buffer, quiet.Token);
                if (read == 0)
                {
                    break;
                }

                all.Write(buffer, 0, read);
            }
            catch (Exception e) when (e is OperationCanceledException or IOException)
            {
                break;
            }
        }

        return Encoding.Latin1.GetString(all.ToArray());
    }

    public async ValueTask DisposeAsync()
    {
        await stream.DisposeAsync();
        client.Dispose();
    }
}

internal sealed class VersionHandler(Version version, HttpMessageHandler inner) : DelegatingHandler(inner)
{
    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        request.Version = version;
        request.VersionPolicy = HttpVersionPolicy.RequestVersionExact;
        HttpResponseMessage response = await base.SendAsync(request, cancellationToken);
        Assert.Equal(version, response.Version);
        return response;
    }
}
