using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using RecursiveAI.OneFileTransfer.As2;
using RecursiveAI.OneFileTransfer.AspNetCore.Configuration;
using RecursiveAI.OneFileTransfer.AspNetCore.Logging;
using RecursiveAI.OneFileTransfer.Auditing;
using RecursiveAI.OneFileTransfer.Events;
using RecursiveAI.OneFileTransfer.Ftp;
using RecursiveAI.OneFileTransfer.Sessions;
using RecursiveAI.OneFileTransfer.Users;

namespace RecursiveAI.OneFileTransfer.AspNetCore;

/// <summary>What one application's protocols share, built once from the configuration and the builder.</summary>
internal sealed partial class FileTransferRuntime : IDisposable, IAsyncDisposable
{
    private readonly List<As2Handler> _as2 = [];
    private As2FileStore? _as2Store;

    public FileTransferRuntime(IServiceProvider services)
    {
        OneFileTransferBuilder builder = services.GetRequiredService<OneFileTransferBuilder>();
        ILoggerFactory loggers = services.GetRequiredService<ILoggerFactory>();
        Logger = loggers.CreateLogger(FileTransferLog.Category);
        ILogger auditLogger = loggers.CreateLogger(FileTransferLog.AuditCategory);
        string contentRoot = services.GetService<IHostEnvironment>()?.ContentRootPath ?? Environment.CurrentDirectory;

        IConfiguration source = builder.Configuration ?? new ConfigurationBuilder().Build();
        string path = (source as IConfigurationSection)?.Path ?? "";
        if (builder.Configuration is IConfigurationSection section && !section.Exists())
        {
            throw new FileTransferConfigurationException(path, "the section is missing or empty");
        }

        Path = path;
        Configuration = ConfigurationReader.Read(source, path, contentRoot, builder.Targets);
        Storage = new StorageTargets(Configuration.Targets);

        List<IUserAuthenticator> authenticators = [];
        if (Configuration.Users is not null)
        {
            authenticators.Add(Configuration.Users);
        }

        authenticators.AddRange(builder.Authenticators.Select(factory => factory(services)));
        if (authenticators.Count == 0)
        {
            throw new FileTransferConfigurationException(Setting("users"), "there are no users and no source of users was added in code");
        }

        var settings = new TransferHostSettings
        {
            Authenticator = authenticators.Count == 1 ? authenticators[0] : new CompositeUserProvider([.. authenticators]),
            Limits = Configuration.Limits,
        };
        if (Configuration.TemporaryUploadSuffixes is { } suffixes)
        {
            settings = settings with { TemporaryUploadSuffixes = suffixes };
        }

        foreach (Func<IServiceProvider, TransferHostSettings, TransferHostSettings> configure in builder.HostSettings)
        {
            settings = configure(services, settings);
        }

        Action<AuditEvent>? audit = settings.Audit;
        TransferEvents events = settings.Events;
        Host = new TransferHost(settings with
        {
            Audit = record =>
            {
                FileTransferLog.Audit(auditLogger, record);
                audit?.Invoke(record);
            },
            Events = new TransferEvents
            {
                PreCommit = events.PreCommit,
                OnUpload = events.OnUpload,
                OnDownload = events.OnDownload,
                OnDelete = events.OnDelete,
                OnRename = events.OnRename,
                OnLogin = events.OnLogin,
                OnHandlerError = error =>
                {
                    FileTransferLog.EventHandlerFailed(Logger, error);
                    events.OnHandlerError?.Invoke(error);
                },
            },
        });

        Ftp = BuildFtp(services, builder);
        BuildOptional(services, builder);

        KestrelServerOptions? kestrel = services.GetService<IOptions<KestrelServerOptions>>()?.Value;
        RequestHeaderEncoding = name => kestrel?.RequestHeaderEncodingSelector(name);
    }

    public ILogger Logger { get; }

    public string Path { get; }

    public ConfigurationReader Configuration { get; }

    public StorageTargets Storage { get; }

    public TransferHost Host { get; }

    public FtpServerSettings? Ftp { get; }

    public Func<string, Encoding?> RequestHeaderEncoding { get; }

    public string Setting(string name) => Path.Length == 0 ? name : $"{Path}:{name}";

    public void Track(As2Handler handler)
    {
        lock (_as2)
        {
            _as2.Add(handler);
        }
    }

    // One for the application, however often AS2 is mapped: the folder takes one.
    public As2FileStore As2Store(string directory)
    {
        lock (_as2)
        {
            try
            {
                return _as2Store ??= new As2FileStore(directory);
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
            {
                throw new FileTransferConfigurationException(
                    Setting("as2:stateDirectory"), "it cannot be opened; it may be in use by another process");
            }
        }
    }

    public async Task DrainAsync(CancellationToken cancellationToken)
    {
        int[] abandoned = await Task.WhenAll(TakeAs2().Select(h => h.StopAsync(cancellationToken))).ConfigureAwait(false);
        if (abandoned.Sum() > 0)
        {
            FileTransferLog.ReceiptsAbandoned(Logger);
        }
    }

    public void Dispose() => DisposeAsync().AsTask().GetAwaiter().GetResult();

    public async ValueTask DisposeAsync()
    {
        await Task.WhenAll(TakeAs2().Select(static h => h.DisposeAsync().AsTask())).ConfigureAwait(false);
        _as2Store?.Dispose();
        DisposeOptional();
    }

    private As2Handler[] TakeAs2()
    {
        lock (_as2)
        {
            As2Handler[] handlers = [.. _as2];
            _as2.Clear();
            return handlers;
        }
    }

    // What an optional protocol package adds.
    partial void BuildOptional(IServiceProvider services, OneFileTransferBuilder builder);

    partial void DisposeOptional();

    private FtpServerSettings? BuildFtp(IServiceProvider services, OneFileTransferBuilder builder)
    {
        if (Configuration.Ftp is null && builder.Ftp.Count == 0)
        {
            return null;
        }

        var ftp = new FtpServerSettings { Host = Host };
        ftp = Configuration.Ftp?.Invoke(ftp) ?? ftp;
        foreach (Func<IServiceProvider, FtpServerSettings, FtpServerSettings> configure in builder.Ftp)
        {
            ftp = configure(services, ftp);
        }

        if (ftp.Tls is null && (ftp.ImplicitTls || !ftp.AllowPlaintextLogin))
        {
            throw new FileTransferConfigurationException(
                Setting("ftp:certificate"), "FTPS needs a certificate; plaintext FTP has to be asked for with allowPlaintextLogin");
        }

        return ftp;
    }
}
