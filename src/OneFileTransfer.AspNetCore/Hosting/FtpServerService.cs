using System;
using System.Net;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using RecursiveAI.OneFileTransfer.AspNetCore.Logging;
using RecursiveAI.OneFileTransfer.Ftp;

namespace RecursiveAI.OneFileTransfer.AspNetCore;

/// <summary>
/// Runs the FTP server, when one is configured, from the application's start to its stop. It also checks the whole file
/// transfer configuration at start, and on stopping waits for AS2 receipts still being delivered.
/// <para>
/// Stopping begins with the application's: the listener closes at once and transfers under way may finish until the host's
/// <see cref="HostOptions.ShutdownTimeout"/> passes, when they are cut off.
/// </para>
/// </summary>
public sealed class FtpServerService : IHostedLifecycleService, IDisposable, IAsyncDisposable
{
    private readonly IServiceProvider _services;
    private FileTransferRuntime? _runtime;
    private FtpServer? _server;
    private Task? _stopped;

    internal FtpServerService(IServiceProvider services) => _services = services;

    /// <summary>Where the server listens; null when none is configured or before it starts.</summary>
    public IPEndPoint? LocalEndPoint => _server?.LocalEndPoint;

    /// <inheritdoc/>
    public Task StartingAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    /// <inheritdoc/>
    public Task StartAsync(CancellationToken cancellationToken)
    {
        FileTransferRuntime runtime = _runtime = _services.GetRequiredService<FileTransferRuntime>();
        if (runtime.Ftp is { } settings)
        {
            _server = FtpServer.Start(settings);
            FileTransferLog.FtpServerStarted(runtime.Logger, _server.LocalEndPoint);
        }

        return Task.CompletedTask;
    }

    /// <inheritdoc/>
    public Task StartedAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    /// <inheritdoc/>
    public Task StoppingAsync(CancellationToken cancellationToken)
    {
        // Not awaited here: the web server drains its requests meanwhile, within the same timeout.
        _stopped ??= _server?.StopAsync(cancellationToken);
        return Task.CompletedTask;
    }

    /// <inheritdoc/>
    public async Task StopAsync(CancellationToken cancellationToken)
    {
        if (_server is null)
        {
            return;
        }

        await (_stopped ??= _server.StopAsync(cancellationToken)).ConfigureAwait(false);
        FileTransferLog.FtpServerStopped(_runtime!.Logger);
    }

    /// <inheritdoc/>
    public Task StoppedAsync(CancellationToken cancellationToken) =>
        // After every service has stopped, the web server among them, so no more receipts will be queued.
        _runtime?.DrainAsync(cancellationToken) ?? Task.CompletedTask;

    /// <summary>Cuts off whatever is still connected, for an application disposed without being stopped.</summary>
    public ValueTask DisposeAsync() => _server?.DisposeAsync() ?? ValueTask.CompletedTask;

    /// <inheritdoc cref="DisposeAsync"/>
    public void Dispose() => DisposeAsync().AsTask().GetAwaiter().GetResult();
}
