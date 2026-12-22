using System;
using System.Linq;
using System.Text;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using RecursiveAI.OneFileTransfer.Sessions;

namespace RecursiveAI.OneFileTransfer.AspNetCore;

/// <summary>Adds file transfer to an application's services.</summary>
public static class OneFileTransferServiceCollectionExtensions
{
    /// <summary>
    /// Adds one <see cref="TransferHost"/> that every protocol shares, so that limits, quotas and login back-off count across
    /// them, and runs the FTP server, and in a
    /// build with SFTP the SFTP server, if configured. Map the HTTP protocols with
    /// <see cref="OneFileTransferEndpointExtensions"/>. A mistake in the configuration stops the application from starting
    /// with a <see cref="FileTransferConfigurationException"/>. The configuration is read once; a change needs a restart.
    /// </summary>
    /// <param name="services">The services.</param>
    /// <param name="configuration">
    /// The object that describes users, storage, limits and servers, usually
    /// <c>builder.Configuration.GetSection("FileTransfer")</c>; null to set everything up in code.
    /// </param>
    /// <exception cref="InvalidOperationException">Called twice.</exception>
    public static OneFileTransferBuilder AddOneFileTransfer(this IServiceCollection services, IConfiguration? configuration = null)
    {
        ArgumentNullException.ThrowIfNull(services);
        if (services.Any(static s => s.ServiceType == typeof(OneFileTransferBuilder)))
        {
            throw new InvalidOperationException("AddOneFileTransfer is called once.");
        }

        var builder = new OneFileTransferBuilder(services, configuration);
        services.AddSingleton(builder);
        services.AddSingleton<FileTransferRuntime>(static provider => new FileTransferRuntime(provider));
        services.AddSingleton(static provider => provider.GetRequiredService<FileTransferRuntime>().Host);
        services.AddSingleton(static provider => provider.GetRequiredService<FileTransferRuntime>().Storage);
        services.AddSingleton(static provider => new FtpServerService(provider));
        services.AddSingleton<IHostedService>(static provider => provider.GetRequiredService<FtpServerService>());
#if ONEFILETRANSFER_SFTP
        services.AddSingleton(static provider => new SftpServerService(provider));
        services.AddSingleton<IHostedService>(static provider => provider.GetRequiredService<SftpServerService>());
#endif

        // S3 user metadata is echoed as the bytes the client sent, which Kestrel refuses to write unless told how.
        services.PostConfigure<KestrelServerOptions>(static options =>
        {
            Func<string, Encoding?> previous = options.ResponseHeaderEncodingSelector;
            options.ResponseHeaderEncodingSelector = name =>
                name.StartsWith("x-amz-meta-", StringComparison.OrdinalIgnoreCase)
                || name.Equals("Content-Disposition", StringComparison.OrdinalIgnoreCase)
                    ? Encoding.Latin1
                    : previous(name);
        });
        return builder;
    }
}
