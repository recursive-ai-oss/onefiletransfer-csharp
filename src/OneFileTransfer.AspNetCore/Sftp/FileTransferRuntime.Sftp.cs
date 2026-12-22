using System;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using RecursiveAI.OneFileTransfer.AspNetCore.Configuration;
using RecursiveAI.OneFileTransfer.AspNetCore.Logging;
using RecursiveAI.OneFileTransfer.Sftp;

namespace RecursiveAI.OneFileTransfer.AspNetCore;

// The hosted SFTP server's settings; compiled only with the SFTP package.
internal sealed partial class FileTransferRuntime
{
    public SftpServerSettings? Sftp { get; private set; }

    partial void BuildOptional(IServiceProvider services, OneFileTransferBuilder builder)
    {
        if (Configuration.Sftp is null && builder.Sftp.Count == 0)
        {
            return;
        }

        var sftp = new SftpServerSettings { Host = Host };
        sftp = Configuration.Sftp?.Invoke(sftp) ?? sftp;
        foreach (Func<IServiceProvider, SftpServerSettings, SftpServerSettings> configure in builder.Sftp)
        {
            sftp = configure(services, sftp);
        }

        if (sftp.HostKeys.IsDefaultOrEmpty)
        {
            throw new FileTransferConfigurationException(
                Setting("sftp:hostKeys"), "an SFTP server needs a host key; " + ConfigurationReader.HostKeyHint);
        }

        var log = new SshAuditLog(
            services.GetRequiredService<ILoggerFactory>().CreateLogger(FileTransferLog.SshCategory), sftp.SshAudit);
        Sftp = sftp with { SshAudit = log };
    }

    partial void DisposeOptional()
    {
        foreach (object key in Configuration.HostKeys)
        {
            (key as IDisposable)?.Dispose();
        }

        Configuration.HostKeys.Clear();
    }
}
