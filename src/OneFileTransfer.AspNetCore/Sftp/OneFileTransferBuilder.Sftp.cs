using System;
using System.Collections.Generic;
using RecursiveAI.OneFileTransfer.Sftp;

namespace RecursiveAI.OneFileTransfer.AspNetCore;

public sealed partial class OneFileTransferBuilder
{
    internal List<Func<IServiceProvider, SftpServerSettings, SftpServerSettings>> Sftp { get; } = [];

    /// <summary>
    /// Runs an SFTP server, or changes the one the <c>sftp</c> object of the configuration describes. A server needs at least
    /// one host key, from <c>sftp:hostKeys</c> or set here. A key set here stays the caller's to dispose.
    /// </summary>
    public OneFileTransferBuilder ConfigureSftpServer(Func<IServiceProvider, SftpServerSettings, SftpServerSettings> configure)
    {
        ArgumentNullException.ThrowIfNull(configure);
        Sftp.Add(configure);
        return this;
    }
}
