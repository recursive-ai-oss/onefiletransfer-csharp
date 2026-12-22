using System.Collections.Immutable;
using System.Net;
using RecursiveAI.OneFileTransfer.Sessions;
using RecursiveAI.OneSsh.Server;

namespace RecursiveAI.OneFileTransfer.Sftp;

/// <content>
/// What an <see cref="SftpServer"/> needs besides the channel settings. <see cref="SftpServerChannel"/> ignores these.
/// Connection counts, login back-off, the time allowed to log in and file sizes come from the host's
/// <see cref="Limits.TransferLimits"/>.
/// </content>
public sealed partial record SftpServerSettings
{
    /// <summary>
    /// Authenticates users and applies limits, events and audit. Several servers may share one.
    /// <see cref="SftpServer.Start"/> requires it.
    /// </summary>
    public TransferHost? Host { get; init; }

    /// <summary>
    /// Where to listen; port 22 on all addresses by default. Port 0 picks a free port, reported by
    /// <see cref="SftpServer.LocalEndPoint"/>. <see cref="IPAddress.IPv6Any"/> accepts IPv4 as well.
    /// </summary>
    public IPEndPoint EndPoint { get; init; } = new(IPAddress.IPv6Any, 22);

    /// <summary>
    /// The keys the server proves itself with, at most one per algorithm; <see cref="SftpServer.Start"/> requires one. A
    /// client remembers them, so keep them from run to run. The server does not dispose them.
    /// </summary>
    public ImmutableArray<SshHostKey> HostKeys { get; init; } = [];

    /// <summary>
    /// Receives the SSH layer's own audit records, such as refused requests for a shell, a command or forwarding; null.
    /// Logins and file operations are reported through the host's audit callback.
    /// </summary>
    public ISshAuditSink? SshAudit { get; init; }
}
