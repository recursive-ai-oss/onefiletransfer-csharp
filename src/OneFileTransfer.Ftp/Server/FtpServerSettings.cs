using System.Net;
using RecursiveAI.OneFileTransfer.Limits;
using RecursiveAI.OneFileTransfer.Sessions;
using RecursiveAI.OneFileTransfer.Tls;

namespace RecursiveAI.OneFileTransfer.Ftp;

/// <summary>The ports a server listens on for passive data connections, both ends included.</summary>
/// <param name="First">The lowest port.</param>
/// <param name="Last">The highest port.</param>
public readonly record struct PassivePortRange(int First, int Last);

/// <summary>
/// What an <see cref="FtpServer"/> is made of. Connection counts, login back-off, command length, login and idle time and file
/// sizes come from the host's <see cref="Limits.TransferLimits"/>. The defaults accept only TLS.
/// </summary>
public sealed record FtpServerSettings
{
    /// <summary>Authenticates users and applies limits, events and audit. Several servers may share one.</summary>
    public required TransferHost Host { get; init; }

    /// <summary>
    /// Where to listen; port 21 on all addresses by default. Port 0 picks a free port, reported by
    /// <see cref="FtpServer.LocalEndPoint"/>. <see cref="IPAddress.IPv6Any"/> accepts IPv4 as well.
    /// </summary>
    public IPEndPoint EndPoint { get; init; } = new(IPAddress.IPv6Any, 21);

    /// <summary>
    /// The certificate and TLS options. Without it the server cannot do FTPS, and nobody can log in unless
    /// <see cref="AllowPlaintextLogin"/> is set. The server does not dispose it.
    /// </summary>
    public TlsSettings? Tls { get; init; }

    /// <summary>
    /// Implicit FTPS: TLS starts as soon as a client connects (usually on port 990). When false (the default) clients upgrade
    /// with <c>AUTH TLS</c>. Needs <see cref="Tls"/>.
    /// </summary>
    public bool ImplicitTls { get; init; }

    /// <summary>
    /// Accept logins without TLS. The user name, password and every command then cross the network in clear text. Off by default.
    /// </summary>
    public bool AllowPlaintextLogin { get; init; }

    /// <summary>
    /// Accept <c>PROT C</c>, and data connections without TLS, from a client whose control connection is protected. File content
    /// and listings are then readable and changeable on the network. Off by default. Sessions that logged in without TLS
    /// (<see cref="AllowPlaintextLogin"/>) always use clear data connections.
    /// </summary>
    public bool AllowClearDataConnections { get; init; }

    /// <summary>
    /// Pass the user names <c>anonymous</c> and <c>ftp</c> to the authenticator, which still decides. Off by default: they are
    /// refused without asking it.
    /// </summary>
    public bool AllowAnonymous { get; init; }

    /// <summary>
    /// Accept <c>PORT</c> and <c>EPRT</c>, where the server connects back to the client. The target must be the control
    /// connection's own address and a port of 1024 or above, whatever this is set to. On by default.
    /// </summary>
    public bool AllowActiveMode { get; init; } = true;

    /// <summary>The ports for passive data connections, or null (the default) for any free port.</summary>
    public PassivePortRange? PassivePorts { get; init; }

    /// <summary>
    /// The IPv4 address to put in <c>PASV</c> replies when the server is behind NAT. Null (the default) means the address the
    /// client reached. <c>EPSV</c> replies carry no address.
    /// </summary>
    public IPAddress? PublicAddress { get; init; }

    /// <summary>
    /// How long to wait for a data connection to be established, including its TLS handshake; 30 seconds. A connection that
    /// then stays silent is dropped after the idle timeout.
    /// </summary>
    public TimeSpan DataConnectionTimeout { get; init => field = Durations.Wait(value); } = TimeSpan.FromSeconds(30);
}
