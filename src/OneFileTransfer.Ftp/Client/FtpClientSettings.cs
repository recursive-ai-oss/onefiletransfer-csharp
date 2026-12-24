using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using RecursiveAI.OneFileTransfer.Clients;
using RecursiveAI.OneFileTransfer.Limits;

namespace RecursiveAI.OneFileTransfer.Ftp;

/// <summary>How an <see cref="FtpClient"/> protects its connections.</summary>
public enum FtpSecurity
{
    /// <summary>Connect, then require <c>AUTH TLS</c> before anything else is sent (RFC 4217). The default, on port 21.</summary>
    ExplicitTls,

    /// <summary>TLS from the first byte, on port 990.</summary>
    ImplicitTls,

    /// <summary>
    /// No TLS at all: the user name, password and every file cross the network in the clear, and anyone on the path can read
    /// and change them. Never chosen unless set.
    /// </summary>
    UnencryptedPlaintext,
}

/// <summary>Who opens data connections.</summary>
public enum FtpDataConnectionMode
{
    /// <summary>The client connects to the server (<c>EPSV</c>, falling back to <c>PASV</c>). The default.</summary>
    Passive,

    /// <summary>
    /// The server connects back to the client (<c>EPRT</c>, falling back to <c>PORT</c>). Only a connection from the server's own
    /// address is accepted.
    /// </summary>
    Active,
}

/// <summary>Everything about how an <see cref="FtpClient"/> connects and behaves. It is read at connect and while in use.</summary>
public sealed record FtpClientSettings
{
    /// <summary>The server's host name or address.</summary>
    public required string Host { get; init; }

    /// <summary>The control port; 0, the default, means 990 for implicit TLS and 21 otherwise.</summary>
    public int Port { get; init; }

    /// <summary>The user name; <c>anonymous</c> by default.</summary>
    public string UserName { get; init; } = "anonymous";

    /// <summary>The password, sent when the server asks for one.</summary>
    public string Password { get; init; } = "anonymous@";

    /// <summary>The account, sent only if the server asks for one (reply 332).</summary>
    public string? Account { get; init; }

    /// <summary>How the connections are protected; explicit TLS by default. If the server will not do TLS, connecting fails.</summary>
    public FtpSecurity Security { get; init; }

    /// <summary>The TLS versions offered; 1.2 and 1.3 by default.</summary>
    public SslProtocols TlsProtocols { get; init; } = SslProtocols.Tls12 | SslProtocols.Tls13;

    /// <summary>The name the server certificate must be for; <see cref="Host"/> when null.</summary>
    public string? CertificateHostName { get; init; }

    /// <summary>
    /// Root certificates to trust <em>instead of</em> the system's, for a private authority or a self-signed server certificate.
    /// The name and validity dates are still checked.
    /// </summary>
    public X509Certificate2Collection? TrustedRoots { get; init; }

    /// <summary>
    /// Accept any server certificate: untrusted, expired or for another name. The connection is then encrypted but anyone on the
    /// path can impersonate the server. False by default.
    /// </summary>
    public bool AcceptAnyCertificate { get; init; }

    /// <summary>Whether certificate revocation is checked; not by default.</summary>
    public X509RevocationMode CertificateRevocationCheck { get; init; } = X509RevocationMode.NoCheck;

    /// <summary>Certificates to offer if the server asks for one.</summary>
    public X509CertificateCollection? ClientCertificates { get; init; }

    /// <summary>Passive (the default) or active data connections.</summary>
    public FtpDataConnectionMode DataConnectionMode { get; init; }

    /// <summary>
    /// What to do when a <c>PASV</c> reply names a host other than the one the control connection reaches. By default the transfer
    /// fails. When true the named host is ignored and the data connection goes to the server's address at the named port, which
    /// servers behind address translation need. The named host is never connected to.
    /// </summary>
    public bool ReplacePassiveAddress { get; init; }

    /// <summary>
    /// Ask <c>LIST</c>, used when the server has no <c>MLSD</c>, to include hidden files (<c>LIST -a</c>); true by default. A server
    /// that refuses the option is asked again without it.
    /// </summary>
    public bool ListHiddenFiles { get; init; } = true;

    /// <summary>Time to make a TCP connection and finish a TLS handshake; 30 seconds.</summary>
    public TimeSpan ConnectTimeout { get; init => field = Durations.Wait(value); } = TimeSpan.FromSeconds(30);

    /// <summary>Time for the server to give a complete reply; 60 seconds.</summary>
    public TimeSpan ReplyTimeout { get; init => field = Durations.Wait(value); } = TimeSpan.FromSeconds(60);

    /// <summary>The longest a data connection may move nothing; 60 seconds.</summary>
    public TimeSpan DataTimeout { get; init => field = Durations.Wait(value); } = TimeSpan.FromSeconds(60);

    /// <summary>The largest reply, over all its lines, in bytes; 64 KiB.</summary>
    public int MaxReplyBytes { get; init; } = 64 * 1024;

    /// <summary>The most entries one directory listing, or one recursive download, may have; 100 000.</summary>
    public int MaxListingEntries { get; init; } = 100_000;

    /// <summary>The largest directory listing in bytes; 32 MiB.</summary>
    public int MaxListingBytes { get; init; } = 32 * 1024 * 1024;

    /// <summary>
    /// When a resumed upload finds the server's file already as long as the source, the file is downloaded and compared if it is
    /// no larger than this; 1 MiB. A larger one is not downloaded, and the result has
    /// <see cref="TransferResult.ContentNotCompared"/> set. A resumed download with no record of the remote file's version
    /// follows the same limit: a partial copy no larger than this is fetched again, a longer one is carried on and reported
    /// as not compared. 0 neither downloads nor fetches again.
    /// </summary>
    public long MaxResumeCheckBytes { get; init; } = 1024 * 1024;

    /// <summary>The largest file a download may bring; 16 GiB.</summary>
    public long MaxFileBytes { get; init; } = 16L * 1024 * 1024 * 1024;

    /// <summary>The deepest a recursive transfer goes; 32 directories.</summary>
    public int MaxDirectoryDepth { get; init; } = 32;

    /// <summary>
    /// The most connections a recursive transfer uses at once; 4. Connections past the first are opened for the transfer and closed
    /// after it, and if the server refuses them the transfer goes on with fewer.
    /// </summary>
    public int MaxConnections { get; init; } = 4;

    /// <summary>
    /// Keep what arrived of a broken download (in <c>&lt;file&gt;.partial</c>, or suspended in a store that can resume) for
    /// <c>ResumeDownloadAsync</c>, instead of discarding it. False by default; downloads made by <c>ResumeDownloadAsync</c>
    /// always keep it.
    /// </summary>
    public bool KeepPartialDownloads { get; init; }

    /// <summary>Told the progress of each file, on the thread doing the transfer; recursive transfers call it concurrently.</summary>
    public IProgress<TransferProgress>? Progress { get; init; }

    /// <summary>Prints the settings without the password or account.</summary>
    public override string ToString() => $"{UserName}@{Host}:{Port} ({Security})";
}
