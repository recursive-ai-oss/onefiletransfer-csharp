using System.Net;
using System.Net.Http;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using RecursiveAI.OneFileTransfer.Clients;
using RecursiveAI.OneFileTransfer.Limits;

namespace RecursiveAI.OneFileTransfer.WebDav;

/// <summary>Everything about how a <see cref="WebDavClient"/> connects and behaves. Sizes are bytes.</summary>
public sealed record WebDavClientSettings
{
    /// <summary>
    /// The collection the client works in, an <c>https</c> or <c>http</c> URL without user name, query or fragment. Remote
    /// paths are below it, and nothing, credentials included, is ever sent to another scheme, host or port.
    /// </summary>
    public required Uri Url { get; init; }

    /// <summary>
    /// The user name, sent with every request by Basic authentication (RFC 7617); empty, the default, sends no credentials.
    /// It may not hold a colon. The <see cref="Storage"/> overloads of the transfer methods use it too.
    /// </summary>
    public string UserName { get; init; } = "";

    /// <summary>The password.</summary>
    public string Password { get; init; } = "";

    /// <summary>
    /// Allow a user name and password over <c>http</c>, where anyone on the path can read them. False by default, which makes
    /// connecting fail instead.
    /// </summary>
    public bool AllowBasicOverPlaintext { get; init; }

    /// <summary>The TLS versions offered; 1.2 and 1.3 by default.</summary>
    public SslProtocols TlsProtocols { get; init; } = SslProtocols.Tls12 | SslProtocols.Tls13;

    /// <summary>
    /// The name the server certificate must be for; the host of <see cref="Url"/> when null. The host of <see cref="Url"/> is
    /// still what is connected to and named in the handshake.
    /// </summary>
    public string? CertificateHostName { get; init; }

    /// <summary>
    /// Root certificates to trust <em>instead of</em> the system's, for a private authority or a self-signed server certificate.
    /// The name and validity dates are still checked.
    /// </summary>
    public X509Certificate2Collection? TrustedRoots { get; init; }

    /// <summary>
    /// Accept any server certificate: untrusted, expired or for another name. The connection is then encrypted but anyone on the
    /// path can impersonate the server, and receives the password. False by default.
    /// </summary>
    public bool AcceptAnyCertificate { get; init; }

    /// <summary>Whether certificate revocation is checked; not by default.</summary>
    public X509RevocationMode CertificateRevocationCheck { get; init; } = X509RevocationMode.NoCheck;

    /// <summary>Certificates to offer if the server asks for one.</summary>
    public X509CertificateCollection? ClientCertificates { get; init; }

    /// <summary>A proxy to go through; none by default, whatever the environment says.</summary>
    public IWebProxy? Proxy { get; init; }

    /// <summary>
    /// Sends the requests instead of the client's own handler. The TLS settings, <see cref="Proxy"/> and
    /// <see cref="ConnectTimeout"/> are then the handler's business. It must not follow redirects, which the client refuses
    /// itself. The client does not dispose it.
    /// </summary>
    public HttpMessageHandler? HttpHandler { get; init; }

    /// <summary>Time to make a TCP connection and finish a TLS handshake; 30 seconds.</summary>
    public TimeSpan ConnectTimeout { get; init => field = Durations.Wait(value); } = TimeSpan.FromSeconds(30);

    /// <summary>Time for the server to answer a request, after its body has been sent; 60 seconds.</summary>
    public TimeSpan ReplyTimeout { get; init => field = Durations.Wait(value); } = TimeSpan.FromSeconds(60);

    /// <summary>The longest a transfer or a reply body may move nothing; 60 seconds.</summary>
    public TimeSpan DataTimeout { get; init => field = Durations.Wait(value); } = TimeSpan.FromSeconds(60);

    /// <summary>The most entries one listing, or one recursive transfer, may hold; 100 000.</summary>
    public int MaxListingEntries { get; init; } = 100_000;

    /// <summary>The largest XML reply, a listing included; 32 MiB.</summary>
    public int MaxListingBytes { get; init; } = 32 * 1024 * 1024;

    /// <summary>
    /// When a resumed upload finds the server's file already as long as the source, the file is downloaded and compared if it is
    /// no larger than this; 1 MiB. A larger one is not downloaded, and the result has
    /// <see cref="TransferResult.ContentNotCompared"/> set. 0 never downloads.
    /// </summary>
    public long MaxResumeCheckBytes { get; init; } = 1024 * 1024;

    /// <summary>The largest file a download may bring; 16 GiB.</summary>
    public long MaxFileBytes { get; init; } = 16L * 1024 * 1024 * 1024;

    /// <summary>The deepest a recursive transfer goes; 32 directories.</summary>
    public int MaxDirectoryDepth { get; init; } = 32;

    /// <summary>The most files a recursive transfer moves at once; 4.</summary>
    public int MaxConnections { get; init; } = 4;

    /// <summary>
    /// Keep what arrived of a broken download (in <c>&lt;file&gt;.partial</c>, or suspended in a store that can resume) for
    /// <c>ResumeDownloadAsync</c>, instead of discarding it. False by default; downloads made by <c>ResumeDownloadAsync</c>
    /// always keep it.
    /// </summary>
    public bool KeepPartialDownloads { get; init; }

    /// <summary>Told the progress of each file, on the thread doing the transfer; recursive transfers call it concurrently.</summary>
    public IProgress<TransferProgress>? Progress { get; init; }

    /// <summary>Prints the settings without the password.</summary>
    public override string ToString() => Url is { IsAbsoluteUri: true }
        ? $"{UserName}@{Url.GetComponents(UriComponents.SchemeAndServer | UriComponents.Path, UriFormat.UriEscaped)}"
        : UserName;
}

/// <summary>A lock the server granted (RFC 4918 section 6).</summary>
/// <param name="Path">The path that was locked, as it was given.</param>
/// <param name="Token">The lock token.</param>
/// <param name="Timeout">How long the server keeps the lock without a refresh, or null if it did not say or said forever.</param>
/// <param name="IsShared">True for a shared lock.</param>
public sealed record WebDavLock(string Path, string Token, TimeSpan? Timeout, bool IsShared);

/// <summary>Room on the server's storage (RFC 4331).</summary>
/// <param name="TotalBytes">Used and free together, or null if the server does not say what is used.</param>
/// <param name="FreeBytes">What can still be stored.</param>
public readonly record struct WebDavSpace(long? TotalBytes, long FreeBytes);
