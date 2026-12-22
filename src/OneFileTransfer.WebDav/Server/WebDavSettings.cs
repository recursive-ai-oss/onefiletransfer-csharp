using System.Net;
using RecursiveAI.OneFileTransfer.Sessions;
using RecursiveAI.OneFileTransfer.Tls;

namespace RecursiveAI.OneFileTransfer.WebDav;

/// <summary>How WebDAV requests are served, whichever HTTP server carries them.</summary>
public record WebDavSettings
{
    /// <summary>Authentication, limits, events and audit.</summary>
    public required TransferHost Host { get; init; }

    /// <summary>
    /// The URL path the share is served under, such as <c>/dav</c>; empty (the default) for the whole server. Requests outside
    /// it get 404.
    /// </summary>
    public string PathBase { get; init; } = "";

    /// <summary>The realm of the Basic authentication challenge; <c>files</c>.</summary>
    public string Realm { get; init; } = "files";

    /// <summary>
    /// Accepts Basic credentials without TLS; false. Anyone on the network path can then read the passwords. Set it only behind
    /// a proxy that ends TLS on the same machine, or for testing.
    /// </summary>
    public bool AllowBasicOverPlaintext { get; init; }

    /// <summary>
    /// How long an accepted password is taken without asking the provider again; 30 seconds. See
    /// <see cref="Http.HttpBasicAuthentication.CredentialCacheLifetime"/>.
    /// </summary>
    public TimeSpan CredentialCacheLifetime { get; init; } = TimeSpan.FromSeconds(30);

    /// <summary>
    /// Serves <c>PROPFIND</c> with <c>Depth: infinity</c>; false, because one request can then walk a whole tree. It is still
    /// held to <see cref="Limits.TransferLimits.MaxListEntries"/>.
    /// </summary>
    public bool AllowInfiniteDepth { get; init; }

    /// <summary>The longest a lock lasts without a refresh; 1 hour. Longer and infinite requests are shortened to it.</summary>
    public TimeSpan MaxLockTimeout { get; init; } = TimeSpan.FromHours(1);

    /// <summary>Locks one user may hold at once; 1000. Beyond it LOCK gets 507.</summary>
    public int MaxLocksPerUser { get; init; } = 1000;

    /// <summary>Locks held at once over all users; 10 000.</summary>
    public int MaxLocks { get; init; } = 10_000;

    /// <summary>The clock locks expire by.</summary>
    public TimeProvider TimeProvider { get; init; } = TimeProvider.System;
}

/// <summary>A <see cref="WebDavServer"/>: how requests are served, and where.</summary>
public sealed record WebDavServerSettings : WebDavSettings
{
    /// <summary>Where to listen; port 0 picks a free port.</summary>
    public required IPEndPoint EndPoint { get; init; }

    /// <summary>
    /// The TLS setup. Without it the server is plaintext, which it will only be when
    /// <see cref="WebDavSettings.AllowBasicOverPlaintext"/> is set. The server does not dispose it.
    /// </summary>
    public TlsSettings? Tls { get; init; }

    /// <summary>The host names requests may be addressed to; null (the default) for any. See <see cref="Http.HttpServerSettings.AllowedHosts"/>.</summary>
    public IReadOnlyCollection<string>? AllowedHosts { get; init; }

    /// <summary>Told of failures that are not the peer's doing.</summary>
    public Action<Exception>? OnError { get; init; }
}
