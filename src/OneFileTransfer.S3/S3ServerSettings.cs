using System.Net;
using RecursiveAI.OneFileTransfer.Sessions;
using RecursiveAI.OneFileTransfer.Tls;

namespace RecursiveAI.OneFileTransfer.S3;

/// <summary>What an <see cref="S3Server"/> is made of.</summary>
public sealed record S3ServerSettings
{
    /// <summary>
    /// Authentication, limits, events and audit. Its access keys (<see cref="TransferHostSettings.AccessKeys"/>, or an
    /// authenticator that provides them) are the only way in.
    /// </summary>
    public required TransferHost Host { get; init; }

    /// <summary>Where to listen; port 0 picks a free port.</summary>
    public required IPEndPoint EndPoint { get; init; }

    /// <summary>
    /// The TLS setup, or null (the default) for plaintext. A signature does not reveal the secret, but over plaintext anyone on
    /// the path can read the data and reuse a presigned URL until it expires.
    /// </summary>
    public TlsSettings? Tls { get; init; }

    /// <summary>
    /// The path the server is mounted under, such as <c>/s3</c>, exactly as clients send it: their endpoint URL ends with it, and
    /// signatures cover it. A request outside it is refused. Empty (the default) for the root.
    /// </summary>
    public string PathBase { get; init; } = "";

    /// <summary>
    /// The host name under which virtual-hosted requests are addressed: with <c>s3.example.com</c>, a request for
    /// <c>photos.s3.example.com</c> is for bucket <c>photos</c>. Path-style requests always work. Null (the default) accepts
    /// path style only.
    /// </summary>
    public string? BaseHostName { get; init; }

    /// <summary>
    /// The region reported to clients that ask; <c>us-east-1</c> by default. Requests signed for any region are accepted.
    /// </summary>
    public string Region { get; init; } = "us-east-1";

    /// <summary>How far a request's time may be from the server's; 15 minutes, as Amazon S3 allows.</summary>
    public TimeSpan MaxClockSkew { get; init; } = TimeSpan.FromMinutes(15);

    /// <summary>
    /// The largest XML request document, in bytes; 4 MiB by default, which holds a list of 10,000 parts or 1,000 keys.
    /// </summary>
    public int MaxRequestDocumentBytes { get; init; } = 4 * 1024 * 1024;

    /// <summary>
    /// The most elements an XML request document may have; 100,000. A list of 10,000 parts, each with its checksums, has
    /// fewer. More gets <c>MalformedXML</c>: a small element costs many times its size in memory.
    /// </summary>
    public int MaxRequestDocumentElements { get; init; } = 100_000;

    /// <summary>
    /// How many content tags are remembered; 65,536 by default. A storage target that does not itself report an object's MD5
    /// gets it reported for objects written through this server, while they are remembered.
    /// </summary>
    public int ContentTagCacheEntries { get; init; } = 65_536;

    /// <summary>
    /// Whether GET and HEAD answers carry <c>Content-Security-Policy: sandbox</c> and <c>X-Content-Type-Options: nosniff</c>,
    /// so that a browser does not run a stored page as a page of this server's origin; true by default. Turn it off only to
    /// serve pages on purpose from a host name that holds nothing else: with it off, whoever can store an object can run script
    /// as whoever opens a link to it, against anything else served from the same origin.
    /// </summary>
    public bool SandboxObjects { get; init; } = true;

    /// <summary>The clock used to check request times.</summary>
    public TimeProvider TimeProvider { get; init; } = TimeProvider.System;

    /// <summary>
    /// Told of failures that are not the client's doing, such as a storage error. It runs on the thread of the failure and
    /// should return quickly.
    /// </summary>
    public Action<Exception>? OnError { get; init; }
}
