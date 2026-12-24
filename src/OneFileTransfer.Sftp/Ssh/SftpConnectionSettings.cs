using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneFileTransfer.Limits;
using RecursiveAI.OneSsh.Client;

namespace RecursiveAI.OneFileTransfer.Sftp;

/// <summary>
/// Where <see cref="SftpClient.ConnectAsync(SftpConnectionSettings, CancellationToken)"/> connects and how it logs in. Set
/// <see cref="Password"/>, <see cref="PrivateKey"/> or both; the key is tried first.
/// </summary>
public sealed record SftpConnectionSettings
{
    /// <summary>The server's name or address.</summary>
    public required string Host { get; init; }

    /// <summary>The port; 22.</summary>
    public int Port { get; init; } = 22;

    /// <summary>The user to log in as.</summary>
    public required string UserName { get; init; }

    /// <summary>
    /// Decides whether the server's host key is the right one, which is all that stands between the login and an impostor.
    /// There is no default. OneSsh's <c>SshHostKeyVerifiers</c> accept one expected key (<c>PublicKey</c>,
    /// <c>Fingerprint</c>) or the keys of a <c>known_hosts</c> file (<c>KnownHosts</c>); an own implementation decides any
    /// other way. A key that is unknown or has changed fails the connection with an <c>SshHostKeyException</c> before any
    /// password or signature is sent.
    /// </summary>
    public required ISshHostKeyVerifier HostKeyVerifier { get; init; }

    /// <summary>The password, or null.</summary>
    public string? Password { get; init; }

    /// <summary>
    /// The private key for public-key login, or null; OneSsh's <c>SshKeyFile.Load</c> reads an OpenSSH or PEM key file.
    /// The client does not dispose it.
    /// </summary>
    public ISigningKey? PrivateKey { get; init; }

    /// <summary>How long to wait for the TCP connection; 30 seconds. Logging in then has two minutes.</summary>
    public TimeSpan ConnectTimeout { get; init => field = Durations.Wait(value); } = TimeSpan.FromSeconds(30);

    /// <summary>
    /// How the SFTP client behaves. <see cref="SftpClientSettings.LeaveOpen"/> does not apply: the client owns its connection.
    /// </summary>
    public SftpClientSettings Client { get; init; } = new();

    /// <summary>The settings without the password, so that logging them shows no secret.</summary>
    public override string ToString() => $"{nameof(SftpConnectionSettings)} {{ Host = {Host}, Port = {Port}, UserName = {UserName} }}";
}
