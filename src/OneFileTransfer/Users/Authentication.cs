using System.Security.Cryptography.X509Certificates;

namespace RecursiveAI.OneFileTransfer.Users;

/// <summary>What a peer offered to prove who it is.</summary>
public abstract class Credential
{
    private protected Credential(string? userName) => UserName = userName;

    /// <summary>The name the peer gave, or null when the credential carries none.</summary>
    public string? UserName { get; }
}

/// <summary>A user name and password. Compare passwords only in fixed time (<see cref="SecretComparer"/>) and never log them.</summary>
public sealed class PasswordCredential : Credential
{
    /// <summary>Creates the credential.</summary>
    public PasswordCredential(string userName, string password)
        : base(userName)
    {
        ArgumentNullException.ThrowIfNull(userName);
        ArgumentNullException.ThrowIfNull(password);
        Password = password;
    }

    /// <summary>The password, in clear.</summary>
    public string Password { get; }
}

/// <summary>
/// A public key whose private half the peer has proven it holds (SSH public-key authentication). The protocol verifies the
/// signature before asking; the provider only decides whether this key belongs to this user.
/// </summary>
public sealed class PublicKeyCredential : Credential
{
    /// <summary>Creates the credential.</summary>
    /// <param name="userName">The user name.</param>
    /// <param name="algorithm">The key algorithm name, such as <c>ssh-ed25519</c>.</param>
    /// <param name="keyBlob">The key in SSH wire encoding, as base64-decoded from an <c>authorized_keys</c> line.</param>
    public PublicKeyCredential(string userName, string algorithm, ReadOnlyMemory<byte> keyBlob)
        : base(userName)
    {
        ArgumentNullException.ThrowIfNull(userName);
        ArgumentException.ThrowIfNullOrEmpty(algorithm);
        Algorithm = algorithm;
        KeyBlob = keyBlob.ToArray();
    }

    /// <summary>The key algorithm name.</summary>
    public string Algorithm { get; }

    /// <summary>The key in SSH wire encoding.</summary>
    public ReadOnlyMemory<byte> KeyBlob { get; }
}

/// <summary>
/// A client certificate from a TLS handshake, which proves possession of its private key. It does not by itself say who the
/// user is: the provider must match this certificate, or a chain it has validated, to a user.
/// </summary>
public sealed class ClientCertificateCredential : Credential
{
    /// <summary>Creates the credential.</summary>
    public ClientCertificateCredential(X509Certificate2 certificate, string? userName = null)
        : base(userName)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        Certificate = certificate;
    }

    /// <summary>The certificate. It belongs to the connection; copy it to keep it.</summary>
    public X509Certificate2 Certificate { get; }
}

/// <summary>
/// A trading partner whose message the protocol has already checked against its partner profile, as an AS2 server does with a
/// signature. There is nothing left to verify: the provider only says which user the partner's files belong to. Only a protocol
/// server makes one, and only for a partner the application configured.
/// </summary>
public sealed class PartnerCredential : Credential
{
    /// <summary>Creates the credential.</summary>
    /// <param name="userName">The user the partner profile names.</param>
    public PartnerCredential(string userName)
        : base(userName) => ArgumentException.ThrowIfNullOrEmpty(userName);
}

/// <summary>Decides who a peer is. Return null to refuse; do not say why.</summary>
public interface IUserAuthenticator
{
    /// <summary>
    /// Checks a credential and returns the user, or null. Refuse credential types you do not handle. Back-off and limits are
    /// applied by the caller. For access-key logins the protocol uses <see cref="IAccessKeyProvider"/> instead.
    /// </summary>
    ValueTask<User?> AuthenticateAsync(Credential credential, TransferConnection connection, CancellationToken cancellationToken);
}

/// <summary>
/// An access key pair and the user it signs for. Signature schemes such as SigV4 need the secret itself to verify a request.
/// </summary>
public sealed class AccessKey
{
    /// <summary>Creates an access key.</summary>
    public AccessKey(string accessKeyId, string secretAccessKey, User user)
    {
        ArgumentException.ThrowIfNullOrEmpty(accessKeyId);
        ArgumentException.ThrowIfNullOrEmpty(secretAccessKey);
        ArgumentNullException.ThrowIfNull(user);
        AccessKeyId = accessKeyId;
        SecretAccessKey = secretAccessKey;
        User = user;
    }

    /// <summary>The public id.</summary>
    public string AccessKeyId { get; }

    /// <summary>The secret. Never log it.</summary>
    public string SecretAccessKey { get; }

    /// <summary>The user the key signs for.</summary>
    public User User { get; }
}

/// <summary>Looks up access keys for protocols that sign requests.</summary>
public interface IAccessKeyProvider
{
    /// <summary>The key with this id, or null.</summary>
    ValueTask<AccessKey?> FindAccessKeyAsync(string accessKeyId, CancellationToken cancellationToken);
}

/// <summary>Authentication by your own code.</summary>
public sealed class CallbackAuthenticator : IUserAuthenticator, IAccessKeyProvider
{
    private readonly Func<Credential, TransferConnection, CancellationToken, ValueTask<User?>> _authenticate;
    private readonly Func<string, CancellationToken, ValueTask<AccessKey?>>? _findAccessKey;

    /// <summary>Creates the authenticator.</summary>
    /// <param name="authenticate">Returns the user for a credential, or null to refuse it.</param>
    /// <param name="findAccessKey">Returns the access key with an id, or null. Without it no access key is known.</param>
    public CallbackAuthenticator(
        Func<Credential, TransferConnection, CancellationToken, ValueTask<User?>> authenticate,
        Func<string, CancellationToken, ValueTask<AccessKey?>>? findAccessKey = null)
    {
        ArgumentNullException.ThrowIfNull(authenticate);
        _authenticate = authenticate;
        _findAccessKey = findAccessKey;
    }

    /// <summary>An authenticator that accepts passwords only.</summary>
    /// <param name="authenticate">Given a user name and password, returns the user or null.</param>
    public static CallbackAuthenticator Passwords(Func<string, string, User?> authenticate)
    {
        ArgumentNullException.ThrowIfNull(authenticate);
        return new CallbackAuthenticator((credential, _, _) =>
            new(credential is PasswordCredential password ? authenticate(password.UserName!, password.Password) : null));
    }

    /// <inheritdoc/>
    public ValueTask<User?> AuthenticateAsync(Credential credential, TransferConnection connection, CancellationToken cancellationToken) =>
        _authenticate(credential, connection, cancellationToken);

    /// <inheritdoc/>
    public ValueTask<AccessKey?> FindAccessKeyAsync(string accessKeyId, CancellationToken cancellationToken) =>
        _findAccessKey?.Invoke(accessKeyId, cancellationToken) ?? new((AccessKey?)null);
}
