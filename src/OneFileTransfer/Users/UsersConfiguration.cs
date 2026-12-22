using System.Text.Json;
using System.Text.Json.Serialization;

namespace RecursiveAI.OneFileTransfer.Users;

/// <summary>
/// Users as written in a configuration file. It is plain data, so that any configuration binder can fill it; nothing is checked
/// until <see cref="StaticUserProvider.FromConfiguration(UsersConfiguration, IReadOnlyDictionary{string, Storage})"/> reads it.
/// </summary>
public sealed class UsersConfiguration
{
    /// <summary>The users.</summary>
    public IList<UserConfiguration> Users { get; set; } = [];

    /// <summary>The certificate authorities users' certificate names refer to.</summary>
    public IList<CertificateAuthorityConfiguration>? CertificateAuthorities { get; set; }
}

/// <summary>A certificate authority, as configured. See <see cref="ClientCertificateAuthority"/>.</summary>
public sealed class CertificateAuthorityConfiguration
{
    /// <summary>The name users refer to it by.</summary>
    public string? Name { get; set; }

    /// <summary>
    /// A PEM file of the root and any intermediates. A relative path starts at the configuration file's directory, or at the
    /// current directory when the configuration does not come from a file.
    /// </summary>
    public string? CertificateFile { get; set; }

    /// <summary><c>none</c> (the default), <c>online</c> or <c>offline</c>.</summary>
    public string? Revocation { get; set; }

    /// <summary>SHA-256 fingerprints of certificates no longer accepted.</summary>
    public IList<string>? RevokedCertificates { get; set; }
}

/// <summary>
/// One client certificate of a user: either <see cref="Sha256"/> alone, or <see cref="Authority"/> with exactly one name.
/// </summary>
public sealed class CertificateConfiguration
{
    /// <summary>The SHA-256 fingerprint of one certificate.</summary>
    public string? Sha256 { get; set; }

    /// <summary>The name of the authority that must have issued the certificate.</summary>
    public string? Authority { get; set; }

    /// <summary>The whole subject.</summary>
    public string? Subject { get; set; }

    /// <summary>A DNS subject alternative name.</summary>
    public string? DnsName { get; set; }

    /// <summary>An e-mail subject alternative name.</summary>
    public string? Email { get; set; }

    /// <summary>A URI subject alternative name.</summary>
    public string? Uri { get; set; }
}

/// <summary>One user of a <see cref="UsersConfiguration"/>.</summary>
public sealed class UserConfiguration
{
    /// <summary>The user name. Required.</summary>
    public string? Name { get; set; }

    /// <summary>A hash from <see cref="PasswordHash.Create"/>. Without it the user cannot log in with a password.</summary>
    public string? PasswordHash { get; set; }

    /// <summary>
    /// Never accepted: a configuration with a password in clear is refused. The property is here so that one is noticed
    /// rather than ignored.
    /// </summary>
    public string? Password { get; set; }

    /// <summary>The access keys that sign for this user.</summary>
    public IList<AccessKeyConfiguration>? AccessKeys { get; set; }

    /// <summary>Public keys, each a line as in an <c>authorized_keys</c> file.</summary>
    public IList<string>? AuthorizedKeys { get; set; }

    /// <summary>Client certificates that sign in this user.</summary>
    public IList<CertificateConfiguration?>? Certificates { get; set; }

    /// <summary>The name of the storage target. The default is <c>default</c>.</summary>
    public string? Storage { get; set; }

    /// <summary>
    /// A directory inside the one the storage target gives the user, to confine them further. <c>{user}</c> stands for the name.
    /// </summary>
    public string? Directory { get; set; }

    /// <summary>
    /// Any of <c>read</c>, <c>write</c>, <c>delete</c>, <c>list</c>, <c>mkdir</c>, <c>all</c> and <c>none</c>. The default is
    /// all; an empty list is none.
    /// </summary>
    public IList<string>? Permissions { get; set; }

    /// <summary>The quota in bytes. The default is no quota.</summary>
    public long? QuotaBytes { get; set; }

    /// <summary>False to refuse every login of this user. The default is true.</summary>
    public bool Enabled { get; set; } = true;
}

/// <summary>
/// An access key pair as configured. The secret is stored in clear, because verifying a signature needs it: protect whatever
/// holds it.
/// </summary>
public sealed class AccessKeyConfiguration
{
    /// <summary>The public id.</summary>
    public string? AccessKeyId { get; set; }

    /// <summary>The secret.</summary>
    public string? SecretAccessKey { get; set; }
}

[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
    ReadCommentHandling = JsonCommentHandling.Skip,
    AllowTrailingCommas = true,
    AllowDuplicateProperties = false,
    MaxDepth = 16)]
[JsonSerializable(typeof(UsersConfiguration))]
internal sealed partial class UsersJsonContext : JsonSerializerContext;
