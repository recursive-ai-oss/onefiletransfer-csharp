namespace RecursiveAI.OneFileTransfer.Stores;

/// <summary>Access keys for AWS or an S3-compatible service. Never log an instance's secret or token.</summary>
public sealed class AwsCredentials
{
    /// <param name="accessKeyId">The access key id.</param>
    /// <param name="secretAccessKey">The secret access key.</param>
    /// <param name="sessionToken">The token of temporary credentials.</param>
    /// <param name="expiration">When temporary credentials stop working.</param>
    public AwsCredentials(string accessKeyId, string secretAccessKey, string? sessionToken = null, DateTimeOffset? expiration = null)
    {
        ArgumentException.ThrowIfNullOrEmpty(accessKeyId);
        ArgumentException.ThrowIfNullOrEmpty(secretAccessKey);
        AccessKeyId = Clean(accessKeyId);
        SecretAccessKey = secretAccessKey;
        SessionToken = string.IsNullOrEmpty(sessionToken) ? null : Clean(sessionToken);
        Expiration = expiration;
    }

    /// <summary>The access key id.</summary>
    public string AccessKeyId { get; }

    /// <summary>The secret access key.</summary>
    public string SecretAccessKey { get; }

    /// <summary>The session token, or null.</summary>
    public string? SessionToken { get; }

    /// <summary>When they expire, or null for long-lived keys.</summary>
    public DateTimeOffset? Expiration { get; }

    /// <summary>Names the type only, so that credentials do not end up in logs.</summary>
    public override string ToString() => nameof(AwsCredentials);

    // These go into request headers, where a line break would start another header.
    private static string Clean(string value) =>
        value.AsSpan().IndexOfAnyExceptInRange('!', '~') < 0
            ? value
            : throw new ArgumentException("A credential holds characters that cannot be sent.");
}

/// <summary>A source of credentials, asked before every request. Implementations cache and refresh as they need.</summary>
public interface IAwsCredentialProvider
{
    /// <summary>The credentials to sign with now.</summary>
    /// <exception cref="RemoteStorageException">None can be had.</exception>
    ValueTask<AwsCredentials> GetCredentialsAsync(CancellationToken cancellationToken = default);

    /// <summary>Called when the service reports that the credentials have expired, so that a cache can drop them.</summary>
    void Invalidate()
    {
    }
}
