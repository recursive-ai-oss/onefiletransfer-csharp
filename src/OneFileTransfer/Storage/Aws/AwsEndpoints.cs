namespace RecursiveAI.OneFileTransfer.Stores;

/// <summary>
/// Endpoints configured outside the code, as the AWS SDKs and Tools Reference Guide ("Service-specific endpoints") has them.
/// </summary>
internal static class AwsEndpoints
{
    private const int MaxFileBytes = 1024 * 1024;

    /// <summary>
    /// The URL configured for a service, or null. In order: <c>AWS_ENDPOINT_URL_&lt;SERVICE&gt;</c>, <c>AWS_ENDPOINT_URL</c>, the
    /// service's <c>endpoint_url</c> in the profile's <c>services</c> section, the profile's <c>endpoint_url</c>.
    /// <c>AWS_IGNORE_CONFIGURED_ENDPOINT_URLS</c>, or <c>ignore_configured_endpoint_urls</c> in the profile, turns all of them off.
    /// </summary>
    /// <exception cref="ArgumentException">The configured value is not an http or https URL.</exception>
    public static Uri? Configured(AwsCredentialChainSettings settings, string service)
    {
        string? Variable(string name) => settings.EnvironmentVariables(name) is { Length: > 0 } value ? value : null;

        // Only the config file holds these settings, not the credentials file.
        (string[] lines, Dictionary<string, string> profile) = ReadConfig(settings);

        string? ignore = Variable("AWS_IGNORE_CONFIGURED_ENDPOINT_URLS") ?? profile.GetValueOrDefault("ignore_configured_endpoint_urls");
        if (string.Equals(ignore, "true", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        string? url = Variable("AWS_ENDPOINT_URL_" + service.ToUpperInvariant())
            ?? Variable("AWS_ENDPOINT_URL")
            ?? (profile.GetValueOrDefault("services") is { } services
                ? AwsProfileFile.ServiceSetting(lines, services, service, "endpoint_url")
                : null)
            ?? profile.GetValueOrDefault("endpoint_url");
        return url is null ? null : Parse(url, nameof(settings));
    }

    /// <summary>The <c>region</c> of the profile in the shared config file, or null.</summary>
    public static string? ProfileRegion(AwsCredentialChainSettings settings)
    {
        (_, Dictionary<string, string> profile) = ReadConfig(settings);
        return profile.GetValueOrDefault("region") is { Length: > 0 } region ? region : null;
    }

    // The config file's lines and the settings of the profile in use.
    private static (string[] Lines, Dictionary<string, string> Profile) ReadConfig(AwsCredentialChainSettings settings)
    {
        string? Variable(string name) => settings.EnvironmentVariables(name) is { Length: > 0 } value ? value : null;

        string home = settings.HomeDirectory ?? Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        string? path = Variable("AWS_CONFIG_FILE") ?? (home.Length > 0 ? Path.Combine(home, ".aws", "config") : null);
        string[] lines = path is null ? [] : AwsProfileFile.ReadLines(path, MaxFileBytes);
        Dictionary<string, string> profile = new(StringComparer.OrdinalIgnoreCase);
        AwsProfileFile.Parse(lines, settings.Profile ?? Variable("AWS_PROFILE") ?? "default", isConfig: true, profile);
        return (lines, profile);
    }

    // The value is not repeated in the message: a URL can carry a password.
    public static Uri Parse(string url, string parameter) =>
        Uri.TryCreate(url, UriKind.Absolute, out Uri? uri) && (uri.Scheme == Uri.UriSchemeHttps || uri.Scheme == Uri.UriSchemeHttp)
            ? uri
            : throw new ArgumentException("The S3 or AWS endpoint is not an http or https URL.", parameter);
}
