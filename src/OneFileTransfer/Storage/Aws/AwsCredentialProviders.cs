using System.Globalization;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.Json;

namespace RecursiveAI.OneFileTransfer.Stores;

/// <summary>Where the credential chain looks. The defaults are the process's own environment and home directory.</summary>
public sealed record AwsCredentialChainSettings
{
    /// <summary>Reads an environment variable; the process environment by default.</summary>
    public Func<string, string?> EnvironmentVariables { get; init; } = Environment.GetEnvironmentVariable;

    /// <summary>The directory holding <c>.aws</c>; the user's profile directory by default.</summary>
    public string? HomeDirectory { get; init; }

    /// <summary>The profile to use; <c>AWS_PROFILE</c>, else <c>default</c>.</summary>
    public string? Profile { get; init; }

    /// <summary>
    /// Sends the requests to the metadata, container and token services, for tests. By default they use no proxy, except the
    /// token service.
    /// </summary>
    public HttpMessageHandler? HttpHandler { get; init; }

    /// <summary>The clock for expiry.</summary>
    public TimeProvider TimeProvider { get; init; } = TimeProvider.System;

    /// <summary>How long before expiry credentials are replaced; 5 minutes.</summary>
    public TimeSpan RefreshBefore { get; init; } = TimeSpan.FromMinutes(5);
}

/// <summary>The standard places AWS credentials come from, as the AWS SDKs and Tools Reference Guide describes them.</summary>
public static class AwsCredentialProviders
{
    /// <summary>Fixed credentials.</summary>
    public static IAwsCredentialProvider Static(string accessKeyId, string secretAccessKey, string? sessionToken = null) =>
        new Fixed(new AwsCredentials(accessKeyId, secretAccessKey, sessionToken));

    /// <summary>
    /// The chain, first source that is configured: the <c>AWS_ACCESS_KEY_ID</c> environment variables; a web identity token
    /// (<c>AWS_WEB_IDENTITY_TOKEN_FILE</c> and <c>AWS_ROLE_ARN</c>); the shared config and credentials files (static keys, or a
    /// web identity named there); the container credential endpoint; the EC2 instance metadata service, version 2 only. A
    /// configured source that fails is an error; the chain does not fall through to another identity. Temporary credentials are
    /// cached and replaced before they expire. Profiles that need another step, such as <c>source_profile</c>, SSO or
    /// <c>credential_process</c>, are not supported and are reported as such.
    /// </summary>
    public static IAwsCredentialProvider Default(AwsCredentialChainSettings? settings = null) => new Chain(settings ?? new AwsCredentialChainSettings());

    private sealed class Fixed(AwsCredentials credentials) : IAwsCredentialProvider
    {
        public ValueTask<AwsCredentials> GetCredentialsAsync(CancellationToken cancellationToken = default) => new(credentials);
    }

    private sealed class Chain : IAwsCredentialProvider
    {
        private const int MaxFileBytes = 1024 * 1024;
        private const int MaxReplyBytes = 64 * 1024;

        // Keys read from files have no expiry; read them again now and then so that rotation is picked up.
        private static readonly TimeSpan FileLifetime = TimeSpan.FromMinutes(5);

        private readonly AwsCredentialChainSettings _settings;
        private readonly Lock _sync = new();
        private readonly CloudHttp _direct;
        private readonly CloudHttp _proxied;
        private Cached? _cached;
        private Task<AwsCredentials>? _refresh;

        public Chain(AwsCredentialChainSettings settings)
        {
            _settings = settings;
            var retry = new CloudRetrySettings { MaxAttempts = 3, AttemptTimeout = TimeSpan.FromSeconds(2) };
            _direct = new CloudHttp(settings.HttpHandler ?? CloudHttp.Handler(useProxy: false), retry, settings.TimeProvider);
            _proxied = new CloudHttp(settings.HttpHandler, retry with { AttemptTimeout = TimeSpan.FromSeconds(30) }, settings.TimeProvider);
        }

        public void Invalidate() => Volatile.Write(ref _cached, null);

        public async ValueTask<AwsCredentials> GetCredentialsAsync(CancellationToken cancellationToken = default)
        {
            if (Volatile.Read(ref _cached) is { } cached && _settings.TimeProvider.GetUtcNow() < cached.RefreshAt)
            {
                return cached.Credentials;
            }

            // One refresh at a time, shared by everyone waiting for it; a caller that gives up does not cancel it for the others.
            Task<AwsCredentials> refresh;
            lock (_sync)
            {
                if (_refresh is null || _refresh.IsCompleted)
                {
                    _refresh = Task.Run(RefreshAsync, CancellationToken.None);
                }

                refresh = _refresh;
            }

            return await refresh.WaitAsync(cancellationToken).ConfigureAwait(false);
        }

        // Every request made here has its own timeout, so this always ends.
        private async Task<AwsCredentials> RefreshAsync()
        {
            DateTimeOffset now = _settings.TimeProvider.GetUtcNow();
            Cached? current = Volatile.Read(ref _cached);
            if (current is not null && now < current.RefreshAt)
            {
                return current.Credentials;
            }

            try
            {
                AwsCredentials fresh = await ResolveAsync(CancellationToken.None).ConfigureAwait(false);
                DateTimeOffset refreshAt = fresh.Expiration is { } expiry ? expiry - _settings.RefreshBefore : now + FileLifetime;
                Volatile.Write(ref _cached, new Cached(fresh, refreshAt));
                return fresh;
            }
            catch (RemoteStorageException) when (current?.Credentials.Expiration is { } expiry && now < expiry)
            {
                // Still valid: use them and ask again shortly.
                Volatile.Write(ref _cached, current with { RefreshAt = now + TimeSpan.FromSeconds(30) });
                return current.Credentials;
            }
        }

        private string? Variable(string name) => _settings.EnvironmentVariables(name) is { Length: > 0 } value ? value : null;

        private async ValueTask<AwsCredentials> ResolveAsync(CancellationToken cancellationToken)
        {
            if (Variable("AWS_ACCESS_KEY_ID") is { } id)
            {
                return Variable("AWS_SECRET_ACCESS_KEY") is { } secret
                    ? Make(id, secret, Variable("AWS_SESSION_TOKEN"), null)
                    : throw Failed("AWS_ACCESS_KEY_ID is set without AWS_SECRET_ACCESS_KEY.");
            }

            Dictionary<string, string> profile = await ReadProfileAsync(cancellationToken).ConfigureAwait(false);
            string? tokenFile = Variable("AWS_WEB_IDENTITY_TOKEN_FILE");
            string? role = Variable("AWS_ROLE_ARN");
            if (tokenFile is not null && role is not null)
            {
                return await AssumeRoleWithWebIdentityAsync(tokenFile, role, Variable("AWS_ROLE_SESSION_NAME"), profile, cancellationToken).ConfigureAwait(false);
            }

            if (profile.TryGetValue("aws_access_key_id", out string? fileId))
            {
                return profile.TryGetValue("aws_secret_access_key", out string? fileSecret)
                    ? Make(fileId, fileSecret, profile.GetValueOrDefault("aws_session_token"), null)
                    : throw Failed("The profile has an access key id without a secret.");
            }

            if (profile.TryGetValue("web_identity_token_file", out string? profileToken) && profile.TryGetValue("role_arn", out string? profileRole))
            {
                return await AssumeRoleWithWebIdentityAsync(
                    profileToken, profileRole, profile.GetValueOrDefault("role_session_name"), profile, cancellationToken).ConfigureAwait(false);
            }

            foreach (string unsupported in (string[])["role_arn", "credential_process", "sso_session", "sso_start_url", "credential_source", "source_profile"])
            {
                if (profile.ContainsKey(unsupported))
                {
                    throw Failed($"The profile uses {unsupported}, which is not supported.");
                }
            }

            if (Variable("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI") is { } relative)
            {
                return relative.StartsWith('/') && Uri.TryCreate("http://169.254.170.2" + relative, UriKind.Absolute, out Uri? uri) && uri.Host == "169.254.170.2"
                    ? await ContainerAsync(uri, cancellationToken).ConfigureAwait(false)
                    : throw Failed("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI is not a path.");
            }

            if (Variable("AWS_CONTAINER_CREDENTIALS_FULL_URI") is { } full)
            {
                return Uri.TryCreate(full, UriKind.Absolute, out Uri? uri) && IsSafeContainerEndpoint(uri)
                    ? await ContainerAsync(uri, cancellationToken).ConfigureAwait(false)
                    : throw Failed("AWS_CONTAINER_CREDENTIALS_FULL_URI must be https, or http to this host or the container agent.");
            }

            if (!string.Equals(Variable("AWS_EC2_METADATA_DISABLED"), "true", StringComparison.OrdinalIgnoreCase))
            {
                return await InstanceMetadataAsync(cancellationToken).ConfigureAwait(false);
            }

            throw Failed("No AWS credentials are configured.");
        }

        private static AwsCredentials Make(string id, string secret, string? sessionToken, DateTimeOffset? expiration)
        {
            try
            {
                return new AwsCredentials(id, secret, sessionToken, expiration);
            }
            catch (ArgumentException)
            {
                throw Failed("The configured credentials are malformed.");
            }
        }

        private static RemoteStorageException Failed(string message) => new(message) { ErrorCode = "NoCredentials" };

        // A token sent over plain http must not leave the machine or the link-local agent.
        private static bool IsSafeContainerEndpoint(Uri uri)
        {
            if (uri.Scheme == Uri.UriSchemeHttps)
            {
                return true;
            }

            return uri.Scheme == Uri.UriSchemeHttp
                && (uri.IsLoopback || uri.Host is "169.254.170.2" or "169.254.170.23" or "[fd00:ec2::23]");
        }

        private async ValueTask<Dictionary<string, string>> ReadProfileAsync(CancellationToken cancellationToken)
        {
            string name = _settings.Profile ?? Variable("AWS_PROFILE") ?? "default";
            string home = _settings.HomeDirectory ?? Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            Dictionary<string, string> values = new(StringComparer.OrdinalIgnoreCase);

            // The credentials file wins over the config file.
            bool found = await AwsProfileFile.ReadAsync(
                Variable("AWS_CONFIG_FILE") ?? Path.Combine(home, ".aws", "config"), name, isConfig: true, values, MaxFileBytes, cancellationToken).ConfigureAwait(false);
            found |= await AwsProfileFile.ReadAsync(
                Variable("AWS_SHARED_CREDENTIALS_FILE") ?? Path.Combine(home, ".aws", "credentials"), name, isConfig: false, values, MaxFileBytes, cancellationToken).ConfigureAwait(false);

            // A profile asked for by name must exist; otherwise a typing mistake would silently pick another identity.
            return found || name == "default" ? values : throw Failed("The AWS profile asked for does not exist.");
        }

        private async ValueTask<AwsCredentials> AssumeRoleWithWebIdentityAsync(
            string tokenFile,
            string role,
            string? sessionName,
            Dictionary<string, string> profile,
            CancellationToken cancellationToken)
        {
            string? region = Variable("AWS_REGION") ?? Variable("AWS_DEFAULT_REGION") ?? profile.GetValueOrDefault("region");
            string endpoint = AwsEndpoints.Configured(_settings, "sts")?.AbsoluteUri
                ?? (region is null ? "https://sts.amazonaws.com/" : $"https://sts.{region}.amazonaws.com{(region.StartsWith("cn-", StringComparison.Ordinal) ? ".cn" : "")}/");
            if (!Uri.TryCreate(endpoint, UriKind.Absolute, out Uri? uri) || !(uri.Scheme == Uri.UriSchemeHttps || uri.IsLoopback))
            {
                throw Failed("The token service endpoint must be https.");
            }

            return await _proxied.SendAsync<AwsCredentials>(
                "AssumeRoleWithWebIdentity",
                RetryMode.Idempotent,
                async token =>
                {
                    string webToken = (await ReadSmallFileAsync(tokenFile, token).ConfigureAwait(false)).Trim();

                    // A form body, so that the token is never part of a URL.
                    return new HttpRequestMessage(HttpMethod.Post, uri)
                    {
                        Content = new FormUrlEncodedContent(
                        [
                            new("Action", "AssumeRoleWithWebIdentity"),
                            new("Version", "2011-06-15"),
                            new("RoleArn", role),
                            new("RoleSessionName", sessionName ?? "onefiletransfer-" + CloudHttp.Number(_settings.TimeProvider.GetUtcNow().ToUnixTimeSeconds())),
                            new("WebIdentityToken", webToken),
                        ]),
                    };
                },
                async (response, _, token) =>
                {
                    byte[] body = await CloudHttp.ReadBodyAsync(response.Content, MaxReplyBytes, token).ConfigureAwait(false);
                    if (!response.IsSuccessStatusCode)
                    {
                        return Refused("AssumeRoleWithWebIdentity", response.StatusCode, body);
                    }

                    var root = CloudHttp.ParseXml(body);
                    var credentials = root["AssumeRoleWithWebIdentityResult"]?["Credentials"];
                    return CloudReply.Ok(Temporary(
                        credentials?["AccessKeyId"]?.InnerText,
                        credentials?["SecretAccessKey"]?.InnerText,
                        credentials?["SessionToken"]?.InnerText,
                        credentials?["Expiration"]?.InnerText));
                },
                cancellationToken).ConfigureAwait(false);
        }

        private static CloudFailure Refused(string operation, HttpStatusCode status, byte[]? body)
        {
            string? code = null;
            if (body is { Length: > 0 } && body[0] == '<')
            {
                var root = CloudHttp.ParseXml(body);
                code = S3Errors.SafeCode(root["Error"]?["Code"]?.InnerText ?? root["Code"]?.InnerText);
            }

            return new CloudFailure(
                new RemoteStorageException($"{operation} was refused (HTTP {(int)status}{(code is null ? "" : ", " + code)}).") { ErrorCode = code ?? "NoCredentials" },
                CloudHttp.IsTransient(status));
        }

        private static AwsCredentials Temporary(string? id, string? secret, string? sessionToken, string? expiration) =>
            !string.IsNullOrEmpty(id) && !string.IsNullOrEmpty(secret)
                && DateTimeOffset.TryParse(expiration, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out DateTimeOffset expires)
                ? Make(id, secret, sessionToken, expires)
                : throw Failed("The credential reply was incomplete.");

        private static async ValueTask<CloudReply<AwsCredentials>> ReadJsonCredentialsAsync(string operation, HttpResponseMessage response, CancellationToken cancellationToken)
        {
            byte[] body = await CloudHttp.ReadBodyAsync(response.Content, MaxReplyBytes, cancellationToken).ConfigureAwait(false);
            if (!response.IsSuccessStatusCode)
            {
                return Refused(operation, response.StatusCode, null);
            }

            try
            {
                using var document = JsonDocument.Parse(body);
                JsonElement root = document.RootElement;
                string? Text(string name) =>
                    root.ValueKind == JsonValueKind.Object && root.TryGetProperty(name, out JsonElement value) && value.ValueKind == JsonValueKind.String
                        ? value.GetString()
                        : null;
                return CloudReply.Ok(Temporary(Text("AccessKeyId"), Text("SecretAccessKey"), Text("Token"), Text("Expiration")));
            }
            catch (JsonException)
            {
                throw Failed("The credential reply was not JSON.");
            }
        }

        private async ValueTask<AwsCredentials> ContainerAsync(Uri uri, CancellationToken cancellationToken) =>
            await _direct.SendAsync<AwsCredentials>(
                "Container credentials",
                RetryMode.Idempotent,
                async token =>
                {
                    var request = new HttpRequestMessage(HttpMethod.Get, uri);
                    string? authorization = Variable("AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE") is { } file
                        ? (await ReadSmallFileAsync(file, token).ConfigureAwait(false)).Trim()
                        : Variable("AWS_CONTAINER_AUTHORIZATION_TOKEN");
                    if (authorization is not null)
                    {
                        if (authorization.AsSpan().IndexOfAny('\r', '\n') >= 0)
                        {
                            throw Failed("The container authorization token has a line break.");
                        }

                        request.Headers.TryAddWithoutValidation("Authorization", authorization);
                    }

                    return request;
                },
                (response, _, token) => ReadJsonCredentialsAsync("Container credentials", response, token),
                cancellationToken).ConfigureAwait(false);

        private async ValueTask<AwsCredentials> InstanceMetadataAsync(CancellationToken cancellationToken)
        {
            string endpoint = Variable("AWS_EC2_METADATA_SERVICE_ENDPOINT") ?? "http://169.254.169.254";
            if (!Uri.TryCreate(endpoint.TrimEnd('/') + "/", UriKind.Absolute, out Uri? root))
            {
                throw Failed("AWS_EC2_METADATA_SERVICE_ENDPOINT is not a URL.");
            }

            string session;
            try
            {
                session = await TextAsync(
                    () =>
                    {
                        var request = new HttpRequestMessage(HttpMethod.Put, new Uri(root, "latest/api/token"));
                        request.Headers.Add("X-aws-ec2-metadata-token-ttl-seconds", "21600");
                        return request;
                    },
                    cancellationToken).ConfigureAwait(false);
            }
            catch (RemoteStorageException e)
            {
                // Most often this is simply not an EC2 instance.
                throw new RemoteStorageException("No AWS credentials are configured and the instance metadata service did not answer.", e) { ErrorCode = "NoCredentials" };
            }

            HttpRequestMessage Get(string path)
            {
                var request = new HttpRequestMessage(HttpMethod.Get, new Uri(root, path));
                if (!request.Headers.TryAddWithoutValidation("X-aws-ec2-metadata-token", session))
                {
                    throw Failed("The metadata token is malformed.");
                }

                return request;
            }

            const string Roles = "latest/meta-data/iam/security-credentials/";
            string role = (await TextAsync(() => Get(Roles), cancellationToken).ConfigureAwait(false)).Split('\n')[0].Trim();
            if (role.Length == 0)
            {
                throw Failed("The instance has no role.");
            }

            return await _direct.SendAsync<AwsCredentials>(
                "Instance credentials",
                RetryMode.Idempotent,
                _ => new(Get(Roles + Uri.EscapeDataString(role))),
                (response, _, token) => ReadJsonCredentialsAsync("Instance credentials", response, token),
                cancellationToken).ConfigureAwait(false);
        }

        private ValueTask<string> TextAsync(Func<HttpRequestMessage> create, CancellationToken cancellationToken) =>
            _direct.SendAsync<string>(
                "Instance metadata",
                RetryMode.Idempotent,
                _ => new(create()),
                async (response, _, token) =>
                {
                    byte[] body = await CloudHttp.ReadBodyAsync(response.Content, MaxReplyBytes, token).ConfigureAwait(false);
                    return response.IsSuccessStatusCode
                        ? CloudReply.Ok(Encoding.UTF8.GetString(body))
                        : Refused("Instance metadata", response.StatusCode, null);
                },
                cancellationToken);

        private static async ValueTask<string> ReadSmallFileAsync(string path, CancellationToken cancellationToken)
        {
            try
            {
                var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
                await using (file.ConfigureAwait(false))
                {
                    if (file.Length > MaxReplyBytes)
                    {
                        throw Failed("A token file is too large.");
                    }

                    using var reader = new StreamReader(file);
                    return await reader.ReadToEndAsync(cancellationToken).ConfigureAwait(false);
                }
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                throw Failed("A token file could not be read.");
            }
        }

        private sealed record Cached(AwsCredentials Credentials, DateTimeOffset RefreshAt);
    }
}
