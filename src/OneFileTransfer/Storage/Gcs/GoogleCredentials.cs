using System.Buffers.Text;
using System.Globalization;
using System.Linq;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace RecursiveAI.OneFileTransfer.Stores;

/// <summary>A Google OAuth 2.0 access token. Its text form never includes the token.</summary>
public sealed class GoogleAccessToken
{
    /// <summary>Creates a token.</summary>
    /// <exception cref="ArgumentException">The token cannot be sent in a header.</exception>
    public GoogleAccessToken(string value, DateTimeOffset? expiration = null)
    {
        ArgumentException.ThrowIfNullOrEmpty(value);
        if (value.AsSpan().IndexOfAnyExceptInRange('!', '~') >= 0)
        {
            throw new ArgumentException("The access token is not valid.", nameof(value));
        }

        Value = value;
        Expiration = expiration;
    }

    private GoogleAccessToken() => Value = "";

    /// <summary>No token: requests are sent unauthenticated, for public buckets and local emulators.</summary>
    public static GoogleAccessToken None { get; } = new();

    /// <summary>When the token stops being valid, if known.</summary>
    public DateTimeOffset? Expiration { get; }

    internal string Value { get; }

    /// <inheritdoc/>
    public override string ToString() => nameof(GoogleAccessToken);
}

/// <summary>A service account's signing key, as V4 signed URLs need. Signing is thread safe.</summary>
public sealed class GoogleSigner
{
    private readonly RSA _key;
    private readonly Lock _lock = new();

    internal GoogleSigner(string clientEmail, string privateKeyPem, string? keyId)
    {
        ClientEmail = clientEmail;
        KeyId = keyId;
        _key = RSA.Create();
        _key.ImportFromPem(privateKeyPem);
    }

    /// <summary>The service account.</summary>
    public string ClientEmail { get; }

    internal string? KeyId { get; }

    /// <summary>RSASSA-PKCS1-v1_5 with SHA-256.</summary>
    public byte[] Sign(ReadOnlySpan<byte> data)
    {
        lock (_lock)
        {
            return _key.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        }
    }

    /// <inheritdoc/>
    public override string ToString() => ClientEmail;
}

/// <summary>Supplies the access token for each request. Called often, so implementations cache.</summary>
public interface IGoogleCredentialProvider
{
    /// <summary>The current token.</summary>
    /// <exception cref="RemoteStorageException">No token can be had.</exception>
    ValueTask<GoogleAccessToken> GetTokenAsync(CancellationToken cancellationToken = default);

    /// <summary>Drops a cached token after the service refused it.</summary>
    void Invalidate()
    {
    }

    /// <summary>The signing key, if the credential holds one; only service account keys do.</summary>
    ValueTask<GoogleSigner?> GetSignerAsync(CancellationToken cancellationToken = default) => default;
}

/// <summary>Where the credential chain looks. The defaults are the process's own environment and home directory.</summary>
public sealed record GoogleCredentialChainSettings
{
    /// <summary>Reads an environment variable; the process environment by default.</summary>
    public Func<string, string?> EnvironmentVariables { get; init; } = Environment.GetEnvironmentVariable;

    /// <summary>
    /// The directory holding <c>.config/gcloud</c>; the user's profile directory by default. On Windows the file is looked for
    /// under <c>APPDATA</c> unless this is set.
    /// </summary>
    public string? HomeDirectory { get; init; }

    /// <summary>
    /// Sends the requests to the metadata, token and subject token endpoints, for tests. By default they use no proxy, except
    /// the Google token services.
    /// </summary>
    public HttpMessageHandler? HttpHandler { get; init; }

    /// <summary>The clock for expiry.</summary>
    public TimeProvider TimeProvider { get; init; } = TimeProvider.System;

    /// <summary>How long before expiry a token is replaced; 5 minutes.</summary>
    public TimeSpan RefreshBefore { get; init; } = TimeSpan.FromMinutes(5);
}

/// <summary>The places Google Cloud credentials come from: Application Default Credentials.</summary>
public static class GoogleCredentialProviders
{
    private const string StorageScope = "https://www.googleapis.com/auth/devstorage.read_write";
    private const string CloudScope = "https://www.googleapis.com/auth/cloud-platform";

    /// <summary>A fixed token, which is not refreshed.</summary>
    public static IGoogleCredentialProvider Static(GoogleAccessToken token)
    {
        ArgumentNullException.ThrowIfNull(token);
        return new Fixed(token);
    }

    /// <summary>No credential, for public buckets and local emulators.</summary>
    public static IGoogleCredentialProvider Anonymous() => new Fixed(GoogleAccessToken.None);

    /// <summary>
    /// The credential in the JSON of a credentials file: a service account key, the user credential written by
    /// <c>gcloud auth application-default login</c>, or a workload identity federation configuration. The JSON is a secret.
    /// </summary>
    /// <exception cref="RemoteStorageException">The JSON is not a supported credential.</exception>
    public static IGoogleCredentialProvider FromJson(string json, GoogleCredentialChainSettings? settings = null)
    {
        ArgumentException.ThrowIfNullOrEmpty(json);
        return new Chain(settings ?? new GoogleCredentialChainSettings(), Encoding.UTF8.GetBytes(json));
    }

    /// <summary>
    /// Application Default Credentials, first source that is configured: the file named by
    /// <c>GOOGLE_APPLICATION_CREDENTIALS</c>; the file written by <c>gcloud auth application-default login</c>; the metadata
    /// server (<c>GCE_METADATA_HOST</c> to override its address). A configured source that fails is an error; the chain does not
    /// fall through to another identity. A workload identity configuration may take its subject token from a file or a URL;
    /// executables and AWS sources are not supported. Its token and impersonation addresses must be Google's.
    /// </summary>
    public static IGoogleCredentialProvider Default(GoogleCredentialChainSettings? settings = null) =>
        new Chain(settings ?? new GoogleCredentialChainSettings(), null);

    private sealed class Fixed(GoogleAccessToken token) : IGoogleCredentialProvider
    {
        public ValueTask<GoogleAccessToken> GetTokenAsync(CancellationToken cancellationToken = default) => new(token);
    }

    private sealed class Chain : IGoogleCredentialProvider
    {
        private const int MaxBytes = 64 * 1024;

        private readonly GoogleCredentialChainSettings _settings;
        private readonly byte[]? _json;
        private readonly CredentialCache<GoogleAccessToken> _cache;
        private readonly CloudHttp _direct;
        private readonly CloudHttp _proxied;
        private GoogleSigner? _signer;

        public Chain(GoogleCredentialChainSettings settings, byte[]? json)
        {
            _settings = settings;
            _json = json;
            var retry = new CloudRetrySettings { MaxAttempts = 3, AttemptTimeout = TimeSpan.FromSeconds(5) };
            _direct = new CloudHttp(settings.HttpHandler ?? CloudHttp.Handler(useProxy: false), retry, settings.TimeProvider);
            _proxied = new CloudHttp(settings.HttpHandler, retry with { AttemptTimeout = TimeSpan.FromSeconds(30) }, settings.TimeProvider);
            _cache = new CredentialCache<GoogleAccessToken>(ResolveAsync, settings.TimeProvider, settings.RefreshBefore);
        }

        public ValueTask<GoogleAccessToken> GetTokenAsync(CancellationToken cancellationToken = default) => _cache.GetAsync(cancellationToken);

        public void Invalidate() => _cache.Invalidate();

        public async ValueTask<GoogleSigner?> GetSignerAsync(CancellationToken cancellationToken = default)
        {
            JsonElement? file = await ReadCredentialAsync(cancellationToken).ConfigureAwait(false);
            return file is { } root && root.Text("type") == "service_account" ? Signer(root) : null;
        }

        private static RemoteStorageException Failed(string message) => new(message) { ErrorCode = "NoCredentials" };

        private static string Required(JsonElement element, string name) =>
            element.Text(name) is { Length: > 0 } value ? value : throw Failed($"The credential file has no {name}.");

        private string? Variable(string name) => _settings.EnvironmentVariables(name) is { Length: > 0 } value ? value : null;

        // The key is imported once, until the file names another one.
        private GoogleSigner Signer(JsonElement root)
        {
            string email = Required(root, "client_email");
            string pem = Required(root, "private_key");
            string? keyId = root.Text("private_key_id");
            if (Volatile.Read(ref _signer) is { } known && known.ClientEmail == email && keyId is not null && known.KeyId == keyId)
            {
                return known;
            }

            try
            {
                var signer = new GoogleSigner(email, pem, keyId);
                Volatile.Write(ref _signer, signer);
                return signer;
            }
            catch (Exception e) when (e is ArgumentException or CryptographicException)
            {
                throw Failed("The service account key could not be read.");
            }
        }

        // The credential given or found on disk, or null to use the metadata server.
        private async ValueTask<JsonElement?> ReadCredentialAsync(CancellationToken cancellationToken)
        {
            byte[]? json = _json;
            if (json is null)
            {
                string? path = Variable("GOOGLE_APPLICATION_CREDENTIALS");
                if (path is null)
                {
                    string? appData = _settings.HomeDirectory is null && OperatingSystem.IsWindows() ? Variable("APPDATA") : null;
                    string directory = appData is not null
                        ? Path.Combine(appData, "gcloud")
                        : Path.Combine(_settings.HomeDirectory ?? Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".config", "gcloud");
                    path = Path.Combine(directory, "application_default_credentials.json");
                    if (!File.Exists(path))
                    {
                        return null;
                    }
                }

                json = Encoding.UTF8.GetBytes(await ReadSmallFileAsync(path, cancellationToken).ConfigureAwait(false));
            }

            ReadOnlyMemory<byte> text = json.AsSpan().StartsWith(Encoding.UTF8.Preamble) ? json.AsMemory(Encoding.UTF8.Preamble.Length) : json;
            return CloudJson.Parse(text) ?? throw Failed("The credential file is not a JSON object.");
        }

        private async ValueTask<(GoogleAccessToken, DateTimeOffset?)> ResolveAsync(CancellationToken cancellationToken)
        {
            JsonElement? file = await ReadCredentialAsync(cancellationToken).ConfigureAwait(false);
            GoogleAccessToken token = file is not { } root
                ? await MetadataAsync(cancellationToken).ConfigureAwait(false)
                : root.Text("type") switch
                {
                    "service_account" => await ServiceAccountAsync(root, cancellationToken).ConfigureAwait(false),
                    "authorized_user" => await UserAsync(root, cancellationToken).ConfigureAwait(false),
                    "external_account" => await ExternalAsync(root, cancellationToken).ConfigureAwait(false),
                    _ => throw Failed("The credential file is of a type that is not supported."),
                };
            return (token, token.Expiration);
        }

        // Keys and tokens in a credential file are only sent to Google or to this machine.
        private static Uri Google(string url) =>
            Uri.TryCreate(url, UriKind.Absolute, out Uri? uri)
            && ((uri.Scheme == Uri.UriSchemeHttps && (uri.Host == "googleapis.com" || uri.Host.EndsWith(".googleapis.com", StringComparison.Ordinal)))
                || (uri.IsLoopback && (uri.Scheme == Uri.UriSchemeHttp || uri.Scheme == Uri.UriSchemeHttps)))
                ? uri
                : throw Failed("A token address in the credential file is not a Google https address.");

        // RFC 7523: a JWT signed with the account's key is exchanged for an access token.
        private async ValueTask<GoogleAccessToken> ServiceAccountAsync(JsonElement root, CancellationToken cancellationToken)
        {
            GoogleSigner signer = Signer(root);
            string audience = root.Text("token_uri") ?? "https://oauth2.googleapis.com/token";
            Uri uri = Google(audience);
            return await FormAsync(
                "Google token",
                uri,
                () =>
                {
                    long now = _settings.TimeProvider.GetUtcNow().ToUnixTimeSeconds();
                    byte[] header = CloudJson.Write(w =>
                    {
                        w.WriteStartObject();
                        w.WriteString("alg", "RS256");
                        w.WriteString("typ", "JWT");
                        if (signer.KeyId is { } id)
                        {
                            w.WriteString("kid", id);
                        }

                        w.WriteEndObject();
                    });
                    byte[] claims = CloudJson.Write(w =>
                    {
                        w.WriteStartObject();
                        w.WriteString("iss", signer.ClientEmail);
                        w.WriteString("scope", StorageScope);
                        w.WriteString("aud", audience);
                        w.WriteNumber("iat", now);
                        w.WriteNumber("exp", now + 3600);
                        w.WriteEndObject();
                    });
                    string signed = Base64Url.EncodeToString(header) + "." + Base64Url.EncodeToString(claims);
                    return new(
                    [
                        new("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"),
                        new("assertion", signed + "." + Base64Url.EncodeToString(signer.Sign(Encoding.ASCII.GetBytes(signed)))),
                    ]);
                },
                cancellationToken).ConfigureAwait(false);
        }

        private async ValueTask<GoogleAccessToken> UserAsync(JsonElement root, CancellationToken cancellationToken)
        {
            List<KeyValuePair<string, string>> form =
            [
                new("grant_type", "refresh_token"),
                new("client_id", Required(root, "client_id")),
                new("client_secret", Required(root, "client_secret")),
                new("refresh_token", Required(root, "refresh_token")),
            ];
            Uri uri = Google(root.Text("token_uri") ?? "https://oauth2.googleapis.com/token");
            return await FormAsync("Google token", uri, () => form, cancellationToken).ConfigureAwait(false);
        }

        // Workload identity federation: the subject token is exchanged at the Security Token Service (RFC 8693), and the result
        // for a service account's token when the file asks for impersonation.
        private async ValueTask<GoogleAccessToken> ExternalAsync(JsonElement root, CancellationToken cancellationToken)
        {
            Uri exchange = Google(Required(root, "token_url"));
            string? impersonation = root.Text("service_account_impersonation_url");
            Uri? impersonate = impersonation is null ? null : Google(impersonation);
            string subject = await SubjectTokenAsync(root, cancellationToken).ConfigureAwait(false);
            List<KeyValuePair<string, string>> form =
            [
                new("grant_type", "urn:ietf:params:oauth:grant-type:token-exchange"),
                new("audience", Required(root, "audience")),
                new("scope", impersonate is null ? StorageScope : CloudScope),
                new("requested_token_type", "urn:ietf:params:oauth:token-type:access_token"),
                new("subject_token_type", Required(root, "subject_token_type")),
                new("subject_token", subject),
            ];
            GoogleAccessToken federated = await FormAsync("Google token exchange", exchange, () => form, cancellationToken).ConfigureAwait(false);
            if (impersonate is null)
            {
                return federated;
            }

            return await _proxied.SendAsync<GoogleAccessToken>(
                "Service account impersonation",
                RetryMode.Idempotent,
                _ =>
                {
                    var request = new HttpRequestMessage(HttpMethod.Post, impersonate)
                    {
                        Content = new ByteArrayContent(CloudJson.Write(w =>
                        {
                            w.WriteStartObject();
                            w.WriteStartArray("scope");
                            w.WriteStringValue(StorageScope);
                            w.WriteEndArray();
                            w.WriteEndObject();
                        })),
                    };
                    request.Content.Headers.TryAddWithoutValidation("Content-Type", "application/json");
                    request.Headers.TryAddWithoutValidation("Authorization", "Bearer " + federated.Value);
                    return new(request);
                },
                async (response, _, token) =>
                {
                    JsonElement? reply = CloudJson.Parse(await CloudHttp.ReadBodyAsync(response.Content, MaxBytes, token).ConfigureAwait(false));
                    if (!response.IsSuccessStatusCode)
                    {
                        return Refused("Service account impersonation", response, reply);
                    }

                    DateTimeOffset? expires = DateTimeOffset.TryParse(
                        reply?.Text("expireTime"), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out DateTimeOffset time) ? time : null;
                    return CloudReply.Ok(Token(reply?.Text("accessToken"), expires));
                },
                cancellationToken).ConfigureAwait(false);
        }

        private async ValueTask<string> SubjectTokenAsync(JsonElement root, CancellationToken cancellationToken)
        {
            JsonElement source = root.Child("credential_source") ?? throw Failed("The credential file has no credential_source.");
            string? file = source.Text("file");
            string? url = source.Text("url");
            if (source.Child("environment_id") is not null || source.Child("executable") is not null || (file is null) == (url is null))
            {
                throw Failed("The credential source is not supported; only a file or a URL is.");
            }

            string content;
            if (file is not null)
            {
                content = await ReadSmallFileAsync(file, cancellationToken).ConfigureAwait(false);
            }
            else
            {
                // The token source of another platform, often its metadata service, reached over plain http only nearby.
                if (!Uri.TryCreate(url, UriKind.Absolute, out Uri? uri)
                    || !(uri.Scheme == Uri.UriSchemeHttps
                        || (uri.Scheme == Uri.UriSchemeHttp && (uri.IsLoopback || uri.Host is "169.254.169.254" or "metadata.google.internal"))))
                {
                    throw Failed("The subject token URL must be https, or http to this machine or a metadata service.");
                }

                content = await _direct.SendAsync<string>(
                    "Subject token",
                    RetryMode.Idempotent,
                    _ =>
                    {
                        var request = new HttpRequestMessage(HttpMethod.Get, uri);
                        if (source.Child("headers") is { ValueKind: JsonValueKind.Object } headers)
                        {
                            foreach (JsonProperty header in headers.EnumerateObject())
                            {
                                if (header.Value.ValueKind != JsonValueKind.String
                                    || !request.Headers.TryAddWithoutValidation(header.Name, header.Value.GetString()))
                                {
                                    throw Failed("A header of the credential source is malformed.");
                                }
                            }
                        }

                        return new(request);
                    },
                    async (response, _, token) =>
                    {
                        byte[] body = await CloudHttp.ReadBodyAsync(response.Content, MaxBytes, token).ConfigureAwait(false);
                        return response.IsSuccessStatusCode
                            ? CloudReply.Ok(Encoding.UTF8.GetString(body))
                            : Refused("Subject token", response, null);
                    },
                    cancellationToken).ConfigureAwait(false);
            }

            if (source.Child("format") is { } format && format.Text("type") == "json")
            {
                content = CloudJson.Parse(Encoding.UTF8.GetBytes(content))?.Text(Required(format, "subject_token_field_name")) ?? "";
            }

            content = content.Trim();
            return content.Length > 0 ? content : throw Failed("The subject token is empty.");
        }

        private async ValueTask<GoogleAccessToken> MetadataAsync(CancellationToken cancellationToken)
        {
            string host = Variable("GCE_METADATA_HOST") ?? "metadata.google.internal";
            string url = $"http://{host}/computeMetadata/v1/instance/service-accounts/default/token?scopes={Uri.EscapeDataString(StorageScope)}";
            if (!Uri.TryCreate(url, UriKind.Absolute, out Uri? uri))
            {
                throw Failed("GCE_METADATA_HOST is not a host.");
            }

            DateTimeOffset asked = _settings.TimeProvider.GetUtcNow();
            try
            {
                return await _direct.SendAsync<GoogleAccessToken>(
                    "Metadata token",
                    RetryMode.Idempotent,
                    _ =>
                    {
                        var request = new HttpRequestMessage(HttpMethod.Get, uri);
                        request.Headers.Add("Metadata-Flavor", "Google");
                        return new(request);
                    },
                    async (response, _, token) =>
                    {
                        JsonElement? reply = CloudJson.Parse(await CloudHttp.ReadBodyAsync(response.Content, MaxBytes, token).ConfigureAwait(false));
                        if (!response.IsSuccessStatusCode)
                        {
                            return Refused("Metadata token", response, reply);
                        }

                        // Something else answering on that name is not the metadata server.
                        return response.Headers.TryGetValues("Metadata-Flavor", out IEnumerable<string>? flavor) && flavor.Contains("Google")
                            ? CloudReply.Ok(Token(reply?.Text("access_token"), Lifetime(asked, reply)))
                            : new CloudFailure(Failed("The metadata reply did not come from a metadata server."), Transient: false);
                    },
                    cancellationToken).ConfigureAwait(false);
            }
            catch (RemoteStorageException e)
            {
                throw new RemoteStorageException("No Google credentials are configured, or the metadata server did not give a token.", e)
                {
                    ErrorCode = e.ErrorCode ?? "NoCredentials",
                };
            }
        }

        private async ValueTask<GoogleAccessToken> FormAsync(
            string operation,
            Uri uri,
            Func<List<KeyValuePair<string, string>>> form,
            CancellationToken cancellationToken)
        {
            DateTimeOffset asked = _settings.TimeProvider.GetUtcNow();
            return await _proxied.SendAsync<GoogleAccessToken>(
                operation,
                RetryMode.Idempotent,
                _ => new(new HttpRequestMessage(HttpMethod.Post, uri) { Content = new FormUrlEncodedContent(form()) }),
                async (response, _, token) =>
                {
                    JsonElement? reply = CloudJson.Parse(await CloudHttp.ReadBodyAsync(response.Content, MaxBytes, token).ConfigureAwait(false));
                    return response.IsSuccessStatusCode
                        ? CloudReply.Ok(Token(reply?.Text("access_token"), Lifetime(asked, reply)))
                        : Refused(operation, response, reply);
                },
                cancellationToken).ConfigureAwait(false);
        }

        private static DateTimeOffset? Lifetime(DateTimeOffset asked, JsonElement? reply) =>
            reply?.Integer("expires_in") is { } seconds && seconds < 1_000_000_000 ? asked.AddSeconds(seconds) : null;

        private static GoogleAccessToken Token(string? value, DateTimeOffset? expires)
        {
            try
            {
                return new GoogleAccessToken(value ?? "", expires);
            }
            catch (ArgumentException)
            {
                throw Failed("The token reply was incomplete.");
            }
        }

        private static CloudFailure Refused(string operation, HttpResponseMessage response, JsonElement? reply)
        {
            string? code = GcsErrors.SafeCode(reply?.Text("error") ?? reply?.Child("error")?.Text("status"));
            return new CloudFailure(
                new RemoteStorageException($"{operation} was refused (HTTP {(int)response.StatusCode}{(code is null ? "" : ", " + code)}).")
                {
                    ErrorCode = code ?? "NoCredentials",
                },
                CloudHttp.IsTransient(response.StatusCode));
        }

        private static async ValueTask<string> ReadSmallFileAsync(string path, CancellationToken cancellationToken)
        {
            try
            {
                var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
                await using (file.ConfigureAwait(false))
                {
                    if (file.Length > MaxBytes)
                    {
                        throw Failed("A credential or token file is too large.");
                    }

                    using var reader = new StreamReader(file);
                    return await reader.ReadToEndAsync(cancellationToken).ConfigureAwait(false);
                }
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                throw Failed("A credential or token file could not be read.");
            }
        }
    }
}
