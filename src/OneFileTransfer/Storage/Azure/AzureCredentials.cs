using System.Globalization;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.Json;

namespace RecursiveAI.OneFileTransfer.Stores;

/// <summary>
/// What authorizes requests to Azure Blob Storage: an account key, a shared access signature or a Microsoft Entra access token.
/// Its text form never includes the secret.
/// </summary>
public sealed class AzureCredential
{
    private AzureCredential()
    {
    }

    /// <summary>The account of a shared key; null otherwise.</summary>
    public string? AccountName { get; private init; }

    /// <summary>When a token stops being valid, if known.</summary>
    public DateTimeOffset? Expiration { get; private init; }

    internal byte[]? Key { get; private init; }

    internal string? SasToken { get; private init; }

    internal string? BearerToken { get; private init; }

    /// <summary>An account name and one of its base64 access keys (Shared Key).</summary>
    /// <exception cref="ArgumentException">The name or key is malformed.</exception>
    public static AzureCredential SharedKey(string accountName, string accountKey)
    {
        ArgumentException.ThrowIfNullOrEmpty(accountName);
        ArgumentException.ThrowIfNullOrEmpty(accountKey);
        if (!accountName.All(char.IsAsciiLetterOrDigit))
        {
            throw new ArgumentException("The account name is not valid.", nameof(accountName));
        }

        try
        {
            return new AzureCredential { AccountName = accountName, Key = Convert.FromBase64String(accountKey) };
        }
        catch (FormatException)
        {
            throw new ArgumentException("The account key is not base64.", nameof(accountKey));
        }
    }

    /// <summary>A shared access signature, as the query string it is handed out as, with or without the leading <c>?</c>.</summary>
    /// <exception cref="ArgumentException">It is not a query string with a signature.</exception>
    public static AzureCredential Sas(string token)
    {
        ArgumentException.ThrowIfNullOrEmpty(token);
        string query = token.TrimStart('?');
        if (query.AsSpan().IndexOfAnyExceptInRange('!', '~') >= 0 || query.Contains('#', StringComparison.Ordinal)
            || !query.Split('&').Any(static p => p.StartsWith("sig=", StringComparison.Ordinal)))
        {
            throw new ArgumentException("The shared access signature is not valid.", nameof(token));
        }

        return new AzureCredential { SasToken = query };
    }

    /// <summary>A Microsoft Entra access token for Azure Storage.</summary>
    /// <exception cref="ArgumentException">The token cannot be sent in a header.</exception>
    public static AzureCredential Token(string accessToken, DateTimeOffset? expiration = null)
    {
        ArgumentException.ThrowIfNullOrEmpty(accessToken);
        return accessToken.AsSpan().IndexOfAnyExceptInRange('!', '~') < 0
            ? new AzureCredential { BearerToken = accessToken, Expiration = expiration }
            : throw new ArgumentException("The access token is not valid.", nameof(accessToken));
    }

    /// <inheritdoc/>
    public override string ToString() => nameof(AzureCredential);
}

/// <summary>Supplies the credential for each request. Called often, so implementations cache.</summary>
public interface IAzureCredentialProvider
{
    /// <summary>The current credential.</summary>
    /// <exception cref="RemoteStorageException">No credential can be had.</exception>
    ValueTask<AzureCredential> GetCredentialAsync(CancellationToken cancellationToken = default);

    /// <summary>Drops a cached credential after the service refused it.</summary>
    void Invalidate()
    {
    }
}

/// <summary>Where the credential chain looks. The defaults are the process's own environment.</summary>
public sealed record AzureCredentialChainSettings
{
    /// <summary>Reads an environment variable; the process environment by default.</summary>
    public Func<string, string?> EnvironmentVariables { get; init; } = Environment.GetEnvironmentVariable;

    /// <summary>
    /// Sends the requests to the identity endpoints, for tests. By default they use no proxy, except the Entra token endpoint.
    /// </summary>
    public HttpMessageHandler? HttpHandler { get; init; }

    /// <summary>The clock for expiry.</summary>
    public TimeProvider TimeProvider { get; init; } = TimeProvider.System;

    /// <summary>How long before expiry a token is replaced; 5 minutes.</summary>
    public TimeSpan RefreshBefore { get; init; } = TimeSpan.FromMinutes(5);
}

/// <summary>The places Azure Storage credentials come from.</summary>
public static class AzureCredentialProviders
{
    private const string Resource = "https://storage.azure.com";

    /// <summary>A fixed credential.</summary>
    public static IAzureCredentialProvider Static(AzureCredential credential)
    {
        ArgumentNullException.ThrowIfNull(credential);
        return new Fixed(credential);
    }

    /// <summary>
    /// The chain, first source that is configured: <c>AZURE_STORAGE_KEY</c> (with <c>AZURE_STORAGE_ACCOUNT</c>);
    /// <c>AZURE_STORAGE_SAS_TOKEN</c>; workload identity federation (<c>AZURE_FEDERATED_TOKEN_FILE</c>); a client secret
    /// (<c>AZURE_CLIENT_SECRET</c>); a managed identity (the endpoint in <c>IDENTITY_ENDPOINT</c>, else the instance metadata
    /// service; <c>AZURE_CLIENT_ID</c> picks a user-assigned one). Both service principal sources need <c>AZURE_TENANT_ID</c>
    /// and <c>AZURE_CLIENT_ID</c>. A source that is configured but incomplete or refused is an error; the chain does not fall
    /// through to another identity. A connection string carries an address as well as a credential, so the client reads it, not
    /// this chain.
    /// </summary>
    public static IAzureCredentialProvider Default(AzureCredentialChainSettings? settings = null) => new Chain(settings ?? new AzureCredentialChainSettings());

    private sealed class Fixed(AzureCredential credential) : IAzureCredentialProvider
    {
        public ValueTask<AzureCredential> GetCredentialAsync(CancellationToken cancellationToken = default) => new(credential);
    }

    private sealed class Chain : IAzureCredentialProvider
    {
        private const int MaxReplyBytes = 64 * 1024;

        private readonly AzureCredentialChainSettings _settings;
        private readonly CredentialCache<AzureCredential> _cache;
        private readonly CloudHttp _direct;
        private readonly CloudHttp _proxied;

        public Chain(AzureCredentialChainSettings settings)
        {
            _settings = settings;
            var retry = new CloudRetrySettings { MaxAttempts = 3, AttemptTimeout = TimeSpan.FromSeconds(5) };
            _direct = new CloudHttp(settings.HttpHandler ?? CloudHttp.Handler(useProxy: false), retry, settings.TimeProvider);
            _proxied = new CloudHttp(settings.HttpHandler, retry with { AttemptTimeout = TimeSpan.FromSeconds(30) }, settings.TimeProvider);
            _cache = new CredentialCache<AzureCredential>(ResolveAsync, settings.TimeProvider, settings.RefreshBefore);
        }

        public ValueTask<AzureCredential> GetCredentialAsync(CancellationToken cancellationToken = default) => _cache.GetAsync(cancellationToken);

        public void Invalidate() => _cache.Invalidate();

        private string? Variable(string name) => _settings.EnvironmentVariables(name) is { Length: > 0 } value ? value : null;

        private static RemoteStorageException Failed(string message) => new(message) { ErrorCode = "NoCredentials" };

        private async ValueTask<(AzureCredential, DateTimeOffset?)> ResolveAsync(CancellationToken cancellationToken)
        {
            AzureCredential credential = await FindAsync(cancellationToken).ConfigureAwait(false);
            return (credential, credential.Expiration);
        }

        private async ValueTask<AzureCredential> FindAsync(CancellationToken cancellationToken)
        {
            try
            {
                if (Variable("AZURE_STORAGE_KEY") is { } key)
                {
                    return AzureCredential.SharedKey(
                        Variable("AZURE_STORAGE_ACCOUNT") ?? throw Failed("AZURE_STORAGE_KEY is set without AZURE_STORAGE_ACCOUNT."), key);
                }

                if (Variable("AZURE_STORAGE_SAS_TOKEN") is { } sas)
                {
                    return AzureCredential.Sas(sas);
                }
            }
            catch (ArgumentException)
            {
                throw Failed("The configured storage credential is malformed.");
            }

            string? tokenFile = Variable("AZURE_FEDERATED_TOKEN_FILE");
            string? secret = Variable("AZURE_CLIENT_SECRET");
            if (tokenFile is not null || secret is not null)
            {
                string? tenant = Variable("AZURE_TENANT_ID");
                string? client = Variable("AZURE_CLIENT_ID");
                return tenant is not null && client is not null
                    ? await ClientCredentialsAsync(tenant, client, tokenFile, secret, cancellationToken).ConfigureAwait(false)
                    : throw Failed("A service principal needs AZURE_TENANT_ID and AZURE_CLIENT_ID.");
            }

            return await ManagedIdentityAsync(cancellationToken).ConfigureAwait(false);
        }

        // The OAuth 2.0 client credentials grant, with the federated token as the client assertion when there is one.
        private async ValueTask<AzureCredential> ClientCredentialsAsync(
            string tenant,
            string client,
            string? tokenFile,
            string? secret,
            CancellationToken cancellationToken)
        {
            if (!tenant.All(static c => char.IsAsciiLetterOrDigit(c) || c is '-' or '.') || tenant.All(static c => c == '.'))
            {
                throw Failed("AZURE_TENANT_ID is not a tenant.");
            }

            string authority = Variable("AZURE_AUTHORITY_HOST") ?? "https://login.microsoftonline.com/";
            if (!Uri.TryCreate($"{authority.TrimEnd('/')}/{tenant}/oauth2/v2.0/token", UriKind.Absolute, out Uri? uri)
                || !(uri.Scheme == Uri.UriSchemeHttps || (uri.Scheme == Uri.UriSchemeHttp && uri.IsLoopback)))
            {
                throw Failed("AZURE_AUTHORITY_HOST must be an https URL.");
            }

            return await TokenAsync(
                _proxied,
                "Entra token",
                async token =>
                {
                    List<KeyValuePair<string, string>> form =
                    [
                        new("client_id", client),
                        new("scope", Resource + "/.default"),
                        new("grant_type", "client_credentials"),
                    ];
                    if (tokenFile is not null)
                    {
                        form.Add(new("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"));
                        form.Add(new("client_assertion", (await ReadSmallFileAsync(tokenFile, token).ConfigureAwait(false)).Trim()));
                    }
                    else
                    {
                        form.Add(new("client_secret", secret!));
                    }

                    return new HttpRequestMessage(HttpMethod.Post, uri) { Content = new FormUrlEncodedContent(form) };
                },
                cancellationToken).ConfigureAwait(false);
        }

        private async ValueTask<AzureCredential> ManagedIdentityAsync(CancellationToken cancellationToken)
        {
            string? endpoint = Variable("IDENTITY_ENDPOINT");
            string? header = Variable("IDENTITY_HEADER");
            if ((endpoint is null) != (header is null))
            {
                throw Failed("IDENTITY_ENDPOINT and IDENTITY_HEADER are needed together.");
            }

            string query = $"resource={Uri.EscapeDataString(Resource + "/")}";
            if (Variable("AZURE_CLIENT_ID") is { } client)
            {
                query += "&client_id=" + Uri.EscapeDataString(client);
            }

            // App Service and Container Apps give their own endpoint; elsewhere it is the instance metadata service.
            string url = endpoint is null
                ? "http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&" + query
                : $"{endpoint}?api-version=2019-08-01&{query}";
            if (!Uri.TryCreate(url, UriKind.Absolute, out Uri? uri) || !IsLocal(uri))
            {
                throw Failed("The managed identity endpoint must be https, or http on this machine or its private network.");
            }

            return await TokenAsync(
                _direct,
                "Managed identity token",
                _ =>
                {
                    var request = new HttpRequestMessage(HttpMethod.Get, uri);
                    if (header is null)
                    {
                        request.Headers.Add("Metadata", "true");
                    }
                    else if (!request.Headers.TryAddWithoutValidation("X-IDENTITY-HEADER", header))
                    {
                        throw Failed("IDENTITY_HEADER is malformed.");
                    }

                    return new ValueTask<HttpRequestMessage>(request);
                },
                cancellationToken,
                instanceMetadata: header is null).ConfigureAwait(false);
        }

        // Plain http only to this machine or an address that cannot be routed beyond it and its network.
        private static bool IsLocal(Uri uri)
        {
            if (uri.Scheme == Uri.UriSchemeHttps)
            {
                return true;
            }

            if (uri.Scheme != Uri.UriSchemeHttp)
            {
                return false;
            }

            if (uri.IsLoopback)
            {
                return true;
            }

            if (!System.Net.IPAddress.TryParse(uri.Host, out System.Net.IPAddress? address))
            {
                return false;
            }

            byte[] bytes = address.GetAddressBytes();
            return bytes.Length == 4 && (bytes[0] is 10 or 127
                || (bytes[0] == 169 && bytes[1] == 254)
                || (bytes[0] == 172 && bytes[1] is >= 16 and < 32)
                || (bytes[0] == 192 && bytes[1] == 168));
        }

        private async ValueTask<AzureCredential> TokenAsync(
            CloudHttp http,
            string operation,
            Func<CancellationToken, ValueTask<HttpRequestMessage>> create,
            CancellationToken cancellationToken,
            bool instanceMetadata = false)
        {
            DateTimeOffset asked = _settings.TimeProvider.GetUtcNow();
            return await http.SendAsync<AzureCredential>(
                operation,
                RetryMode.Idempotent,
                create,
                async (response, _, token) =>
                {
                    byte[] body = await CloudHttp.ReadBodyAsync(response.Content, MaxReplyBytes, token).ConfigureAwait(false);
                    JsonElement? root = CloudJson.Parse(body);
                    if (!response.IsSuccessStatusCode)
                    {
                        string? code = AzureBlobErrors.SafeCode(root?.Text("error"));
                        return new CloudFailure(
                            new RemoteStorageException($"{operation} was refused (HTTP {(int)response.StatusCode}{(code is null ? "" : ", " + code)}).")
                            {
                                ErrorCode = code ?? "NoCredentials",
                            },
                            // The instance metadata service answers 404 or 410 while it is being updated.
                            CloudHttp.IsTransient(response.StatusCode)
                                || (instanceMetadata && response.StatusCode is HttpStatusCode.NotFound or HttpStatusCode.Gone));
                    }

                    // Entra gives a lifetime in seconds, the metadata endpoints also the time it ends.
                    DateTimeOffset? expires = root?.Integer("expires_on") is { } on && on < 253402300800
                        ? DateTimeOffset.FromUnixTimeSeconds(on)
                        : root?.Integer("expires_in") is { } lifetime && lifetime < 1_000_000_000 ? asked.AddSeconds(lifetime) : null;
                    try
                    {
                        return CloudReply.Ok(AzureCredential.Token(root?.Text("access_token") ?? "", expires));
                    }
                    catch (ArgumentException)
                    {
                        throw Failed($"The {operation} reply was incomplete.");
                    }
                },
                cancellationToken).ConfigureAwait(false);
        }

        private static async ValueTask<string> ReadSmallFileAsync(string path, CancellationToken cancellationToken)
        {
            try
            {
                var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
                await using (file.ConfigureAwait(false))
                {
                    if (file.Length > MaxReplyBytes)
                    {
                        throw Failed("The token file is too large.");
                    }

                    using var reader = new StreamReader(file);
                    return await reader.ReadToEndAsync(cancellationToken).ConfigureAwait(false);
                }
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                throw Failed("The token file could not be read.");
            }
        }
    }
}
