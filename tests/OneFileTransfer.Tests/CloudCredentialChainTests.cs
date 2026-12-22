using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Stores;

namespace OneFileTransfer.Tests;

// Every source is a scratch directory, a dictionary of variables and a fake handler: the real environment, home directory,
// metadata and token services are never consulted.
public sealed class AzureCredentialChainTests : IDisposable
{
    private readonly string _directory = Directory.CreateTempSubdirectory("azure-").FullName;
    private readonly Dictionary<string, string> _variables = [];
    private readonly ManualTime _time = new();
    private FakeHandler _handler = new((_, _) => throw new InvalidOperationException("no request expected"));

    public void Dispose() => Directory.Delete(_directory, recursive: true);

    private IAzureCredentialProvider Chain() => AzureCredentialProviders.Default(new AzureCredentialChainSettings
    {
        EnvironmentVariables = name => _variables.GetValueOrDefault(name),
        HttpHandler = _handler,
        TimeProvider = _time,
    });

    private static HttpResponseMessage TokenReply(string token) =>
        FakeHandler.Reply(HttpStatusCode.OK, $$"""{"access_token":"{{token}}","expires_in":3600}""");

    private string TokenFile()
    {
        string path = Path.Combine(_directory, "token");
        File.WriteAllText(path, "federated-token\n");
        return path;
    }

    [Fact]
    public async Task StorageKeysAndSignaturesInTheEnvironmentComeFirst()
    {
        _variables["AZURE_STORAGE_ACCOUNT"] = "acc";
        _variables["AZURE_STORAGE_KEY"] = "a2V5";
        _variables["AZURE_STORAGE_SAS_TOKEN"] = "sv=1&sig=a";
        _variables["AZURE_CLIENT_SECRET"] = "s";
        Assert.Equal("acc", (await Chain().GetCredentialAsync()).AccountName);

        _variables.Remove("AZURE_STORAGE_KEY");
        Assert.Equal("sv=1&sig=a", (await Chain().GetCredentialAsync()).SasToken);
        Assert.Empty(_handler.Requests);
    }

    [Fact]
    public async Task AFederatedTokenIsSentAsTheClientAssertion()
    {
        _variables["AZURE_FEDERATED_TOKEN_FILE"] = TokenFile();
        _variables["AZURE_TENANT_ID"] = "test-tenant";
        _variables["AZURE_CLIENT_ID"] = "test-client";
        _variables["AZURE_AUTHORITY_HOST"] = "https://login.example/";
        _handler = new FakeHandler((_, n) => TokenReply("token-" + n));
        IAzureCredentialProvider chain = Chain();

        Assert.Equal("token-1", (await chain.GetCredentialAsync()).BearerToken);
        Assert.Equal("token-1", (await chain.GetCredentialAsync()).BearerToken);
        _time.Now += TimeSpan.FromMinutes(56);
        Assert.Equal("token-2", (await chain.GetCredentialAsync()).BearerToken);

        FakeHandler.Seen request = _handler.Requests[0];
        Assert.Equal("https://login.example/test-tenant/oauth2/v2.0/token", request.Uri.AbsoluteUri);
        Assert.Equal(
            "client_id=test-client&scope=https%3A%2F%2Fstorage.azure.com%2F.default&grant_type=client_credentials"
            + "&client_assertion_type=urn%3Aietf%3Aparams%3Aoauth%3Aclient-assertion-type%3Ajwt-bearer&client_assertion=federated-token",
            request.Body);
    }

    [Fact]
    public async Task AClientSecretGoesInTheBodyAndARefusalIsNotPassedOver()
    {
        _variables["AZURE_CLIENT_SECRET"] = "test-client-secret";
        _variables["AZURE_TENANT_ID"] = "test-tenant";
        _variables["AZURE_CLIENT_ID"] = "test-client";
        _handler = new FakeHandler((_, _) => FakeHandler.Reply(HttpStatusCode.Unauthorized, """{"error":"invalid_client","error_description":"secret-echo"}"""));

        var error = await Assert.ThrowsAsync<RemoteStorageException>(async () => await Chain().GetCredentialAsync());

        Assert.Equal("invalid_client", error.ErrorCode);
        Assert.DoesNotContain("secret-echo", error.ToString());
        Assert.DoesNotContain("test-client-secret", error.ToString());
        FakeHandler.Seen request = Assert.Single(_handler.Requests);
        Assert.Equal("login.microsoftonline.com", request.Uri.Host);
        Assert.Contains("client_secret=test-client-secret", request.Body);
    }

    [Theory]
    [InlineData("AZURE_STORAGE_KEY", "a2V5")]
    [InlineData("AZURE_STORAGE_SAS_TOKEN", "not a signature")]
    [InlineData("AZURE_CLIENT_SECRET", "s")]
    [InlineData("AZURE_FEDERATED_TOKEN_FILE", "/nonexistent")]
    [InlineData("IDENTITY_ENDPOINT", "http://127.0.0.1:1/msi")]
    public async Task AHalfConfiguredSourceIsAnErrorAndNothingElseIsTried(string name, string value)
    {
        _variables[name] = value;

        await Assert.ThrowsAsync<RemoteStorageException>(async () => await Chain().GetCredentialAsync());

        Assert.Empty(_handler.Requests);
    }

    [Theory]
    [InlineData("AZURE_AUTHORITY_HOST", "http://login.example/")]
    [InlineData("AZURE_TENANT_ID", "../x")]
    public async Task ASecretIsNotSentToAnUnsafeAuthority(string name, string value)
    {
        _variables["AZURE_CLIENT_SECRET"] = "s";
        _variables["AZURE_TENANT_ID"] = "t";
        _variables["AZURE_CLIENT_ID"] = "c";
        _variables[name] = value;

        await Assert.ThrowsAsync<RemoteStorageException>(async () => await Chain().GetCredentialAsync());

        Assert.Empty(_handler.Requests);
    }

    [Fact]
    public async Task ManagedIdentityAsksTheMetadataServiceOrTheGivenEndpoint()
    {
        _handler = new FakeHandler((_, _) => TokenReply("managed"));
        _variables["AZURE_CLIENT_ID"] = "assigned";
        Assert.Equal("managed", (await Chain().GetCredentialAsync()).BearerToken);

        _variables["IDENTITY_ENDPOINT"] = "http://127.0.0.1:41234/msi/token";
        _variables["IDENTITY_HEADER"] = "test-header";
        await Chain().GetCredentialAsync();

        Assert.Equal(
            "http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https%3A%2F%2Fstorage.azure.com%2F&client_id=assigned",
            _handler.Requests[0].Uri.AbsoluteUri);
        Assert.Equal("true", _handler.Requests[0].Headers["Metadata"]);
        Assert.Contains("api-version=2019-08-01", _handler.Requests[1].Uri.Query);
        Assert.Equal("test-header", _handler.Requests[1].Headers["X-IDENTITY-HEADER"]);

        _variables["IDENTITY_ENDPOINT"] = "http://identity.example/token";
        await Assert.ThrowsAsync<RemoteStorageException>(async () => await Chain().GetCredentialAsync());
        Assert.Equal(2, _handler.Requests.Count);
    }
}

public sealed class GoogleCredentialChainTests : IDisposable
{
    private readonly string _home = Directory.CreateTempSubdirectory("gcloud-").FullName;
    private readonly Dictionary<string, string> _variables = [];
    private readonly ManualTime _time = new();
    private FakeHandler _handler = new((_, _) => throw new InvalidOperationException("no request expected"));

    public void Dispose() => Directory.Delete(_home, recursive: true);

    private IGoogleCredentialProvider Chain() => GoogleCredentialProviders.Default(new GoogleCredentialChainSettings
    {
        EnvironmentVariables = name => _variables.GetValueOrDefault(name),
        HomeDirectory = _home,
        HttpHandler = _handler,
        TimeProvider = _time,
    });

    private string Write(string name, string content)
    {
        string path = Path.Combine(_home, name);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllText(path, content);
        return path;
    }

    private static HttpResponseMessage TokenReply(string token) =>
        FakeHandler.Reply(HttpStatusCode.OK, $$"""{"access_token":"{{token}}","expires_in":3600}""");

    private void WellKnown(string content) => Write(".config/gcloud/application_default_credentials.json", content);

    private static Dictionary<string, string> Form(string body) =>
        body.Split('&').Select(p => p.Split('=')).ToDictionary(p => p[0], p => Uri.UnescapeDataString(p[1]));

    [Fact]
    public async Task AServiceAccountKeySignsAJwtThatIsExchanged()
    {
        using var key = RSA.Create(2048);
        _variables["GOOGLE_APPLICATION_CREDENTIALS"] = Write("key.json", GoogleTestKey.ServiceAccount(key));
        WellKnown("""{"type":"authorized_user","client_id":"a","client_secret":"b","refresh_token":"c"}""");
        _handler = new FakeHandler((_, _) => TokenReply("from-jwt"));

        Assert.Equal("from-jwt", (await Chain().GetTokenAsync()).Value);

        FakeHandler.Seen request = Assert.Single(_handler.Requests);
        Assert.Equal("https://oauth2.googleapis.com/token", request.Uri.AbsoluteUri);
        Dictionary<string, string> form = Form(request.Body);
        Assert.Equal("urn:ietf:params:oauth:grant-type:jwt-bearer", form["grant_type"]);
        string[] jwt = form["assertion"].Split('.');
        static string Text(string part) => Encoding.UTF8.GetString(System.Buffers.Text.Base64Url.DecodeFromChars(part));
        Assert.Equal("""{"alg":"RS256","typ":"JWT","kid":"test-key-id"}""", Text(jwt[0]));
        long now = _time.Now.ToUnixTimeSeconds();
        Assert.Equal(
            "{\"iss\":\"test@test-project.iam.gserviceaccount.com\",\"scope\":\"https://www.googleapis.com/auth/devstorage.read_write\","
            + $"\"aud\":\"https://oauth2.googleapis.com/token\",\"iat\":{now},\"exp\":{now + 3600}}}",
            Text(jwt[1]));
        Assert.True(key.VerifyData(
            Encoding.ASCII.GetBytes(jwt[0] + "." + jwt[1]),
            System.Buffers.Text.Base64Url.DecodeFromChars(jwt[2]),
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1));
    }

    [Fact]
    public async Task TheUsersFileIsFoundInItsWellKnownPlaceAndARefusalIsTyped()
    {
        WellKnown("""{"type":"authorized_user","client_id":"a","client_secret":"test-client-secret","refresh_token":"test-refresh"}""");
        _handler = new FakeHandler((_, n) => n == 1
            ? TokenReply("from-refresh")
            : FakeHandler.Reply(HttpStatusCode.BadRequest, """{"error":"invalid_grant","error_description":"secret-echo"}"""));
        IGoogleCredentialProvider chain = Chain();

        Assert.Equal("from-refresh", (await chain.GetTokenAsync()).Value);
        Assert.Equal("refresh_token", Form(_handler.Requests[0].Body)["grant_type"]);
        _time.Now += TimeSpan.FromHours(2);
        var error = await Assert.ThrowsAsync<RemoteStorageException>(async () => await chain.GetTokenAsync());

        Assert.Equal("invalid_grant", error.ErrorCode);
        Assert.DoesNotContain("secret-echo", error.ToString());
        Assert.DoesNotContain("test-refresh", error.ToString());
        Assert.Equal(2, _handler.Requests.Count);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AWorkloadIdentityTokenIsExchangedAndMayImpersonate(bool fromUrl)
    {
        string source = fromUrl
            ? """{"url":"http://169.254.169.254/token","headers":{"Metadata":"True"},"format":{"type":"json","subject_token_field_name":"access_token"}}"""
            : $$"""{"file":"{{JsonEncodedText.Encode(Write("subject", "subject-token\n"))}}"}""";
        _variables["GOOGLE_APPLICATION_CREDENTIALS"] = Write("wif.json", $$"""
            {"type":"external_account","audience":"//iam.googleapis.com/test","subject_token_type":"urn:ietf:params:oauth:token-type:jwt",
             "token_url":"https://sts.googleapis.com/v1/token","credential_source":{{source}},
             "service_account_impersonation_url":"https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/x@y:generateAccessToken"}
            """);
        _handler = new FakeHandler((request, _) => request.RequestUri!.Host switch
        {
            "169.254.169.254" => FakeHandler.Reply(HttpStatusCode.OK, """{"access_token":"subject-token"}"""),
            "sts.googleapis.com" => TokenReply("federated"),
            _ => FakeHandler.Reply(HttpStatusCode.OK, """{"accessToken":"impersonated","expireTime":"2030-01-01T01:00:00Z"}"""),
        });

        GoogleAccessToken token = await Chain().GetTokenAsync();

        Assert.Equal("impersonated", token.Value);
        Assert.Equal(_time.Now.AddHours(1), token.Expiration);
        if (fromUrl)
        {
            Assert.Equal("True", _handler.Requests[0].Headers["Metadata"]);
        }

        Dictionary<string, string> form = Form(_handler.Requests[^2].Body);
        Assert.Equal("urn:ietf:params:oauth:grant-type:token-exchange", form["grant_type"]);
        Assert.Equal("subject-token", form["subject_token"]);
        Assert.Equal("https://www.googleapis.com/auth/cloud-platform", form["scope"]);
        Assert.Equal("Bearer federated", _handler.Requests[^1].Headers["Authorization"]);
        Assert.Null(await Chain().GetSignerAsync());
    }

    [Theory]
    [InlineData("""{"type":"external_account","audience":"a","subject_token_type":"t","token_url":"https://sts.example.com/token","credential_source":{"file":"f"}}""")]
    [InlineData("""{"type":"external_account","audience":"a","subject_token_type":"t","token_url":"https://sts.googleapis.com.example.com/token","credential_source":{"file":"f"}}""")]
    [InlineData("""{"type":"external_account","audience":"a","subject_token_type":"t","token_url":"https://sts.googleapis.com/v1/token","credential_source":{"file":"f"},"service_account_impersonation_url":"https://evil.example/x"}""")]
    [InlineData("""{"type":"external_account","audience":"a","subject_token_type":"t","token_url":"https://sts.googleapis.com/v1/token","credential_source":{"url":"http://example.com/t"}}""")]
    [InlineData("""{"type":"external_account","audience":"a","subject_token_type":"t","token_url":"https://sts.googleapis.com/v1/token","credential_source":{"executable":{"command":"/bin/false"}}}""")]
    [InlineData("""{"type":"external_account","audience":"a","subject_token_type":"t","token_url":"https://sts.googleapis.com/v1/token","credential_source":{"environment_id":"aws1","url":"http://169.254.169.254/x"}}""")]
    [InlineData("""{"type":"authorized_user","client_id":"a","client_secret":"b","refresh_token":"c","token_uri":"https://evil.example/token"}""")]
    [InlineData("""{"type":"impersonated_service_account"}""")]
    [InlineData("""{"type":"service_account","client_email":"e","private_key":"junk"}""")]
    [InlineData("not json")]
    public async Task ACredentialFileThatIsUnsafeOrUnsupportedSendsNothing(string content)
    {
        WellKnown(content);

        await Assert.ThrowsAsync<RemoteStorageException>(async () => await Chain().GetTokenAsync());

        Assert.Empty(_handler.Requests);
    }

    [Fact]
    public async Task ANamedFileThatIsMissingIsNotPassedOver()
    {
        _variables["GOOGLE_APPLICATION_CREDENTIALS"] = Path.Combine(_home, "missing.json");

        await Assert.ThrowsAsync<RemoteStorageException>(async () => await Chain().GetTokenAsync());

        Assert.Empty(_handler.Requests);
    }

    [Fact]
    public async Task TheMetadataServerIsAskedLastAndMustSayItIsOne()
    {
        _handler = new FakeHandler((_, _) => FakeHandler.Reply(
            HttpStatusCode.OK, """{"access_token":"from-metadata","expires_in":3599}""", ("Metadata-Flavor", "Google")));
        Assert.Equal("from-metadata", (await Chain().GetTokenAsync()).Value);
        Assert.Equal("metadata.google.internal", _handler.Requests[0].Uri.Host);
        Assert.Equal("Google", _handler.Requests[0].Headers["Metadata-Flavor"]);

        _variables["GCE_METADATA_HOST"] = "127.0.0.1:41235";
        await Chain().GetTokenAsync();
        Assert.Equal(41235, _handler.Requests[1].Uri.Port);

        _handler = new FakeHandler((_, _) => TokenReply("from-someone-else"));
        var error = await Assert.ThrowsAsync<RemoteStorageException>(async () => await Chain().GetTokenAsync());
        Assert.Equal("NoCredentials", error.ErrorCode);
    }
}
