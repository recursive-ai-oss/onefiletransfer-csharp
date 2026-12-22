using System.Net;
using System.Net.Http;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Stores;

namespace OneFileTransfer.Tests;

// Every source here is a scratch directory, a dictionary of variables and a fake handler: the real environment, home directory
// and metadata service are never consulted.
public sealed class AwsCredentialChainTests : IDisposable
{
    private readonly string _home = Directory.CreateTempSubdirectory("aws-home-").FullName;
    private readonly Dictionary<string, string> _variables = [];
    private readonly ManualTime _time = new();
    private FakeHandler _handler = new((_, _) => throw new InvalidOperationException("no request expected"));

    public void Dispose() => Directory.Delete(_home, recursive: true);

    private IAwsCredentialProvider Chain(string? profile = null) => AwsCredentialProviders.Default(new AwsCredentialChainSettings
    {
        EnvironmentVariables = name => _variables.GetValueOrDefault(name),
        HomeDirectory = _home,
        Profile = profile,
        HttpHandler = _handler,
        TimeProvider = _time,
    });

    private void Write(string name, string content)
    {
        Directory.CreateDirectory(Path.Combine(_home, ".aws"));
        File.WriteAllText(Path.Combine(_home, ".aws", name), content);
    }

    private static string Json(string id, DateTimeOffset expires) =>
        $"{{\"AccessKeyId\":\"{id}\",\"SecretAccessKey\":\"test-secret\",\"Token\":\"test-token\",\"Expiration\":\"{expires:yyyy-MM-ddTHH:mm:ssZ}\"}}";

    [Fact]
    public async Task EnvironmentKeysComeFirst()
    {
        _variables["AWS_ACCESS_KEY_ID"] = "from-env";
        _variables["AWS_SECRET_ACCESS_KEY"] = "test-secret";
        _variables["AWS_SESSION_TOKEN"] = "test-token";
        Write("credentials", "[default]\naws_access_key_id=from-file\naws_secret_access_key=s\n");

        AwsCredentials found = await Chain().GetCredentialsAsync();

        Assert.Equal(("from-env", "test-token"), (found.AccessKeyId, found.SessionToken));
        Assert.Equal("AwsCredentials", found.ToString());
    }

    [Fact]
    public async Task ProfilesAreReadFromBothFilesAndTheCredentialsFileWins()
    {
        Write("config", "[default]\naws_access_key_id = d\naws_secret_access_key = s\n[profile work]\n# comment\naws_access_key_id = from-config\naws_secret_access_key = config-secret\ns3 =\n  aws_access_key_id = nested\n");
        Write("credentials", "[work]\naws_access_key_id=from-credentials\naws_secret_access_key=s\n");

        Assert.Equal("from-credentials", (await Chain("work").GetCredentialsAsync()).AccessKeyId);
        Assert.Equal("d", (await Chain().GetCredentialsAsync()).AccessKeyId);
        _variables["AWS_PROFILE"] = "work";
        Assert.Equal("from-credentials", (await Chain().GetCredentialsAsync()).AccessKeyId);
        await Assert.ThrowsAsync<RemoteStorageException>(async () => await Chain("typo").GetCredentialsAsync());
    }

    [Fact]
    public async Task AnUnsupportedProfileDoesNotFallThroughToAnotherIdentity()
    {
        Write("config", "[default]\ncredential_process = /bin/false\n");

        var error = await Assert.ThrowsAsync<RemoteStorageException>(async () => await Chain().GetCredentialsAsync());

        Assert.Contains("credential_process", error.Message);
        Assert.Empty(_handler.Requests);
    }

    [Fact]
    public async Task AWebIdentityTokenIsExchangedInAFormBody()
    {
        string token = Path.Combine(_home, "token");
        File.WriteAllText(token, "web-token\n");
        _variables["AWS_WEB_IDENTITY_TOKEN_FILE"] = token;
        _variables["AWS_ROLE_ARN"] = "arn:aws:iam::123456789012:role/test";
        _variables["AWS_REGION"] = "eu-west-1";
        _handler = new FakeHandler((_, _) => FakeHandler.Reply(
            HttpStatusCode.OK,
            "<AssumeRoleWithWebIdentityResponse xmlns=\"https://sts.amazonaws.com/doc/2011-06-15/\"><AssumeRoleWithWebIdentityResult><Credentials>"
            + "<AccessKeyId>web</AccessKeyId><SecretAccessKey>test-secret</SecretAccessKey><SessionToken>test-token</SessionToken>"
            + "<Expiration>2030-01-01T01:00:00Z</Expiration></Credentials></AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>"));

        AwsCredentials found = await Chain().GetCredentialsAsync();

        Assert.Equal("web", found.AccessKeyId);
        FakeHandler.Seen request = Assert.Single(_handler.Requests);
        Assert.Equal("https://sts.eu-west-1.amazonaws.com/", request.Uri.AbsoluteUri);
        Assert.Contains("Action=AssumeRoleWithWebIdentity", request.Body);
        Assert.Contains("WebIdentityToken=web-token", request.Body);
    }

    [Fact]
    public async Task ARefusedWebIdentityReportsTheCodeAndNotTheToken()
    {
        string token = Path.Combine(_home, "token");
        File.WriteAllText(token, "web-token");
        Write("config", $"[default]\nweb_identity_token_file = {token}\nrole_arn = arn:aws:iam::123456789012:role/test\n");
        _handler = new FakeHandler((_, _) => FakeHandler.Reply(HttpStatusCode.BadRequest, "<ErrorResponse><Error><Code>InvalidIdentityToken</Code></Error></ErrorResponse>"));

        var error = await Assert.ThrowsAsync<RemoteStorageException>(async () => await Chain().GetCredentialsAsync());

        Assert.Equal("InvalidIdentityToken", error.ErrorCode);
        Assert.DoesNotContain("web-token", error.ToString());
    }

    [Fact]
    public async Task ContainerCredentialsUseTheAgentAddressAndTheToken()
    {
        _variables["AWS_CONTAINER_CREDENTIALS_RELATIVE_URI"] = "/v2/credentials/abc";
        _variables["AWS_CONTAINER_AUTHORIZATION_TOKEN"] = "Basic test";
        _handler = new FakeHandler((_, _) => FakeHandler.Reply(HttpStatusCode.OK, Json("container", _time.Now.AddHours(1))));

        Assert.Equal("container", (await Chain().GetCredentialsAsync()).AccessKeyId);
        Assert.Equal("http://169.254.170.2/v2/credentials/abc", _handler.Requests[0].Uri.AbsoluteUri);
        Assert.Equal("Basic test", _handler.Requests[0].Headers["Authorization"]);
    }

    [Theory]
    [InlineData("AWS_CONTAINER_CREDENTIALS_FULL_URI", "http://attacker.example/creds")]
    [InlineData("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "@attacker.example/creds")]
    public async Task TheContainerTokenIsNotSentElsewhereInTheClear(string name, string value)
    {
        _variables[name] = value;
        _variables["AWS_CONTAINER_AUTHORIZATION_TOKEN"] = "Basic test";

        await Assert.ThrowsAsync<RemoteStorageException>(async () => await Chain().GetCredentialsAsync());

        Assert.Empty(_handler.Requests);
    }

    [Fact]
    public async Task InstanceMetadataUsesASessionTokenAndRefreshesBeforeExpiry()
    {
        int issued = 0;
        bool failing = false;
        _handler = new FakeHandler((request, _) =>
        {
            if (failing)
            {
                return FakeHandler.Reply(HttpStatusCode.InternalServerError);
            }

            if (request.RequestUri!.AbsolutePath == "/latest/api/token")
            {
                return FakeHandler.Reply(HttpStatusCode.OK, "imds-token");
            }

            return request.RequestUri.AbsolutePath.EndsWith("/security-credentials/", StringComparison.Ordinal)
                ? FakeHandler.Reply(HttpStatusCode.OK, "test-role\n")
                : FakeHandler.Reply(HttpStatusCode.OK, Json($"instance-{++issued}", _time.Now.AddHours(1)));
        });
        IAwsCredentialProvider chain = Chain();

        Assert.Equal("instance-1", (await chain.GetCredentialsAsync()).AccessKeyId);
        Assert.Equal(("PUT", "http://169.254.169.254/latest/api/token"), (_handler.Requests[0].Method, _handler.Requests[0].Uri.AbsoluteUri));
        Assert.All(_handler.Requests.Skip(1), r => Assert.Equal("imds-token", r.Headers["X-aws-ec2-metadata-token"]));

        _time.Now += TimeSpan.FromMinutes(54);
        Assert.Equal("instance-1", (await chain.GetCredentialsAsync()).AccessKeyId);
        _time.Now += TimeSpan.FromMinutes(2);
        Assert.Equal("instance-2", (await chain.GetCredentialsAsync()).AccessKeyId);

        // A failed refresh keeps the credentials while they last, and no longer.
        failing = true;
        _time.Now += TimeSpan.FromMinutes(57);
        Assert.Equal("instance-2", (await chain.GetCredentialsAsync()).AccessKeyId);
        _time.Now += TimeSpan.FromMinutes(10);
        var error = await Assert.ThrowsAsync<RemoteStorageException>(async () => await chain.GetCredentialsAsync());
        Assert.Equal("NoCredentials", error.ErrorCode);
    }

    [Fact]
    public async Task WithNothingConfiguredAndMetadataDisabledThereAreNoCredentials()
    {
        _variables["AWS_EC2_METADATA_DISABLED"] = "true";

        var error = await Assert.ThrowsAsync<RemoteStorageException>(async () => await Chain().GetCredentialsAsync());

        Assert.Equal("NoCredentials", error.ErrorCode);
        Assert.Empty(_handler.Requests);
    }

    [Fact]
    public async Task TheMetadataServiceIsReachedOverARealSocket()
    {
        using var listener = new System.Net.Sockets.TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        Task server = ServeAsync(listener, ["imds-token", "test-role", Json("socket", DateTimeOffset.UtcNow.AddHours(1))]);
        _variables["AWS_EC2_METADATA_SERVICE_ENDPOINT"] = $"http://127.0.0.1:{port}";
        var chain = AwsCredentialProviders.Default(new AwsCredentialChainSettings
        {
            EnvironmentVariables = name => _variables.GetValueOrDefault(name),
            HomeDirectory = _home,
        });

        Assert.Equal("socket", (await chain.GetCredentialsAsync()).AccessKeyId);
        await server;
    }

    private static async Task ServeAsync(System.Net.Sockets.TcpListener listener, string[] bodies)
    {
        foreach (string body in bodies)
        {
            using System.Net.Sockets.TcpClient client = await listener.AcceptTcpClientAsync();
            System.Net.Sockets.NetworkStream stream = client.GetStream();
            var buffer = new byte[4096];
            string head = "";
            while (!head.Contains("\r\n\r\n", StringComparison.Ordinal))
            {
                int read = await stream.ReadAsync(buffer);
                head += Encoding.ASCII.GetString(buffer, 0, read);
            }

            await stream.WriteAsync(Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {body.Length}\r\n\r\n{body}"));
        }
    }
}
