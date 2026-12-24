using System.Buffers.Text;
using System.Net;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Stores;

/// <summary>Google Cloud Storage: one bucket, given or made by the run, and the key of a service account.</summary>
internal sealed class GcsService : Service
{
    private readonly string _bucket;
    private readonly bool _owns;
    private readonly string _keyJson;

    public GcsService(string run)
    {
        _owns = Env.Optional("OFT_GATE_GCS_BUCKET") is null;
        _bucket = Env.Optional("OFT_GATE_GCS_BUCKET") ?? run;
        _keyJson = Out.Hide(File.ReadAllText(Env.Required("OFT_GATE_GCS_KEY_FILE")));
        Out.Hide((string?)JsonNode.Parse(_keyJson)?["private_key"] ?? throw new GateException("Not a service account key file."));
        Net.Allow("storage.googleapis.com", "oauth2.googleapis.com");
        // Every address names the bucket, but the one that makes it, which carries the name in its body.
        Net.Within(request => (_bucket.Length > 0 && request.RequestUri!.AbsolutePath.Split('/').Contains(_bucket))
            || (_owns && request.Method == HttpMethod.Post && request.RequestUri!.AbsolutePath == "/storage/v1/b"));
    }

    public override string Noun => "bucket";

    public override string Name => _bucket;

    public override bool Owns => _owns;

    private static Uri Api => Net.Emulator ?? new Uri("https://storage.googleapis.com/");

    // buckets.insert and buckets.delete of the JSON API, which are the check's own: the library does not make or remove buckets.
    // Private by uniform access with public access prevented; no versions, and no soft delete, which is otherwise on.
    public override async Task CreateAsync()
    {
        string project = Env.Optional("OFT_GATE_GCS_PROJECT") ?? (string?)JsonNode.Parse(_keyJson)?["project_id"]
            ?? throw new GateException("The key file names no project: set OFT_GATE_GCS_PROJECT. Nothing was made.");
        var bucket = new JsonObject
        {
            ["name"] = _bucket,
            ["location"] = "us-central1",
            ["iamConfiguration"] = new JsonObject
            {
                ["uniformBucketLevelAccess"] = new JsonObject { ["enabled"] = true },
                ["publicAccessPrevention"] = "enforced",
            },
            ["versioning"] = new JsonObject { ["enabled"] = false },
            ["softDeletePolicy"] = new JsonObject { ["retentionDurationSeconds"] = "0" },
        };
        using HttpRequestMessage request = await RequestAsync(HttpMethod.Post, "storage/v1/b?project=" + Uri.EscapeDataString(project));
        request.Content = new StringContent(bucket.ToJsonString(), Encoding.UTF8, "application/json");
        await SendCreateAsync(request, HttpStatusCode.OK, "OFT_GATE_GCS_BUCKET");
    }

    public override async Task RemoveAsync()
    {
        using HttpRequestMessage request = await RequestAsync(HttpMethod.Delete, "storage/v1/b/" + _bucket);
        await SendRemoveAsync(request);
    }

    private async Task<HttpRequestMessage> RequestAsync(HttpMethod method, string path)
    {
        var request = new HttpRequestMessage(method, new Uri(Api, path));
        request.Headers.Authorization = new("Bearer", await TokenAsync());
        return request;
    }

    // The service account's JWT bearer grant ("Using OAuth 2.0 for Server to Server Applications"). The library's token
    // providers do this, but keep the token to themselves.
    private async Task<string> TokenAsync()
    {
        const string Address = "https://oauth2.googleapis.com/token";
        JsonNode key = JsonNode.Parse(_keyJson)!;
        long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        static string Part(JsonObject part) => Base64Url.EncodeToString(Encoding.UTF8.GetBytes(part.ToJsonString()));
        string signed = Part(new JsonObject { ["alg"] = "RS256", ["typ"] = "JWT" }) + "." + Part(new JsonObject
        {
            ["iss"] = (string?)key["client_email"],
            ["scope"] = "https://www.googleapis.com/auth/devstorage.read_write",
            ["aud"] = Address,
            ["iat"] = now,
            ["exp"] = now + 3600,
        });
        using var rsa = RSA.Create();
        rsa.ImportFromPem((string?)key["private_key"]);
        string assertion = signed + "." + Base64Url.EncodeToString(rsa.SignData(Encoding.ASCII.GetBytes(signed), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
        using var request = new HttpRequestMessage(HttpMethod.Post, Address)
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["grant_type"] = "urn:ietf:params:oauth:grant-type:jwt-bearer",
                ["assertion"] = assertion,
            }),
        };
        using HttpResponseMessage response = await Net.Client.SendAsync(request);
        if (!response.IsSuccessStatusCode)
        {
            throw new GateException($"The key was not accepted for a token (HTTP {(int)response.StatusCode}). Nothing was made or removed.");
        }

        return Out.Hide((string?)JsonNode.Parse(await response.Content.ReadAsStringAsync())?["access_token"]
            ?? throw new GateException("The token answer holds no token."));
    }

    private IGoogleCredentialProvider Key() => GoogleCredentialProviders.FromJson(
        _keyJson, new GoogleCredentialChainSettings { HttpHandler = Net.Handler(), EnvironmentVariables = _ => null });

    private static GcsClientSettings Settings(IGoogleCredentialProvider credentials, string prefix = "") => new()
    {
        Endpoint = Net.Emulator,
        Credentials = credentials,
        AllowInsecureHttp = Net.Emulator is not null,
        ChunkSize = Checks.PartSize,
        StagingPrefix = Staging(prefix),
        HttpHandler = Net.Handler(),
    };

    // Unfinished resumable uploads cannot be listed; the service drops them after a week.
    public override async IAsyncEnumerable<(string Key, string? UploadId)> ListAsync(string prefix)
    {
        var client = new GcsClient(Settings(Key()));
        string? token = null;
        do
        {
            ObjectPage page = await client.ListObjectsAsync(_bucket, prefix, null, token);
            foreach (ObjectItem item in page.Items)
            {
                yield return (item.Key, null);
            }

            token = page.ContinuationToken;
        }
        while (token is not null);
    }

    public override async Task DeleteAsync(string key, string? uploadId) =>
        await new GcsClient(Settings(Key())).DeleteObjectAsync(_bucket, key);

    public override async Task CheckAsync(string prefix, Report report, CancellationToken stop)
    {
        var client = new GcsClient(Settings(Key(), prefix));
        var store = new GcsFileStore(client, _bucket);
        await Checks.RunStoreAsync(store, report, prefix);
        await Checks.SignedUrlsAsync(
            report, store, async (method, key) => await client.SignUrlAsync(method, _bucket, key, TimeSpan.FromMinutes(10)),
            prefix, putHeader: null, serviceVerifies: Net.Emulator is null);
        await Checks.ThroughFtpServerAsync(
            report, Storage.Gcs(_bucket, prefix + "/users/{user}", Settings(Key(), prefix)), store, prefix);

        const string Wrong = "wrong credentials are a typed error";
        if (Net.Emulator is not null)
        {
            report.Skip(Wrong, "the emulator accepts any credentials");
        }
        else
        {
            await report.CheckAsync(Wrong, () =>
            {
                var wrong = GoogleCredentialProviders.Static(new GoogleAccessToken("not-an-access-token"));
                return Checks.DeniedAsync(() => Checks.RoundTripAsync(
                    new GcsFileStore(new GcsClient(Settings(wrong, prefix)), _bucket), "/" + prefix + "/wrong.bin"))!;
            });
        }
    }

    public override Task LeaveUnfinishedUploadAsync(string prefix) =>
        UnfinishedAsync(new GcsFileStore(new GcsClient(Settings(Key(), prefix)), _bucket), prefix);
}
