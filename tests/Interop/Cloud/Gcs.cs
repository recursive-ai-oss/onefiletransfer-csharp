using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Stores;

/// <summary>
/// Google Cloud Storage: a bucket, and a service account with one key, whose only role is on that bucket and only for
/// three hours.
/// </summary>
internal sealed class GcsService : Service
{
    private const string Scope = "https://www.googleapis.com/auth/cloud-platform";

    private readonly JsonNode _adminKey;
    private readonly string _project;
    private readonly string _location = Env.Optional("OFT_GATE_GCS_LOCATION") ?? "us-central1";
    private string? _adminToken;
    private string _keyJson = "";

    public GcsService()
    {
        string path = Env.Required("OFT_GATE_GCS_KEY_FILE");
        _adminKey = JsonNode.Parse(File.ReadAllText(path)) ?? throw new GateException("The key file is empty.");
        Out.Hide((string)_adminKey["private_key"]!);
        _project = Env.Optional("OFT_GATE_GCS_PROJECT") ?? (string)_adminKey["project_id"]!;
    }

    public override string Pattern => "^oft-gate-[0-9a-f]{16}$";

    private static string Storage => (Net.Emulator?.AbsoluteUri.TrimEnd('/') ?? "https://storage.googleapis.com") + "/storage/v1/b";

    private string Accounts => $"https://iam.googleapis.com/v1/projects/{_project}/serviceAccounts";

    private string Email(string name) => $"{name}@{_project}.iam.gserviceaccount.com";

    public override IEnumerable<string> Plan(string name) =>
    [
        $"the bucket {name} in {_location}, project {_project}, uniform access, no soft delete",
        $"the service account {Email(name)} with one key",
        "the role roles/storage.objectAdmin for it on that bucket only, by a condition that ends after 3 hours",
    ];

    public override async Task CreateAsync(string name, CancellationToken stop)
    {
        var bucket = new JsonObject
        {
            ["name"] = name,
            ["location"] = _location,
            ["softDeletePolicy"] = new JsonObject { ["retentionDurationSeconds"] = "0" },
            ["iamConfiguration"] = new JsonObject
            {
                ["uniformBucketLevelAccess"] = new JsonObject { ["enabled"] = true },
                ["publicAccessPrevention"] = "enforced",
            },
        };
        (await CallAsync(HttpMethod.Post, $"{Storage}?project={_project}", bucket)).Require("create bucket");
        stop.ThrowIfCancellationRequested();

        var account = new JsonObject { ["accountId"] = name, ["serviceAccount"] = new JsonObject { ["displayName"] = name } };
        (await CallAsync(HttpMethod.Post, Accounts, account)).Require("create service account");
        JsonNode key = (await Rest.EventuallyAsync(async () =>
            (await CallAsync(HttpMethod.Post, $"{Accounts}/{Email(name)}/keys", new JsonObject())).Require("create service account key"))).Json;
        _keyJson = Out.Hide(Encoding.UTF8.GetString(Convert.FromBase64String((string)key["privateKeyData"]!)));
        Out.Hide((string)JsonNode.Parse(_keyJson)!["private_key"]!);
        stop.ThrowIfCancellationRequested();

        // Always on storage.googleapis.com: the emulator has no access policies.
        string policyUrl = $"https://storage.googleapis.com/storage/v1/b/{name}/iam";
        await Rest.EventuallyAsync(async () =>
        {
            JsonNode policy = (await CallAsync(HttpMethod.Get, policyUrl + "?optionsRequestedPolicyVersion=3")).Require("get bucket policy").Json;
            policy["version"] = 3;
            JsonArray bindings = policy["bindings"] as JsonArray ?? [];
            policy["bindings"] ??= bindings;
            string until = DateTime.UtcNow.AddHours(3).ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", System.Globalization.CultureInfo.InvariantCulture);
            bindings.Add((JsonNode)new JsonObject
            {
                ["role"] = "roles/storage.objectAdmin",
                ["members"] = new JsonArray($"serviceAccount:{Email(name)}"),
                ["condition"] = new JsonObject { ["title"] = name, ["expression"] = $"request.time < timestamp(\"{until}\")" },
            });
            return (await CallAsync(HttpMethod.Put, policyUrl, policy.DeepClone())).Require("set bucket policy");
        });
    }

    // RFC 7523: a JWT signed with the administrator's key, exchanged for an access token.
    private async Task<string> TokenAsync()
    {
        if (_adminToken is null)
        {
            const string TokenUri = "https://oauth2.googleapis.com/token";
            long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            var claims = new JsonObject
            {
                ["iss"] = (string)_adminKey["client_email"]!,
                ["scope"] = Scope,
                ["aud"] = TokenUri,
                ["iat"] = now,
                ["exp"] = now + 3600,
            };
            string signed = Base64Url.EncodeToString("{\"alg\":\"RS256\",\"typ\":\"JWT\"}"u8) + "."
                + Base64Url.EncodeToString(Encoding.UTF8.GetBytes(claims.ToJsonString()));
            using RSA rsa = RSA.Create();
            rsa.ImportFromPem((string)_adminKey["private_key"]!);
            string jwt = signed + "." + Base64Url.EncodeToString(
                rsa.SignData(Encoding.ASCII.GetBytes(signed), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
            Answer answer = (await Rest.SendAsync(
                HttpMethod.Post, TokenUri, Rest.Form(("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"), ("assertion", Out.Hide(jwt)))))
                .Require("sign in as the administrator");
            _adminToken = Out.Hide((string)answer.Json["access_token"]!);
        }

        return _adminToken;
    }

    private async Task<Answer> CallAsync(HttpMethod method, string url, JsonNode? body = null) =>
        await Rest.SendAsync(method, url, body is null ? null : Rest.JsonBody(body), await TokenAsync());

    private static GcsClientSettings Settings(IGoogleCredentialProvider credentials) => new()
    {
        Endpoint = Net.Emulator,
        Credentials = credentials,
        AllowInsecureHttp = Net.Emulator is not null,
        ChunkSize = Checks.PartSize,
        HttpHandler = Net.Handler(),
    };

    private IGoogleCredentialProvider Limited() => GoogleCredentialProviders.FromJson(
        _keyJson, new GoogleCredentialChainSettings { HttpHandler = Net.Handler(), EnvironmentVariables = _ => null });

    public override async Task CheckAsync(string name, Report report, CancellationToken stop)
    {
        var client = new GcsClient(Settings(Limited()));
        var store = new GcsFileStore(client, name);

        // A new key and grant take a while to apply.
        await report.CheckAsync("service account key", () => Rest.EventuallyAsync<string?>(async () =>
        {
            await Checks.RoundTripAsync(store, "/first.bin");
            return null;
        }));
        await Checks.RunStoreAsync(store, report);
        await Checks.SignedUrlsAsync(
            report, store, async (method, key) => await client.SignUrlAsync(method, name, key, TimeSpan.FromMinutes(10)),
            "", putHeader: null, serviceVerifies: Net.Emulator is null);
        await Checks.ThroughFtpServerAsync(report, RecursiveAI.OneFileTransfer.Storage.Gcs(name, "users/{user}", Settings(Limited())), store);

        if (Net.Emulator is not null)
        {
            report.Skip("wrong credentials are a typed error", "the emulator accepts any credentials");
        }
        else
        {
            await report.CheckAsync("wrong credentials are a typed error", () =>
            {
                var wrong = GoogleCredentialProviders.Static(new GoogleAccessToken("not-an-access-token"));
                return Checks.DeniedAsync(
                    () => Checks.RoundTripAsync(new GcsFileStore(new GcsClient(Settings(wrong)), name), "/wrong.bin"))!;
            });
        }

        await report.CheckAsync("missing bucket is a typed error", async () =>
        {
            var missing = new GcsFileStore(client, name + "-absent");
            string write = await Checks.RefusedAsync(() => Checks.RoundTripAsync(missing, "/missing.bin"));
            string list = await Checks.RefusedAsync(() => missing.ListAsync(VirtualPath.Root, new ListRequest()).AsTask());
            return (string?)$"writing: {write}; listing: {list}";
        });
    }

    public override async Task LeaveUnfinishedUploadAsync(string name) =>
        await UnfinishedAsync(new GcsFileStore(new GcsClient(Settings(Limited())), name));

    private async Task<List<string>> ListAsync(string url, string array, string field)
    {
        var values = new List<string>();
        string? token = null;
        do
        {
            string paged = token is null ? url : url + (url.Contains('?') ? "&" : "?") + "pageToken=" + Uri.EscapeDataString(token);
            JsonNode page = (await CallAsync(HttpMethod.Get, paged)).Require("list " + array).Json;
            values.AddRange((page[array] as JsonArray ?? []).Select(i => (string)i![field]!));
            token = (string?)page["nextPageToken"];
        }
        while (token is not null);

        return values;
    }

    private async Task<bool> ExistsAsync(string url)
    {
        Answer answer = await CallAsync(HttpMethod.Get, url);
        if (answer.Missing)
        {
            return false;
        }

        answer.Require("look up " + url[(url.LastIndexOf('/') + 1)..]);
        return true;
    }

    public override async Task<IReadOnlyCollection<string>> DiscoverAsync()
    {
        var buckets = await ListAsync($"{Storage}?project={_project}&prefix=oft-gate-", "items", "name");
        var accounts = (await ListAsync(Accounts + "?pageSize=100", "accounts", "email"))
            .Where(e => e.EndsWith($"@{_project}.iam.gserviceaccount.com", StringComparison.Ordinal)).Select(e => e[..e.IndexOf('@')]);
        return [.. buckets.Concat(accounts).Where(Matches).Distinct()];
    }

    public override Task DeleteAsync(string name) => EachAsync(
        async () => (await CallAsync(HttpMethod.Delete, $"{Accounts}/{Email(name)}")).RequireGone("delete service account"),
        async () =>
        {
            if (!await ExistsAsync($"{Storage}/{name}"))
            {
                return;
            }

            var objects = await ListAsync($"{Storage}/{name}/o", "items", "name");
            foreach (string item in objects)
            {
                (await CallAsync(HttpMethod.Delete, $"{Storage}/{name}/o/{Uri.EscapeDataString(item)}")).RequireGone("delete object");
            }

            (await CallAsync(HttpMethod.Delete, $"{Storage}/{name}")).RequireGone("delete bucket");
        });

    public override async Task<IReadOnlyList<string>> LeftoversAsync(string name)
    {
        var left = new List<string>();
        if (await ExistsAsync($"{Storage}/{name}"))
        {
            left.Add("the bucket");
        }

        if (await ExistsAsync($"{Accounts}/{Email(name)}"))
        {
            left.Add("the service account");
        }

        return left;
    }
}
