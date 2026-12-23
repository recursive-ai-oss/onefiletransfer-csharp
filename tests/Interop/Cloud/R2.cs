using System.Security.Cryptography;
using System.Text.Json.Nodes;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Stores;

/// <summary>
/// Cloudflare R2: a bucket, and an account API token for that bucket only, expiring after three hours, used as S3 keys.
/// </summary>
internal sealed class R2Service : Service
{
    private readonly string _account = Env.Required("OFT_GATE_R2_ACCOUNT_ID");
    private readonly string _adminToken = Env.Secret("OFT_GATE_R2_API_TOKEN");
    private (string Id, string Secret) _limited;

    public override string Pattern => "^oft-gate-[0-9a-f]{16}$";

    private Uri Endpoint => Net.Emulator ?? new Uri($"https://{_account}.r2.cloudflarestorage.com");

    private string Api => $"https://api.cloudflare.com/client/v4/accounts/{_account}";

    public override IEnumerable<string> Plan(string name) =>
    [
        $"the R2 bucket {name}",
        $"the account API token {name}, object read and write on that bucket only, expiring after 3 hours",
    ];

    public override async Task CreateAsync(string name, CancellationToken stop)
    {
        (await CallAsync(HttpMethod.Post, "/r2/buckets", new JsonObject { ["name"] = name })).Require("create bucket");
        stop.ThrowIfCancellationRequested();
        _limited = await CreateTokenAsync(name);
        var limited = new S3Admin(new SigV4(_limited.Id, _limited.Secret), Endpoint, "auto");
        await Rest.EventuallyAsync(async () => (await limited.SendAsync(HttpMethod.Get, name, query: "?list-type=2")).Require("ListObjectsV2 with the new token"));
    }

    private Task<Answer> CallAsync(HttpMethod method, string path, JsonNode? body = null) =>
        Rest.SendAsync(method, Api + path, body is null ? null : Rest.JsonBody(body), _adminToken);

    private async Task<(string Id, string Secret)> CreateTokenAsync(string name)
    {
        const string Group = "Workers R2 Storage Bucket Item Write";
        JsonNode groups = (await CallAsync(HttpMethod.Get, "/tokens/permission_groups")).Require("list permission groups").Json;
        string group = groups["result"]!.AsArray().FirstOrDefault(g => (string?)g!["name"] == Group)?["id"]?.ToString()
            ?? throw new GateException($"No permission group named \"{Group}\".");
        var token = new JsonObject
        {
            ["name"] = name,
            ["expires_on"] = DateTime.UtcNow.AddHours(3).ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", System.Globalization.CultureInfo.InvariantCulture),
            ["policies"] = new JsonArray(new JsonObject
            {
                ["effect"] = "allow",
                ["permission_groups"] = new JsonArray(new JsonObject { ["id"] = group }),
                ["resources"] = new JsonObject { [$"com.cloudflare.edge.r2.bucket.{_account}_default_{name}"] = "*" },
            }),
        };
        JsonNode result = (await CallAsync(HttpMethod.Post, "/tokens", token)).Require("create token").Json["result"]!;

        // R2: the access key ID is the token's ID, the secret access key the SHA-256 of its value, in hex.
        string value = Out.Hide((string)result["value"]!);
        return ((string)result["id"]!, Out.Hide(Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(value)))));
    }

    private S3ClientSettings Settings(string secret) => new()
    {
        Endpoint = Endpoint,
        Region = "auto",
        Addressing = Net.Emulator is null ? default : S3AddressingStyle.Path,
        Credentials = AwsCredentialProviders.Static(_limited.Id, secret),
        AllowInsecureHttp = Net.Emulator is not null,
        PartSize = Checks.PartSize,
        HttpHandler = Net.Handler(),
    };

    public override async Task CheckAsync(string name, Report report, CancellationToken stop)
    {
        var client = new S3Client(Settings(_limited.Secret));
        var store = new S3FileStore(client, name);
        await Checks.RunStoreAsync(store, report);
        await report.CheckAsync("no unfinished upload is left", async () =>
            Checks.Expect((await client.ListMultipartUploadsAsync(name)).Count == 0, "uploads are still pending"));
        await Checks.SignedUrlsAsync(
            report, store, async (method, key) => await client.PresignAsync(method, name, key, TimeSpan.FromMinutes(10)),
            "", putHeader: null, serviceVerifies: true);
        await Checks.ThroughFtpServerAsync(report, Storage.S3(name, "users/{user}", Settings(_limited.Secret)), store);
        await report.CheckAsync("wrong secret key is a typed error", () =>
            Checks.DeniedAsync(
                () => Checks.RoundTripAsync(new S3FileStore(new S3Client(Settings("not-the-secret-key")), name), "/wrong.bin"))!);
        await report.CheckAsync("missing bucket is a typed error", async () =>
        {
            var missing = new S3FileStore(client, name + "-absent");
            string write = await Checks.RefusedAsync(() => Checks.RoundTripAsync(missing, "/missing.bin"));
            string list = await Checks.RefusedAsync(() => missing.ListAsync(VirtualPath.Root, new ListRequest()).AsTask());
            return (string?)$"writing: {write}; listing: {list}";
        });
    }

    public override async Task LeaveUnfinishedUploadAsync(string name) =>
        await UnfinishedAsync(new S3FileStore(new S3Client(Settings(_limited.Secret)), name));

    private async Task<bool> BucketExistsAsync(string name)
    {
        Answer answer = await CallAsync(HttpMethod.Get, "/r2/buckets/" + name);
        if (answer.Missing)
        {
            return false;
        }

        answer.Require("get bucket");
        return true;
    }

    private async Task<List<(string Id, string Name)>> TokensAsync()
    {
        var tokens = new List<(string, string)>();
        for (int page = 1; ; page++)
        {
            JsonArray result = (await CallAsync(HttpMethod.Get, $"/tokens?page={page}&per_page=50")).Require("list tokens").Json["result"]!.AsArray();
            tokens.AddRange(result.Select(t => ((string)t!["id"]!, (string)t["name"]!)));
            if (result.Count < 50)
            {
                return tokens;
            }
        }
    }

    public override async Task<IReadOnlyCollection<string>> DiscoverAsync()
    {
        var names = new List<string>();
        string? cursor = null;
        do
        {
            JsonNode page = (await CallAsync(
                HttpMethod.Get,
                "/r2/buckets?per_page=1000&name_contains=oft-gate-" + (cursor is null ? "" : "&cursor=" + Uri.EscapeDataString(cursor))))
                .Require("list buckets").Json;
            names.AddRange(page["result"]!["buckets"]!.AsArray().Select(b => (string)b!["name"]!));
            cursor = page["result_info"]?["cursor"]?.ToString();
        }
        while (!string.IsNullOrEmpty(cursor));

        return [.. names.Concat((await TokensAsync()).Select(t => t.Name)).Where(Matches).Distinct()];
    }

    public override Task DeleteAsync(string name) => EachAsync(
        async () =>
        {
            if (!await BucketExistsAsync(name))
            {
                return;
            }

            // The administrator's token is not an S3 key, and a killed run's secret is gone: a token for the emptying,
            // under the same name, so that the next step deletes it with the others.
            (string id, string secret) = await CreateTokenAsync(name);
            var admin = new S3Admin(new SigV4(id, secret), Endpoint, "auto");
            await Rest.EventuallyAsync(async () =>
            {
                await admin.EmptyAsync(name);
                return true;
            });
            (await CallAsync(HttpMethod.Delete, "/r2/buckets/" + name)).RequireGone("delete bucket");
        },
        async () =>
        {
            foreach ((string id, _) in (await TokensAsync()).Where(t => t.Name == name))
            {
                (await CallAsync(HttpMethod.Delete, "/tokens/" + id)).RequireGone("delete token");
            }
        });

    public override async Task<IReadOnlyList<string>> LeftoversAsync(string name)
    {
        var left = new List<string>();
        if (await BucketExistsAsync(name))
        {
            left.Add("the bucket");
        }

        if ((await TokensAsync()).Any(t => t.Name == name))
        {
            left.Add("an API token");
        }

        return left;
    }
}
