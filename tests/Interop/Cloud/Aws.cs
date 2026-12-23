using System.Text.Json.Nodes;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Stores;

/// <summary>Amazon S3: a bucket, and an IAM user whose policy reaches that bucket only and stops after three hours.</summary>
internal sealed class AwsService : Service
{
    private readonly SigV4 _admin = new(
        Env.Required("OFT_GATE_AWS_ACCESS_KEY_ID"),
        Env.Secret("OFT_GATE_AWS_SECRET_ACCESS_KEY"),
        Env.Optional("OFT_GATE_AWS_SESSION_TOKEN") is { } token ? Out.Hide(token) : null);

    private readonly string _region = Env.Optional("OFT_GATE_AWS_REGION") ?? "us-east-1";
    private readonly string _otherRegion = Env.Optional("OFT_GATE_AWS_OTHER_REGION") ?? "eu-west-1";
    private AwsCredentials? _limited;

    public override string Pattern => "^oft-gate-[0-9a-f]{16}$";

    private static Uri Endpoint(string region) => Net.Emulator ?? new Uri($"https://s3.{region}.amazonaws.com");

    private S3Admin Admin(string region) => new(_admin, Endpoint(region), region);

    public override IEnumerable<string> Plan(string name) =>
    [
        $"the S3 bucket {name} in {_region}",
        $"the IAM user {name}, one access key and one inline policy for that bucket, which stops allowing anything after 3 hours",
        "temporary STS credentials of that user, valid 1 hour",
    ];

    public override async Task CreateAsync(string name, CancellationToken stop)
    {
        byte[]? configuration = _region == "us-east-1" ? null : Encoding.UTF8.GetBytes(
            $"<CreateBucketConfiguration xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><LocationConstraint>{_region}</LocationConstraint></CreateBucketConfiguration>");
        (await Admin(_region).SendAsync(HttpMethod.Put, name, body: configuration)).Require("CreateBucket");
        stop.ThrowIfCancellationRequested();

        (await IamAsync("CreateUser", ("UserName", name))).Require("CreateUser");
        await Rest.EventuallyAsync(async () => (await IamAsync(
            "PutUserPolicy", ("UserName", name), ("PolicyName", name), ("PolicyDocument", Policy(name)))).Require("PutUserPolicy"));
        Answer key = (await IamAsync("CreateAccessKey", ("UserName", name))).Require("CreateAccessKey");
        _limited = new AwsCredentials(S3Admin.Value(key.Xml, "AccessKeyId"), Out.Hide(S3Admin.Value(key.Xml, "SecretAccessKey")));
        stop.ThrowIfCancellationRequested();

        // A new key is not known everywhere at once.
        var limited = new S3Admin(new SigV4(_limited.AccessKeyId, _limited.SecretAccessKey), Endpoint(_region), _region);
        await Rest.EventuallyAsync(async () => (await limited.SendAsync(HttpMethod.Get, name, query: "?list-type=2")).Require("ListObjectsV2 with the new key"));
    }

    // The second bucket name is never created. Allowing it shows what a missing bucket looks like.
    private static string Policy(string name)
    {
        var until = new JsonObject
        {
            ["DateLessThan"] = new JsonObject
            {
                ["aws:CurrentTime"] = DateTime.UtcNow.AddHours(3).ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", System.Globalization.CultureInfo.InvariantCulture),
            },
        };
        JsonObject Statement(JsonArray actions, JsonArray resources) =>
            new() { ["Effect"] = "Allow", ["Action"] = actions, ["Resource"] = resources, ["Condition"] = until.DeepClone() };

        return new JsonObject
        {
            ["Version"] = "2012-10-17",
            ["Statement"] = new JsonArray(
                Statement(
                    new JsonArray("s3:ListBucket", "s3:ListBucketMultipartUploads"),
                    new JsonArray($"arn:aws:s3:::{name}", $"arn:aws:s3:::{name}-absent")),
                Statement(
                    new JsonArray("s3:GetObject", "s3:PutObject", "s3:DeleteObject", "s3:AbortMultipartUpload", "s3:ListMultipartUploadParts"),
                    new JsonArray($"arn:aws:s3:::{name}/*", $"arn:aws:s3:::{name}-absent/*"))),
        }.ToJsonString();
    }

    private S3ClientSettings Settings(IAwsCredentialProvider credentials, string? region = null) => new()
    {
        // Against AWS the client works out the address itself, as in an application that sets only the region.
        Endpoint = Net.Emulator,
        Region = region ?? _region,
        Addressing = Net.Emulator is null ? default : S3AddressingStyle.Path,
        Credentials = credentials,
        AllowInsecureHttp = Net.Emulator is not null,
        PartSize = Checks.PartSize,
        HttpHandler = Net.Handler(),
    };

    public override async Task CheckAsync(string name, Report report, CancellationToken stop)
    {
        AwsCredentials limited = _limited!;
        var fixedKey = AwsCredentialProviders.Static(limited.AccessKeyId, limited.SecretAccessKey);
        var client = new S3Client(Settings(fixedKey));
        var store = new S3FileStore(client, name);

        await Checks.RunStoreAsync(store, report);
        await report.CheckAsync("no unfinished upload is left", async () =>
            Checks.Expect((await client.ListMultipartUploadsAsync(name)).Count == 0, "uploads are still pending"));
        await Checks.SignedUrlsAsync(
            report, store, async (method, key) => await client.PresignAsync(method, name, key, TimeSpan.FromMinutes(10)),
            "", putHeader: null, serviceVerifies: true);
        await Checks.ThroughFtpServerAsync(report, Storage.S3(name, "users/{user}", Settings(fixedKey)), store);

        await report.CheckAsync("credentials from a profile file", async () =>
        {
            string home = Path.Combine(Environment.GetEnvironmentVariable("HOME")!, "profile-" + name);
            Directory.CreateDirectory(Path.Combine(home, ".aws"));
            string file = Path.Combine(home, ".aws", "credentials");
            try
            {
                var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write };
                if (!OperatingSystem.IsWindows())
                {
                    options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
                }

                await using (var writer = new StreamWriter(file, options))
                {
                    await writer.WriteAsync($"[gate]\naws_access_key_id = {limited.AccessKeyId}\naws_secret_access_key = {limited.SecretAccessKey}\n");
                }

                var chain = AwsCredentialProviders.Default(new AwsCredentialChainSettings
                {
                    EnvironmentVariables = _ => null,
                    HomeDirectory = home,
                    Profile = "gate",
                    HttpHandler = Net.Handler(),
                });
                await Checks.RoundTripAsync(new S3FileStore(new S3Client(Settings(chain)), name), "/profile.bin");
            }
            finally
            {
                Directory.Delete(home, recursive: true);
            }
        });
        await report.CheckAsync("temporary credentials with a session token", async () =>
        {
            // With the limited user's own key: the temporary credentials can do no more than the user.
            Answer answer = (await new SigV4(limited.AccessKeyId, limited.SecretAccessKey).SendAsync(
                "sts", "us-east-1", HttpMethod.Post, new Uri("https://sts.amazonaws.com/"),
                await Rest.Form(("Action", "GetSessionToken"), ("Version", "2011-06-15"), ("DurationSeconds", "3600")).ReadAsByteArrayAsync(),
                "application/x-www-form-urlencoded")).Require("GetSessionToken");
            var session = AwsCredentialProviders.Static(
                S3Admin.Value(answer.Xml, "AccessKeyId"), Out.Hide(S3Admin.Value(answer.Xml, "SecretAccessKey")),
                Out.Hide(S3Admin.Value(answer.Xml, "SessionToken")));
            await Checks.RoundTripAsync(new S3FileStore(new S3Client(Settings(session)), name), "/session.bin");
        });

        await report.CheckAsync("wrong secret key is a typed error", () =>
        {
            var wrong = new S3FileStore(new S3Client(Settings(AwsCredentialProviders.Static(limited.AccessKeyId, "not-the-secret-key"))), name);
            return Checks.DeniedAsync(() => Checks.RoundTripAsync(wrong, "/wrong.bin"))!;
        });
        await report.CheckAsync("missing bucket is a typed error", async () =>
        {
            var missing = new S3FileStore(client, name + "-absent");
            string write = await Checks.RefusedAsync(() => Checks.RoundTripAsync(missing, "/missing.bin"));
            string list = await Checks.RefusedAsync(() => missing.ListAsync(VirtualPath.Root, new ListRequest()).AsTask());
            return (string?)$"writing: {write}; listing: {list}";
        });
        await report.CheckAsync("bucket in another region is a typed error", async () =>
        {
            var elsewhere = new S3FileStore(new S3Client(Settings(fixedKey, _otherRegion)), name);
            string refusal = await Checks.RefusedAsync(() => Checks.RoundTripAsync(elsewhere, "/elsewhere.bin"));
            Checks.Expect(refusal.Contains(_region, StringComparison.Ordinal) || Net.Emulator is not null, $"the error does not name {_region}: {refusal}");
            return (string?)$"client set to {_otherRegion}: {refusal}";
        });
    }

    public override async Task LeaveUnfinishedUploadAsync(string name)
    {
        var client = new S3Client(Settings(AwsCredentialProviders.Static(_limited!.AccessKeyId, _limited.SecretAccessKey)));
        await UnfinishedAsync(new S3FileStore(client, name));
    }

    private Task<Answer> IamAsync(string action, params (string Name, string Value)[] fields) => Task.Run(async () =>
    {
        using FormUrlEncodedContent form = Rest.Form([("Action", action), ("Version", "2010-05-08"), .. fields]);
        return await _admin.SendAsync(
            "iam", "us-east-1", HttpMethod.Post, new Uri("https://iam.amazonaws.com/"), await form.ReadAsByteArrayAsync(),
            "application/x-www-form-urlencoded");
    });

    // Every page of an IAM list, as the values of one element.
    private async Task<List<string>> IamListAsync(string action, string element, params (string Name, string Value)[] fields)
    {
        var values = new List<string>();
        string? marker = null;
        do
        {
            Answer answer = await IamAsync(action, marker is null ? fields : [.. fields, ("Marker", marker)]);
            if (answer.Missing)
            {
                break;
            }

            var xml = answer.Require(action).Xml;
            values.AddRange(xml.Descendants().Where(e => e.Name.LocalName == element).Select(e => e.Value));
            marker = xml.Descendants().FirstOrDefault(e => e.Name.LocalName == "Marker")?.Value;
        }
        while (marker is not null);

        return values;
    }

    // HeadBucket names the bucket's region even when it answers that this is the wrong one.
    private async Task<string?> BucketRegionAsync(string name)
    {
        Answer answer = await Admin("us-east-1").SendAsync(HttpMethod.Head, name);
        if (answer.Missing)
        {
            return null;
        }

        return answer.BucketRegion ?? (answer.Ok ? _region : answer.Require("HeadBucket").BucketRegion);
    }

    public override async Task<IReadOnlyCollection<string>> DiscoverAsync()
    {
        Answer buckets = (await _admin.SendAsync("s3", _region, HttpMethod.Get, Endpoint(_region))).Require("ListBuckets");
        var names = buckets.Xml.Descendants().Where(e => e.Name.LocalName == "Bucket").Select(e => S3Admin.Value(e, "Name"));
        return [.. names.Concat(await IamListAsync("ListUsers", "UserName")).Where(Matches).Distinct()];
    }

    public override Task DeleteAsync(string name) => EachAsync(
        async () =>
        {
            foreach (string id in await IamListAsync("ListAccessKeys", "AccessKeyId", ("UserName", name)))
            {
                (await IamAsync("DeleteAccessKey", ("UserName", name), ("AccessKeyId", id))).RequireGone("DeleteAccessKey");
            }

            (await IamAsync("DeleteUserPolicy", ("UserName", name), ("PolicyName", name))).RequireGone("DeleteUserPolicy");
            // A key just deleted can still count for a moment.
            await Rest.EventuallyAsync(async () => (await IamAsync("DeleteUser", ("UserName", name))).RequireGone("DeleteUser"));
        },
        async () =>
        {
            if (await BucketRegionAsync(name) is { } region)
            {
                await Admin(region).EmptyAsync(name);
                (await Admin(region).SendAsync(HttpMethod.Delete, name)).RequireGone("DeleteBucket");
            }
        });

    public override async Task<IReadOnlyList<string>> LeftoversAsync(string name)
    {
        var left = new List<string>();
        if (await BucketRegionAsync(name) is not null)
        {
            left.Add("the bucket");
        }

        Answer user = await IamAsync("GetUser", ("UserName", name));
        if (!user.Missing)
        {
            user.Require("GetUser");
            left.Add("the IAM user");
        }

        return left;
    }
}
