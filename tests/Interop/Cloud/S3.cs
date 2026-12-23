using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Stores;

/// <summary>Amazon S3 and Cloudflare R2: one bucket, and a key that reaches it.</summary>
internal sealed class S3Service : Service
{
    private readonly string _bucket;
    private readonly string _accessKeyId;
    private readonly string _secretAccessKey;
    private readonly string? _sessionToken;
    private readonly string _region;
    private readonly string? _otherRegion;
    private readonly string? _absentBucket;
    private readonly Uri? _endpoint;

    private S3Service(
        string variables, string region, Uri? endpoint, string? otherRegion, string? absentBucket)
    {
        _bucket = Env.Required(variables + "BUCKET");
        _accessKeyId = Env.Required(variables + "ACCESS_KEY_ID");
        _secretAccessKey = Env.Secret(variables + "SECRET_ACCESS_KEY");
        _sessionToken = Env.Optional(variables + "SESSION_TOKEN") is { } token ? Out.Hide(token) : null;
        _region = region;
        _endpoint = Net.Emulator ?? endpoint;
        _otherRegion = otherRegion;
        _absentBucket = absentBucket;
    }

    public static S3Service Aws()
    {
        string region = Env.Optional("OFT_GATE_AWS_REGION") ?? "us-east-1";
        var service = new S3Service(
            "OFT_GATE_AWS_", region, null, Env.Optional("OFT_GATE_AWS_OTHER_REGION"), Env.Optional("OFT_GATE_AWS_ABSENT_BUCKET"));

        // The address the client itself works out: the bucket in the host name, or in the path when it has a dot.
        IEnumerable<string?> buckets = [service._bucket, service._absentBucket];
        IEnumerable<string?> regions = [region, service._otherRegion];
        Net.Allow([.. regions.OfType<string>().SelectMany(r => buckets.OfType<string>()
            .SelectMany(b =>
            {
                string domain = r.StartsWith("cn-", StringComparison.Ordinal) ? "amazonaws.com.cn" : "amazonaws.com";
                return new[] { $"s3.{r}.{domain}", $"{b}.s3.{r}.{domain}" };
            }))]);
        return service;
    }

    public static S3Service R2()
    {
        string account = Env.Required("OFT_GATE_R2_ACCOUNT_ID");
        var service = new S3Service("OFT_GATE_R2_", "auto", new Uri($"https://{account}.r2.cloudflarestorage.com"), null, null);
        Net.Allow($"{account}.r2.cloudflarestorage.com", $"{service._bucket}.{account}.r2.cloudflarestorage.com");
        return service;
    }

    public override string Noun => "bucket";

    public override string Name => _bucket;

    private IAwsCredentialProvider Key => AwsCredentialProviders.Static(_accessKeyId, _secretAccessKey, _sessionToken);

    private S3ClientSettings Settings(IAwsCredentialProvider credentials, string prefix = "", string? region = null) => new()
    {
        // Against the real services the client works out the addressing, as in an application.
        Endpoint = _endpoint,
        Region = region ?? _region,
        Addressing = Net.Emulator is null ? default : S3AddressingStyle.Path,
        Credentials = credentials,
        AllowInsecureHttp = Net.Emulator is not null,
        PartSize = Checks.PartSize,
        StagingPrefix = Staging(prefix),
        HttpHandler = Net.Handler(),
    };

    private S3Client Client() => new(Settings(Key));

    public override async IAsyncEnumerable<(string Key, string? UploadId)> ListAsync(string prefix)
    {
        S3Client client = Client();

        // Unfinished uploads are asked for without a prefix and picked here: some servers list none under a partial name.
        foreach (S3PendingUpload upload in await client.ListMultipartUploadsAsync(_bucket))
        {
            if (upload.Key.StartsWith(prefix, StringComparison.Ordinal))
            {
                yield return (upload.Key, upload.UploadId);
            }
        }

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

    public override async Task DeleteAsync(string key, string? uploadId)
    {
        if (uploadId is null)
        {
            await Client().DeleteObjectAsync(_bucket, key);
        }
        else
        {
            await Client().AbortMultipartUploadAsync(_bucket, key, uploadId);
        }
    }

    public override async Task CheckAsync(string prefix, Report report, CancellationToken stop)
    {
        var client = new S3Client(Settings(Key, prefix));
        var store = new S3FileStore(client, _bucket);
        string root = "/" + prefix;

        await Checks.RunStoreAsync(store, report, prefix);
        await report.CheckAsync("no unfinished upload is left", async () =>
            Checks.Expect(
                !(await client.ListMultipartUploadsAsync(_bucket)).Any(u => u.Key.StartsWith(prefix, StringComparison.Ordinal)),
                "uploads are still pending"));
        await Checks.SignedUrlsAsync(
            report, store, async (method, key) => await client.PresignAsync(method, _bucket, key, TimeSpan.FromMinutes(10)),
            prefix, putHeader: null, serviceVerifies: true);
        await Checks.ThroughFtpServerAsync(
            report, Storage.S3(_bucket, prefix + "/users/{user}", Settings(Key, prefix)), store, prefix);

        await report.CheckAsync("credentials from a profile file", async () =>
        {
            string home = Path.Combine(Environment.GetEnvironmentVariable("HOME")!, "profile-" + prefix);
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
                    await writer.WriteAsync($"[gate]\naws_access_key_id = {_accessKeyId}\naws_secret_access_key = {_secretAccessKey}\n");
                    if (_sessionToken is not null)
                    {
                        await writer.WriteAsync($"aws_session_token = {_sessionToken}\n");
                    }
                }

                var chain = AwsCredentialProviders.Default(new AwsCredentialChainSettings
                {
                    EnvironmentVariables = _ => null,
                    HomeDirectory = home,
                    Profile = "gate",
                    HttpHandler = Net.Handler(),
                });
                await Checks.RoundTripAsync(new S3FileStore(new S3Client(Settings(chain, prefix)), _bucket), root + "/profile.bin");
            }
            finally
            {
                Directory.Delete(home, recursive: true);
            }
        });

        await report.CheckAsync("wrong secret key is a typed error", () =>
        {
            var wrong = AwsCredentialProviders.Static(_accessKeyId, "not-the-secret-key", _sessionToken);
            return Checks.DeniedAsync(
                () => Checks.RoundTripAsync(new S3FileStore(new S3Client(Settings(wrong, prefix)), _bucket), root + "/wrong.bin"))!;
        });

        const string Absent = "missing bucket is a typed error";
        if (_absentBucket is null)
        {
            report.Skip(Absent, "needs OFT_GATE_AWS_ABSENT_BUCKET (AWS)");
        }
        else
        {
            await report.CheckAsync(Absent, async () =>
            {
                // Listing first: if the bucket is there after all, nothing is written into it.
                var missing = new S3FileStore(client, _absentBucket);
                string list = await Checks.RefusedAsync(() => missing.ListAsync(VirtualPath.Root, new ListRequest()).AsTask());
                string write = await Checks.RefusedAsync(() => Checks.RoundTripAsync(missing, root + "/missing.bin"));
                return (string?)$"listing: {list}; writing: {write}";
            });
        }

        const string Elsewhere = "a client set to another region is a typed error";
        if (_otherRegion is null)
        {
            report.Skip(Elsewhere, "needs OFT_GATE_AWS_OTHER_REGION (AWS)");
        }
        else
        {
            await report.CheckAsync(Elsewhere, async () =>
            {
                var elsewhere = new S3FileStore(new S3Client(Settings(Key, prefix, _otherRegion)), _bucket);
                string refusal = await Checks.RefusedAsync(() => Checks.RoundTripAsync(elsewhere, root + "/elsewhere.bin"));
                Checks.Expect(refusal.Contains(_region, StringComparison.Ordinal) || Net.Emulator is not null, $"the error does not name {_region}: {refusal}");
                return (string?)$"client set to {_otherRegion}: {refusal}";
            });
        }
    }

    public override Task LeaveUnfinishedUploadAsync(string prefix) =>
        UnfinishedAsync(new S3FileStore(new S3Client(Settings(Key, prefix)), _bucket), prefix);
}
