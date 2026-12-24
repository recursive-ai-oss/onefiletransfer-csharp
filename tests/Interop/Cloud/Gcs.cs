using System.Text.Json.Nodes;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Stores;

/// <summary>Google Cloud Storage: one bucket, and the key of a service account that has a role on it.</summary>
internal sealed class GcsService : Service
{
    private readonly string _bucket = Env.Required("OFT_GATE_GCS_BUCKET");
    private readonly string _keyJson;

    public GcsService()
    {
        _keyJson = Out.Hide(File.ReadAllText(Env.Required("OFT_GATE_GCS_KEY_FILE")));
        Out.Hide((string?)JsonNode.Parse(_keyJson)?["private_key"] ?? throw new GateException("Not a service account key file."));
        Net.Allow("storage.googleapis.com", "oauth2.googleapis.com");
        Net.Within(request => request.RequestUri!.AbsolutePath.Split('/').Contains(_bucket));
    }

    public override string Noun => "bucket";

    public override string Name => _bucket;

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
