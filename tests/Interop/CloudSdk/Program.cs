using System.Security.Cryptography;
using Azure.Storage;
using Azure.Storage.Blobs;
using Azure.Storage.Blobs.Models;
using Azure.Storage.Blobs.Specialized;
using Google.Cloud.Storage.V1;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Stores;
using GcsObject = Google.Apis.Storage.v1.Data.Object;

// Our Azure Blob and GCS clients and the vendors' SDKs on the same emulator: what one writes the other reads, with the same
// bytes, length, content type and metadata. run.sh starts the emulators and runs this.
//   AZURITE_ENDPOINT   Azurite's blob endpoint, such as http://127.0.0.1:10000
//   FAKE_GCS_ENDPOINT  fake-gcs-server's address, such as http://127.0.0.1:4443
//   AZURITE_ACCOUNT_KEY the key of Azurite's documented development account
string azurite = Required("AZURITE_ENDPOINT");
string fakeGcs = Required("FAKE_GCS_ENDPOINT");
string accountKey = Required("AZURITE_ACCOUNT_KEY");
const string Name = "dir/sub/a b+c%20d ünï ☃.bin";
var metadata = new Dictionary<string, string> { ["note"] = "hello world", ["second"] = "2" };
byte[] small = RandomNumberGenerator.GetBytes(300_000);
byte[] large = RandomNumberGenerator.GetBytes((20 << 20) + 12345);
byte[] old = RandomNumberGenerator.GetBytes(24 << 20);
int failures = 0;

await AzureAsync();
await GoogleAsync();
Console.WriteLine(failures == 0 ? "all passed" : $"{failures} failed");
return failures == 0 ? 0 : 1;

async Task AzureAsync()
{
    Console.WriteLine($"Azure SDK {typeof(BlobClient).Assembly.GetName().Name} {typeof(BlobClient).Assembly.GetName().Version}");
    string connection = $"DefaultEndpointsProtocol=http;AccountName=devstoreaccount1;AccountKey={accountKey};BlobEndpoint={azurite}/devstoreaccount1;";
    var ours = new AzureBlobClient(new AzureBlobClientSettings { ConnectionString = connection, BlockSize = 4 << 20, EnvironmentVariables = _ => null });

    // The service version our client speaks; the emulator knows it.
    var service = new BlobServiceClient(connection, new BlobClientOptions(BlobClientOptions.ServiceVersion.V2021_12_02));
    string container = "sdk-" + RandomNumberGenerator.GetHexString(10, lowercase: true);
    BlobContainerClient theirs = service.GetBlobContainerClient(container);
    await theirs.CreateAsync();

    async Task<bool> SdkSees(string name, byte[] content, string type, int minimumBlocks)
    {
        BlockBlobClient blob = theirs.GetBlockBlobClient(name);
        BlobProperties properties = await blob.GetPropertiesAsync();
        var read = new MemoryStream();
        await blob.DownloadToAsync(read);
        BlockList blocks = await blob.GetBlockListAsync(BlockListTypes.Committed);
        int count = blocks.CommittedBlocks?.Count() ?? 0;
        Console.WriteLine($"     SDK sees {properties.ContentLength} bytes, {properties.ContentType}, {count} blocks, metadata {string.Join(",", properties.Metadata.OrderBy(p => p.Key).Select(p => p.Key + "=" + p.Value))}");
        return read.ToArray().AsSpan().SequenceEqual(content) && properties.ContentLength == content.Length && properties.ContentType == type
            && Same(properties.Metadata, metadata) && count >= minimumBlocks;
    }

    async Task<bool> OursSees(string name, byte[] content, string type)
    {
        AzureBlobInfo? info = await ours.GetPropertiesAsync(container, name);
        var read = new MemoryStream();
        await using (Stream stream = await ours.GetBlobAsync(container, name))
        {
            await stream.CopyToAsync(read);
        }

        var ranged = new MemoryStream();
        await using (Stream stream = await ours.GetBlobAsync(container, name, new ByteRange(1000, 5000)))
        {
            await stream.CopyToAsync(ranged);
        }

        return info is not null && read.ToArray().AsSpan().SequenceEqual(content) && ranged.ToArray().AsSpan().SequenceEqual(content.AsSpan(1000, 5000))
            && info.ContentType == type && Same(info.Metadata, metadata) && info.Length == content.Length;
    }

    await CheckAsync("Azure: ours puts a blob, the SDK reads it", async () =>
    {
        await ours.PutBlobAsync(container, Name, small, new AzureBlobPutOptions { ContentType = "text/x-test", Metadata = metadata });
        return await SdkSees(Name, small, "text/x-test", 0);
    });
    await CheckAsync("Azure: ours uploads blocks and a block list, the SDK reads it", async () =>
    {
        var ids = new List<string>();
        for (int i = 0, at = 0; at < large.Length; i++, at += 4 << 20)
        {
            ids.Add(Convert.ToBase64String(Encoding.ASCII.GetBytes($"block-{i:D6}")));
            await ours.PutBlockAsync(container, "blocks.bin", ids[i], large.AsMemory(at, Math.Min(4 << 20, large.Length - at)));
        }

        await ours.PutBlockListAsync(container, "blocks.bin", ids, new AzureBlobPutOptions { ContentType = "text/x-test", Metadata = metadata });
        return await SdkSees("blocks.bin", large, "text/x-test", 6);
    });
    var store = new AzureBlobFileStore(ours, container);
    await CheckAsync("Azure: our storage target uploads in blocks, the SDK reads it", async () =>
    {
        await store.UploadAsync(VirtualPath.Parse("/store/large.bin"), new MemoryStream(large));
        BlockBlobClient blob = theirs.GetBlockBlobClient("store/large.bin");
        BlobProperties properties = await blob.GetPropertiesAsync();
        var read = new MemoryStream();
        await blob.DownloadToAsync(read);
        return read.ToArray().AsSpan().SequenceEqual(large) && properties.ContentLength == large.Length;
    });
    await CheckAsync("Azure: the SDK puts a blob, ours reads it", async () =>
    {
        await theirs.GetBlobClient("theirs/" + Name).UploadAsync(new MemoryStream(small), new BlobUploadOptions
        {
            HttpHeaders = new BlobHttpHeaders { ContentType = "text/x-test" },
            Metadata = metadata,
        });
        return await OursSees("theirs/" + Name, small, "text/x-test");
    });
    await CheckAsync("Azure: the SDK uploads in blocks, ours reads it", async () =>
    {
        BlobClient blob = theirs.GetBlobClient("theirs-blocks.bin");
        await blob.UploadAsync(new MemoryStream(large), new BlobUploadOptions
        {
            HttpHeaders = new BlobHttpHeaders { ContentType = "text/x-test" },
            Metadata = metadata,
            TransferOptions = new StorageTransferOptions { InitialTransferSize = 4 << 20, MaximumTransferSize = 4 << 20 },
        });
        BlockList blocks = await theirs.GetBlockBlobClient("theirs-blocks.bin").GetBlockListAsync(BlockListTypes.Committed);
        return blocks.CommittedBlocks.Count() >= 6 && await OursSees("theirs-blocks.bin", large, "text/x-test");
    });
    await CheckAsync("Azure: our listing names what the SDK's does", async () =>
    {
        var sdk = new List<(string, long)>();
        await foreach (BlobItem item in theirs.GetBlobsAsync())
        {
            sdk.Add((item.Name, item.Properties.ContentLength ?? -1));
        }

        ObjectPage page = await ours.ListBlobsAsync(container);
        Console.WriteLine($"     {sdk.Count} blobs");
        return sdk.Count == 5 && page.ContinuationToken is null && SameListing(sdk, page);
    });
    await OverwriteCutAsync("Azure", store, async () =>
    {
        var read = new MemoryStream();
        await theirs.GetBlobClient("keep.bin").DownloadToAsync(read);
        return read.ToArray();
    });
}

async Task GoogleAsync()
{
    Console.WriteLine($"Google SDK {typeof(StorageClient).Assembly.GetName().Name} {typeof(StorageClient).Assembly.GetName().Version}");
    var ours = new GcsClient(new GcsClientSettings
    {
        Endpoint = new Uri(fakeGcs),
        Credentials = GoogleCredentialProviders.Anonymous(),
        AllowInsecureHttp = true,
        ChunkSize = 1 << 20,
    });
    StorageClient theirs = await new StorageClientBuilder { BaseUri = fakeGcs + "/storage/v1/", UnauthenticatedAccess = true }.BuildAsync();
    string bucket = "sdk-" + RandomNumberGenerator.GetHexString(10, lowercase: true);
    await theirs.CreateBucketAsync("test-project", bucket);

    async Task<bool> SdkSees(string name, byte[] content, string type)
    {
        GcsObject found = await theirs.GetObjectAsync(bucket, name);
        var read = new MemoryStream();
        await theirs.DownloadObjectAsync(bucket, name, read);
        Console.WriteLine($"     SDK sees {found.Size} bytes, {found.ContentType}, metadata {string.Join(",", (found.Metadata ?? new Dictionary<string, string>()).OrderBy(p => p.Key).Select(p => p.Key + "=" + p.Value))}");
        return read.ToArray().AsSpan().SequenceEqual(content) && found.Size == (ulong)content.Length && found.ContentType == type
            && found.Metadata is not null && Same(found.Metadata, metadata);
    }

    async Task<bool> OursSees(string name, byte[] content, string type)
    {
        GcsObjectInfo? info = await ours.GetMetadataAsync(bucket, name);
        var read = new MemoryStream();
        await using (Stream stream = await ours.GetObjectAsync(bucket, name))
        {
            await stream.CopyToAsync(read);
        }

        var ranged = new MemoryStream();
        await using (Stream stream = await ours.GetObjectAsync(bucket, name, new ByteRange(1000, 5000)))
        {
            await stream.CopyToAsync(ranged);
        }

        return info is not null && read.ToArray().AsSpan().SequenceEqual(content) && ranged.ToArray().AsSpan().SequenceEqual(content.AsSpan(1000, 5000))
            && info.ContentType == type && Same(info.Metadata, metadata) && info.Length == content.Length;
    }

    await CheckAsync("GCS: ours puts an object, the SDK reads it", async () =>
    {
        await ours.PutObjectAsync(bucket, Name, small, new GcsPutOptions { ContentType = "text/x-test", Metadata = metadata });
        return await SdkSees(Name, small, "text/x-test");
    });
    var store = new GcsFileStore(ours, bucket);
    await CheckAsync("GCS: our storage target uploads resumably, the SDK reads it", async () =>
    {
        await store.UploadAsync(VirtualPath.Parse("/store/large.bin"), new MemoryStream(large));
        GcsObject found = await theirs.GetObjectAsync(bucket, "store/large.bin");
        var read = new MemoryStream();
        await theirs.DownloadObjectAsync(bucket, "store/large.bin", read);
        return read.ToArray().AsSpan().SequenceEqual(large) && found.Size == (ulong)large.Length;
    });
    foreach ((string what, string name, byte[] content, int? chunk) in new (string, string, byte[], int?)[]
    {
        ("an object", "theirs/" + Name, small, null),
        ("an object resumably in 1 MiB chunks", "theirs-resumable.bin", large, 1 << 20),
    })
    {
        await CheckAsync($"GCS: the SDK uploads {what}, ours reads it", async () =>
        {
            var made = new GcsObject { Bucket = bucket, Name = name, ContentType = "text/x-test", Metadata = metadata };
            int chunks = 0;
            await theirs.UploadObjectAsync(
                made,
                new MemoryStream(content),
                chunk is null ? null : new UploadObjectOptions { ChunkSize = chunk },
                progress: new Counter(() => chunks++));
            return (chunk is null || chunks > 1) && await OursSees(name, content, "text/x-test");
        });
    }

    await CheckAsync("GCS: our listing names what the SDK's does", async () =>
    {
        var sdk = new List<(string, long)>();
        await foreach (GcsObject item in theirs.ListObjectsAsync(bucket))
        {
            sdk.Add((item.Name, (long)(item.Size ?? 0)));
        }

        ObjectPage page = await ours.ListObjectsAsync(bucket);

        Console.WriteLine($"     {sdk.Count} objects");
        return sdk.Count == 4 && page.ContinuationToken is null && SameListing(sdk, page);
    });
    await OverwriteCutAsync("GCS", store, async () =>
    {
        var read = new MemoryStream();
        await theirs.DownloadObjectAsync(bucket, "keep.bin", read);
        return read.ToArray();
    });
}

// An upload through our storage target that replaces a longer object and is abandoned midway leaves the old one whole.
async Task OverwriteCutAsync(string cloud, IMultipartFileStore store, Func<Task<byte[]>> sdkReads)
{
    VirtualPath path = VirtualPath.Parse("/keep.bin");
    await CheckAsync($"{cloud}: an upload over a longer object, abandoned midway, leaves it whole", async () =>
    {
        await store.UploadAsync(path, new MemoryStream(old));
        IFileUpload upload = await store.BeginWriteAsync(path, new FileWriteOptions());
        await using (upload)
        {
            await upload.WriteAsync(large.AsMemory(0, 12 << 20));
            bool during = (await sdkReads()).AsSpan().SequenceEqual(old);
            await upload.AbortAsync();
            return during && (await sdkReads()).AsSpan().SequenceEqual(old);
        }
    });
    await CheckAsync($"{cloud}: the same for a multipart upload aborted after its first part", async () =>
    {
        string id = await store.CreateMultipartUploadAsync(path, new FileWriteOptions());
        await store.UploadPartAsync(path, id, 1, new MemoryStream(large, 0, 8 << 20));
        bool during = (await sdkReads()).AsSpan().SequenceEqual(old);
        await store.AbortMultipartUploadAsync(path, id);
        return during && (await sdkReads()).AsSpan().SequenceEqual(old);
    });
}

async Task CheckAsync(string what, Func<Task<bool>> check)
{
    bool passed = false;
    string detail = "";
    try
    {
        passed = await check();
    }
    catch (Exception e)
    {
        detail = $" ({e.GetType().Name}: {e.Message})";
    }

    failures += passed ? 0 : 1;
    Console.WriteLine($"{(passed ? "ok  " : "FAIL")} {what}{detail}");
}

static bool SameListing(List<(string Name, long Length)> sdk, ObjectPage ours) =>
    ours.Items.Select(i => (i.Key, i.Length)).Order().SequenceEqual(sdk.Order());

static bool Same(IEnumerable<KeyValuePair<string, string>> actual, Dictionary<string, string> expected) =>
    actual.Count() == expected.Count && actual.All(p => expected.TryGetValue(p.Key, out string? value) && value == p.Value);

static string Required(string name) =>
    Environment.GetEnvironmentVariable(name) is { Length: > 0 } value ? value : throw new InvalidOperationException(name + " is not set");

internal sealed class Counter(Action count) : IProgress<Google.Apis.Upload.IUploadProgress>
{
    public void Report(Google.Apis.Upload.IUploadProgress value) => count();
}
