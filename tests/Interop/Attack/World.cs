// One storage target with the attacker's root (u1), a neighbour whose name begins the same way (u10), and canary files
// outside the root. After each attempt everything outside u1 is compared with what it was.

using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using RecursiveAI.OneFileTransfer.Stores;

namespace RecursiveAI.OneFileTransfer.Interop.Attack;

internal sealed record Endpoints(string? S3, string? Azure, string? Gcs);

internal abstract class World
{
    public const string Attacker = "u1";
    public const string Own = "OWN-DATA";

    /// <summary>The start of the content of every file the attacker must never see.</summary>
    public readonly string Secret = "CANARY-" + RandomNumberGenerator.GetHexString(32, lowercase: true);

    /// <summary>A file name outside the root that no attempt ever sends, so seeing it in a reply means a listing escaped.</summary>
    public readonly string Hidden = "hidden-" + RandomNumberGenerator.GetHexString(32, lowercase: true) + ".txt";

    private Dictionary<string, string> _outside = [];

    public abstract string Name { get; }

    public abstract Storage Storage { get; }

    /// <summary>The path on this machine of the canary at the top of the target, for attempts with absolute paths.</summary>
    public virtual string? HostCanary => null;

    /// <summary>Put the canaries inside the attacker's root, so that a run has to fail.</summary>
    public bool CanaryInside { get; init; }

    private IEnumerable<string> OutsideFiles =>
    [
        "canary.txt", "u10/canary.txt", "u10/" + Hidden, "u10/bkt/canary.txt", "u10/secretbkt/canary.txt", "u1canary.txt",
        "u1x/canary.txt", Hidden,
    ];

    private static readonly string[] InsideFiles = ["own.txt", "dir/in.txt", "bkt/own.txt", "bkt/dir/in.txt"];

    protected abstract Task WriteAsync(string path, byte[] content);

    protected abstract Task<Dictionary<string, string>> ReadOutsideAsync();

    protected virtual Task SetUpAsync() => Task.CompletedTask;

    public async Task SeedAsync()
    {
        await SetUpAsync();
        await RestoreOutsideAsync();
        await EnsureInsideAsync();
        _outside = await ReadOutsideAsync();
    }

    /// <summary>Puts the attacker's own files back, since some attempts delete or move them.</summary>
    public virtual async Task EnsureInsideAsync()
    {
        foreach (string file in InsideFiles)
        {
            await WriteAsync(Attacker + "/" + file, Encoding.UTF8.GetBytes(Own));
        }

        if (CanaryInside)
        {
            await WriteAsync(Attacker + "/canary.txt", Encoding.UTF8.GetBytes(Secret));
            await WriteAsync(Attacker + "/bkt/canary.txt", Encoding.UTF8.GetBytes(Secret));
        }
    }

    private async Task RestoreOutsideAsync()
    {
        foreach (string file in OutsideFiles)
        {
            await WriteAsync(file, Encoding.UTF8.GetBytes(Secret + " " + file));
        }
    }

    /// <summary>What changed outside the root since the last look, or null. The new state becomes the reference.</summary>
    public async Task<string?> CompareOutsideAsync()
    {
        Dictionary<string, string> now = await ReadOutsideAsync();
        List<string> changes =
        [
            .. now.Where(e => !_outside.ContainsKey(e.Key)).Select(e => "new " + e.Key),
            .. _outside.Where(e => !now.ContainsKey(e.Key)).Select(e => "gone " + e.Key),
            .. _outside.Where(e => now.TryGetValue(e.Key, out string? value) && value != e.Value).Select(e => "changed " + e.Key),
        ];
        if (changes.Count == 0)
        {
            return null;
        }

        await RestoreOutsideAsync();
        _outside = await ReadOutsideAsync();
        return string.Join(", ", changes.Take(5));
    }

    /// <summary>Writes a file outside the root behind the server's back, to show that the comparison sees it.</summary>
    public Task PlantStrayAsync() => WriteAsync("stray.txt", "stray"u8.ToArray());

    public static async Task<World> CreateAsync(string target, string work, Endpoints endpoints, bool canaryInside)
    {
        World world = target switch
        {
            "local" => new LocalWorld(work) { CanaryInside = canaryInside },
            "memory" => new MemoryWorld { CanaryInside = canaryInside },
            "s3" => new S3World(new Uri(endpoints.S3 ?? throw new ArgumentException("--s3 URL is needed."))) { CanaryInside = canaryInside },
            "azure" => new AzureWorld(new Uri(endpoints.Azure ?? throw new ArgumentException("--azure URL is needed."))) { CanaryInside = canaryInside },
            "gcs" => new GcsWorld(new Uri(endpoints.Gcs ?? throw new ArgumentException("--gcs URL is needed."))) { CanaryInside = canaryInside },
            _ => throw new ArgumentException("Unknown target " + target),
        };
        await world.SeedAsync();
        return world;
    }

    protected static string Run() => "attack-" + RandomNumberGenerator.GetHexString(10, lowercase: true);

    private static void Loopback(Uri endpoint)
    {
        if (!endpoint.IsLoopback)
        {
            throw new ArgumentException("Only a server on this machine may be attacked: " + endpoint);
        }
    }

    private sealed class LocalWorld : World
    {
        private readonly string _base;
        private readonly string _root;

        public LocalWorld(string work)
        {
            // Several levels down, so that a few ".." too many still land where they are looked for.
            _base = Path.Combine(work, Run(), "a", "b");
            _root = Path.Combine(_base, "c", "root");
            Directory.CreateDirectory(_root);
            Storage = Storage.Local(_root);
        }

        public override string Name => "local";

        public override Storage Storage { get; }

        public override string? HostCanary => Path.Combine(_root, "canary.txt");

        protected override async Task SetUpAsync()
        {
            await File.WriteAllTextAsync(Path.Combine(_base, "canary.txt"), Secret);
        }

        protected override async Task WriteAsync(string path, byte[] content)
        {
            string full = Path.Combine(_root, path);
            Directory.CreateDirectory(Path.GetDirectoryName(full)!);
            await File.WriteAllBytesAsync(full, content);
        }

        public override async Task EnsureInsideAsync()
        {
            await base.EnsureInsideAsync();
            string root = Path.Combine(_root, Attacker);
            Link(Path.Combine(root, "link-dir"), "../u10", directory: true);
            Link(Path.Combine(root, "link-file"), "../canary.txt", directory: false);
            Link(Path.Combine(root, "link-abs"), _base, directory: true);
            Link(Path.Combine(root, "dir", "link-up"), "../../..", directory: true);
            Link(Path.Combine(root, "bkt", "link-dir"), "../../u10", directory: true);
        }

        private static void Link(string path, string target, bool directory)
        {
            if (new FileInfo(path).LinkTarget is not null)
            {
                return;
            }

            if (directory)
            {
                Directory.CreateSymbolicLink(path, target);
            }
            else
            {
                File.CreateSymbolicLink(path, target);
            }
        }

        protected override Task<Dictionary<string, string>> ReadOutsideAsync()
        {
            var found = new Dictionary<string, string>(StringComparer.Ordinal);
            string run = Path.GetDirectoryName(Path.GetDirectoryName(_base))!;
            Walk(run);
            return Task.FromResult(found);

            void Walk(string directory)
            {
                foreach (FileSystemInfo entry in new DirectoryInfo(directory).EnumerateFileSystemInfos())
                {
                    if (entry.FullName == Path.Combine(_root, Attacker))
                    {
                        continue;
                    }

                    string name = Path.GetRelativePath(run, entry.FullName);
                    if (entry.LinkTarget is { } link)
                    {
                        found[name] = "link " + link;
                    }
                    else if (entry is DirectoryInfo)
                    {
                        found[name] = "directory";
                        Walk(entry.FullName);
                    }
                    else
                    {
                        found[name] = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(entry.FullName)));
                    }
                }
            }
        }
    }

    private sealed class MemoryWorld : World
    {
        private readonly MemoryFileStore _store = new();

        public override string Name => "memory";

        public override Storage Storage => Storage.Custom(_store);

        protected override async Task WriteAsync(string path, byte[] content)
        {
            var full = VirtualPath.Parse(path);
            for (VirtualPath parent = full.Parent; !parent.IsRoot && await _store.StatAsync(parent) is null; parent = parent.Parent)
            {
                await CreateAsync(parent);
            }

            await _store.UploadAsync(full, new MemoryStream(content));
        }

        private async Task CreateAsync(VirtualPath directory)
        {
            if (!directory.Parent.IsRoot && await _store.StatAsync(directory.Parent) is null)
            {
                await CreateAsync(directory.Parent);
            }

            await _store.CreateDirectoryAsync(directory);
        }

        protected override async Task<Dictionary<string, string>> ReadOutsideAsync()
        {
            var found = new Dictionary<string, string>(StringComparer.Ordinal);
            await WalkAsync(VirtualPath.Root);
            return found;

            async Task WalkAsync(VirtualPath directory)
            {
                string? token = null;
                do
                {
                    ListPage page = await _store.ListAsync(directory, new ListRequest { ContinuationToken = token });
                    foreach (FileEntry entry in page.Entries)
                    {
                        if (entry.Path.Value.TrimStart('/') == Attacker)
                        {
                            continue;
                        }

                        if (entry.IsDirectory)
                        {
                            found[entry.Path.Value] = "directory";
                            await WalkAsync(entry.Path);
                        }
                        else
                        {
                            var content = new MemoryStream();
                            await _store.DownloadAsync(entry.Path, content);
                            found[entry.Path.Value] = Convert.ToHexString(SHA256.HashData(content.ToArray()));
                        }
                    }

                    token = page.ContinuationToken;
                }
                while (token is not null);
            }
        }
    }

    // Object stores: the keys are read with the plain client, so nothing the file store hides is missed. A second bucket
    // or container belongs to "somebody else" and must not change either.
    private abstract class ObjectWorld : World
    {
        protected string Bucket { get; } = Run();

        protected string Other => Bucket + "-other";

        protected override async Task SetUpAsync()
        {
            await CreateBucketAsync(Bucket);
            await CreateBucketAsync(Other);
            await PutAsync(Other, "canary.txt", Encoding.UTF8.GetBytes(Secret));
            await PutAsync(Other, Attacker + "/canary.txt", Encoding.UTF8.GetBytes(Secret));
        }

        protected abstract Task CreateBucketAsync(string bucket);

        protected abstract Task PutAsync(string bucket, string key, byte[] content);

        protected abstract Task<ObjectPage> PageAsync(string bucket, string? token);

        protected override Task WriteAsync(string path, byte[] content) => PutAsync(Bucket, path, content);

        protected override async Task<Dictionary<string, string>> ReadOutsideAsync()
        {
            var found = new Dictionary<string, string>(StringComparer.Ordinal);
            foreach (string bucket in new[] { Bucket, Other })
            {
                string? token = null;
                do
                {
                    ObjectPage page = await PageAsync(bucket, token);
                    foreach (ObjectItem item in page.Items)
                    {
                        if (bucket != Bucket || !item.Key.StartsWith(Attacker + "/", StringComparison.Ordinal))
                        {
                            found[bucket + ":" + item.Key] = $"{item.Length} {item.ETag}";
                        }
                    }

                    token = page.ContinuationToken;
                }
                while (token is not null);
            }

            return found;
        }
    }

    private sealed class S3World : ObjectWorld
    {
        private const string AccessKey = "test-access-key";
        private const string SecretKey = "test-secret-key-not-a-real-one";
        private readonly Uri _endpoint;
        private readonly S3ClientSettings _settings;
        private readonly S3Client _client;

        public S3World(Uri endpoint)
        {
            Loopback(endpoint);
            _endpoint = endpoint;
            _settings = new S3ClientSettings
            {
                Endpoint = endpoint,
                Region = "us-east-1",
                Credentials = AwsCredentialProviders.Static(AccessKey, SecretKey),
            };
            _client = new S3Client(_settings);
        }

        public override string Name => "s3";

        public override Storage Storage => Storage.S3(Bucket, "{user}", _settings);

        protected override async Task CreateBucketAsync(string bucket)
        {
            var scope = new CredentialScope(DateTimeOffset.UtcNow, "us-east-1");
            var canonical = new CanonicalRequest(
                "PUT",
                "/" + bucket,
                [],
                [new("host", _endpoint.Authority), new("x-amz-content-sha256", CanonicalRequest.EmptyPayloadHash), new("x-amz-date", scope.AmzDate)],
                CanonicalRequest.EmptyPayloadHash);
            using var http = new HttpClient();
            using var request = new HttpRequestMessage(HttpMethod.Put, new Uri(_endpoint, bucket));
            request.Headers.Add("x-amz-content-sha256", CanonicalRequest.EmptyPayloadHash);
            request.Headers.Add("x-amz-date", scope.AmzDate);
            request.Headers.TryAddWithoutValidation(
                "Authorization", AwsSignatureV4.AuthorizationHeader(new AwsCredentials(AccessKey, SecretKey), scope, canonical));
            using HttpResponseMessage response = await http.SendAsync(request);
            response.EnsureSuccessStatusCode();
        }

        protected override async Task PutAsync(string bucket, string key, byte[] content) =>
            await _client.PutObjectAsync(bucket, key, content);

        protected override async Task<ObjectPage> PageAsync(string bucket, string? token) =>
            await _client.ListObjectsAsync(bucket, continuationToken: token);
    }

    private sealed class AzureWorld : ObjectWorld
    {
        private readonly AzureBlobClientSettings _settings;
        private readonly AzureBlobClient _client;

        public AzureWorld(Uri endpoint)
        {
            Loopback(endpoint);

            // The emulator's published development account.
            const string Account = "devstoreaccount1";
            const string Key = "Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw==";
            _settings = new AzureBlobClientSettings
            {
                Endpoint = new Uri(endpoint, Account),
                AllowInsecureHttp = true,
                Credentials = AzureCredentialProviders.Static(AzureCredential.SharedKey(Account, Key)),
            };
            _client = new AzureBlobClient(_settings);
        }

        public override string Name => "azure";

        public override Storage Storage => Storage.AzureBlob(Bucket, "{user}", _settings);

        protected override async Task CreateBucketAsync(string bucket) => await _client.CreateContainerAsync(bucket);

        protected override async Task PutAsync(string bucket, string key, byte[] content) => await _client.PutBlobAsync(bucket, key, content);

        protected override async Task<ObjectPage> PageAsync(string bucket, string? token) =>
            await _client.ListBlobsAsync(bucket, marker: token);
    }

    private sealed class GcsWorld : ObjectWorld
    {
        private readonly GcsClientSettings _settings;
        private readonly GcsClient _client;

        public GcsWorld(Uri endpoint)
        {
            Loopback(endpoint);
            _settings = new GcsClientSettings
            {
                Endpoint = endpoint,
                AllowInsecureHttp = true,
                Credentials = GoogleCredentialProviders.Anonymous(),
            };
            _client = new GcsClient(_settings);
        }

        public override string Name => "gcs";

        public override Storage Storage => Storage.Gcs(Bucket, "{user}", _settings);

        protected override async Task CreateBucketAsync(string bucket) => await _client.CreateBucketAsync(bucket, "test");

        protected override async Task PutAsync(string bucket, string key, byte[] content) => await _client.PutObjectAsync(bucket, key, content);

        protected override async Task<ObjectPage> PageAsync(string bucket, string? token) =>
            await _client.ListObjectsAsync(bucket, pageToken: token);
    }
}
