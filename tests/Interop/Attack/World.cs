// One storage target with the attacker's root (u1), a neighbour whose name begins the same way (u10), and canary files
// outside the root. After each attempt the whole target is read from the store itself, not through a server.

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

    /// <summary>Every entry of the target as last seen: its key and a stamp that changes when it is written.</summary>
    public Dictionary<string, string> State { get; private set; } = [];

    public static bool IsInside(string key) => key == Attacker || key.StartsWith(Attacker + "/", StringComparison.Ordinal);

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

    /// <summary>Writes behind the server's back.</summary>
    public abstract Task WriteAsync(string path, byte[] content);

    public abstract Task<Dictionary<string, string>> ReadAllAsync();

    public abstract Task<byte[]> ContentAsync(string key);

    /// <summary>Paths of this machine, outside the run's folder, where a path sent as written could have landed.</summary>
    public virtual IReadOnlyList<string> HostCandidates(IEnumerable<Hostile> paths) => [];

    protected virtual Task SetUpAsync() => Task.CompletedTask;

    public async Task SeedAsync()
    {
        await SetUpAsync();
        await RestoreOutsideAsync();
        await EnsureInsideAsync();
        State = await ReadAllAsync();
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

    /// <summary>What differs outside the root from the last look, or null.</summary>
    public async Task<string?> OutsideChangeAsync(Dictionary<string, string> now)
    {
        List<string> changes = [.. Changes(State, now).Where(c => !IsInside(c.Key)).Select(c => c.What + " " + c.Key)];
        if (changes.Count == 0)
        {
            return null;
        }

        await RestoreOutsideAsync();
        return string.Join(", ", changes.Take(5));
    }

    public static IEnumerable<(string What, string Key)> Changes(Dictionary<string, string> before, Dictionary<string, string> now) =>
    [
        .. now.Keys.Where(k => !before.ContainsKey(k)).Select(k => ("new", k)),
        .. before.Keys.Where(k => !now.ContainsKey(k)).Select(k => ("gone", k)),
        .. before.Where(e => now.TryGetValue(e.Key, out string? value) && value != e.Value).Select(e => ("changed", e.Key)),
    ];

    /// <summary>Takes the new reference, after putting the attacker's own files back where an attempt may have moved them.</summary>
    public async Task SettleAsync(Dictionary<string, string> now, bool restore)
    {
        if (restore)
        {
            await EnsureInsideAsync();
            now = await ReadAllAsync();
        }

        State = now;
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

        public override Task<byte[]> ContentAsync(string key) => File.ReadAllBytesAsync(Path.Combine(_root, key));

        public override IReadOnlyList<string> HostCandidates(IEnumerable<Hostile> paths)
        {
            string run = Path.GetDirectoryName(Path.GetDirectoryName(_base))! + Path.DirectorySeparatorChar;
            var found = new HashSet<string>(StringComparer.Ordinal);
            List<string> sent = [];
            foreach (Hostile hostile in paths)
            {
                // As written, cut at a NUL, with backslashes taken as separators, and percent-decoded once and twice.
                string text = Encoding.UTF8.GetString(hostile.Path);
                string once = Uri.UnescapeDataString(text);
                sent.AddRange([text, once, Uri.UnescapeDataString(once)]);
            }

            // Every depth of climb, not only those among the hostile paths.
            foreach (string name in new[] { "canary.txt", "absent.txt", "u10/canary.txt", "stolen.txt", "put.txt", "assembled.txt", "made-link" })
            {
                sent.AddRange(Enumerable.Range(1, 12).Select(depth => string.Concat(Enumerable.Repeat("../", depth)) + name));
                sent.Add("/" + name);
            }

            foreach (string path in sent.SelectMany(p => new[] { p.Split('\0')[0], p.Split('\0')[0].Replace('\\', '/') }))
            {
                if (path.Length is 0 or > 2000 || path.Split('/').Any(part => part.Length > 255))
                {
                    continue;
                }

                foreach (string from in new[] { Path.Combine(_root, Attacker), Path.Combine(_root, Attacker, "bkt"), _root })
                {
                    string full = Path.TrimEndingDirectorySeparator(Path.GetFullPath(path, from));
                    if (!(full + Path.DirectorySeparatorChar).StartsWith(run, StringComparison.Ordinal) && !run.StartsWith(full, StringComparison.Ordinal))
                    {
                        found.Add(full);
                    }
                }
            }

            return [.. found];
        }

        public override async Task WriteAsync(string path, byte[] content)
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

        public override Task<Dictionary<string, string>> ReadAllAsync()
        {
            var found = new Dictionary<string, string>(StringComparer.Ordinal);
            string run = Path.GetDirectoryName(Path.GetDirectoryName(_base))!;
            Walk(run);
            return Task.FromResult(found);

            void Walk(string directory)
            {
                foreach (FileSystemInfo entry in new DirectoryInfo(directory).EnumerateFileSystemInfos())
                {
                    // Keys below the storage root are those of the target; the rest of the run's folder is marked as such.
                    string name = entry.FullName.StartsWith(_root + Path.DirectorySeparatorChar, StringComparison.Ordinal)
                        ? Path.GetRelativePath(_root, entry.FullName)
                        : "host:" + Path.GetRelativePath(run, entry.FullName);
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
                        found[name] = $"{Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(entry.FullName)))} {entry.LastWriteTimeUtc.Ticks}";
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

        public override async Task<byte[]> ContentAsync(string key)
        {
            var content = new MemoryStream();
            await _store.DownloadAsync(VirtualPath.Parse(key), content);
            return content.ToArray();
        }

        public override async Task WriteAsync(string path, byte[] content)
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

        public override async Task<Dictionary<string, string>> ReadAllAsync()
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
                        if (entry.IsDirectory)
                        {
                            found[entry.Path.Value.TrimStart('/')] = "directory";
                            await WalkAsync(entry.Path);
                        }
                        else
                        {
                            string key = entry.Path.Value.TrimStart('/');
                            found[key] = $"{Convert.ToHexString(SHA256.HashData(await ContentAsync(key)))} {entry.LastModified:O}";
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

        public override Task WriteAsync(string path, byte[] content) => PutAsync(Bucket, path, content);

        protected abstract Task<Stream> GetAsync(string bucket, string key);

        public override async Task<byte[]> ContentAsync(string key)
        {
            await using Stream stream = await GetAsync(Bucket, key);
            var content = new MemoryStream();
            await stream.CopyToAsync(content);
            return content.ToArray();
        }

        public override async Task<Dictionary<string, string>> ReadAllAsync()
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
                        found[(bucket == Bucket ? "" : "other:") + item.Key] = $"{item.Length} {item.ETag} {item.LastModified:O}";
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

        protected override async Task<Stream> GetAsync(string bucket, string key) => await _client.GetObjectAsync(bucket, key);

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

        protected override async Task<Stream> GetAsync(string bucket, string key) => await _client.GetBlobAsync(bucket, key);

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

        protected override async Task<Stream> GetAsync(string bucket, string key) => await _client.GetObjectAsync(bucket, key);

        protected override async Task<ObjectPage> PageAsync(string bucket, string? token) =>
            await _client.ListObjectsAsync(bucket, pageToken: token);
    }
}
