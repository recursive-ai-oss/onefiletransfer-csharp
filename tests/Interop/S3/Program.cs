using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Events;
using RecursiveAI.OneFileTransfer.Interop;
using RecursiveAI.OneFileTransfer.Interop.S3;
using RecursiveAI.OneFileTransfer.S3;
using RecursiveAI.OneFileTransfer.Sessions;
using RecursiveAI.OneFileTransfer.Stores;
using RecursiveAI.OneFileTransfer.Tls;
using RecursiveAI.OneFileTransfer.Users;

// Drives real S3 clients, as black boxes, against S3Server on loopback:
//   dotnet run --project tests/Interop/S3 -- --rclone <path> --s3cmd <path to venv> [--aws <path>] [--curl <path>]
//       [--work <directory>] [--azure <connection string>] [--memory-store] [--only <part>] [--serve | --memory <GiB>]
// The parts are aws, rclone, s3cmd, presigned and virtual-host; without --only all of them run. virtual-host uses HTTPS with a
// certificate made for the run and puts the bucket in the host name, under s3.localhost, which must resolve to loopback.
// The server stores on local disk under the work directory, in memory with --memory-store, or in Azure Blob containers with
// --azure (an emulator's connection string).
// --memory moves one object of that size each way and reports the process's peak resident memory.
// Client output is kept under the work directory. All keys are made for the run.

string Option(string name, string fallback) => Array.IndexOf(args, name) is var i and >= 0 && i + 1 < args.Length ? args[i + 1] : fallback;

string aws = Option("--aws", "aws");
string curl = Option("--curl", "curl");
string rclone = Option("--rclone", "rclone");
string s3cmd = Option("--s3cmd", "s3cmd");
string work = Path.GetFullPath(Option("--work", Path.Combine(Path.GetTempPath(), "s3-interop")));
if (Directory.Exists(work))
{
    Directory.Delete(work, recursive: true);
}

Directory.CreateDirectory(Path.Combine(work, "home"));
string[] names = ["aws", "rclone", "s3cmd"];
var keys = names.ToDictionary(n => n, n => (Id: "TEST" + RandomNumberGenerator.GetHexString(16), Secret: RandomNumberGenerator.GetHexString(40)));

string only = Option("--only", "");
if (only is not ("" or "aws" or "rclone" or "s3cmd" or "presigned" or "virtual-host"))
{
    Console.WriteLine("no such part: " + only);
    return 64;
}

var uploads = new List<string>();
var downloads = new List<DownloadEvent>();
var events = new TransferEvents
{
    OnUpload = (e, _) =>
    {
        lock (uploads)
        {
            uploads.Add(e.User.Name + e.Path.Value);
        }

        return default;
    },
    OnDownload = (e, _) =>
    {
        lock (downloads)
        {
            downloads.Add(e);
        }

        return default;
    },
};

string? azure = args.Contains("--azure") ? Option("--azure", "") : null;
bool memory = args.Contains("--memory-store");
var shared = new MemoryFileStore(2L << 30);
Storage storage = Storage.Local(Path.Combine(work, "storage"));
string target = "local disk";
if (memory)
{
    storage = Storage.Custom(shared);
    target = "memory";
}
else if (azure is not null)
{
    var settings = new AzureBlobClientSettings { ConnectionString = azure, EnvironmentVariables = _ => null };
    string container = "interop-" + RandomNumberGenerator.GetHexString(12, lowercase: true);
    await new AzureBlobClient(settings).CreateContainerAsync(container);
    storage = Storage.AzureBlob(container, "{user}", settings);
    target = "Azure Blob";
}

if (!InteropTarget.IsLocal)
{
    storage = InteropTarget.Create(storage);
    target = InteropTarget.Name;
}

var users = new StaticUserProvider(names.Select(n => new StaticUser(n, storage)
{
    AccessKeys = [new AccessKeyConfiguration { AccessKeyId = keys[n].Id, SecretAccessKey = keys[n].Secret }],
}));
await using S3Server server = S3Server.Start(new S3ServerSettings
{
    Host = new TransferHost(new TransferHostSettings { Authenticator = users, Events = events }),
    EndPoint = new IPEndPoint(IPAddress.Loopback, 0),
    OnError = e => Console.WriteLine("server error: " + e),
});
string endpoint = $"http://127.0.0.1:{server.LocalEndPoint.Port}";
Console.WriteLine($"target: {target}");

File.WriteAllText(Path.Combine(work, "rclone.conf"), $"""
    [s3]
    type = s3
    provider = Other
    access_key_id = {keys["rclone"].Id}
    secret_access_key = {keys["rclone"].Secret}
    endpoint = {endpoint}
    region = us-east-1

    """);
File.WriteAllText(Path.Combine(work, "s3cfg"), $"""
    [default]
    access_key = {keys["s3cmd"].Id}
    secret_key = {keys["s3cmd"].Secret}
    host_base = 127.0.0.1:{server.LocalEndPoint.Port}
    host_bucket = 127.0.0.1:{server.LocalEndPoint.Port}
    use_https = False
    signature_v2 = False

    """);

if (args.Contains("--serve"))
{
    Console.WriteLine($"endpoint {endpoint}");
    foreach (string n in names)
    {
        Console.WriteLine($"{n}: {keys[n].Id} {keys[n].Secret}");
    }

    await Task.Delay(Timeout.Infinite);
}

int failures = 0;
var clock = Stopwatch.StartNew();

if (args.Contains("--memory"))
{
    return await MemoryAsync(long.Parse(Option("--memory", "4"), CultureInfo.InvariantCulture) << 30);
}

// The files every client works with.
string source = Path.Combine(work, "source");
string[] awkward =
[
    "plain.txt", "dir/sub/ünï cødé ☃ 日本.txt", "a b/c%20d+e.txt", "r&s=t$u@v!w~x'y(z),;.txt", "[x]{y}^`#.bin", "=;+ &.dat", "empty",
];
foreach (string name in awkward)
{
    string path = Path.Combine(source, name);
    Directory.CreateDirectory(Path.GetDirectoryName(path)!);
    File.WriteAllBytes(path, name == "empty" ? [] : RandomNumberGenerator.GetBytes(3000));
}

string many = Path.Combine(work, "many");
Directory.CreateDirectory(many);
for (int i = 0; i < 1100; i++)
{
    File.WriteAllText(Path.Combine(many, $"file-{i:D4}.txt"), "number " + i.ToString(CultureInfo.InvariantCulture));
}

// Above the size at which each client splits an upload on its own: 8 MiB (aws), 15 MiB (s3cmd), 200 MiB (rclone).
string Large(string name, int mebibytes)
{
    string path = Path.Combine(work, name);
    using var file = File.Create(path);
    for (int i = 0; i < mebibytes; i++)
    {
        file.Write(RandomNumberGenerator.GetBytes(1 << 20));
    }

    return path;
}

foreach ((string part, Func<Task> run) in new (string, Func<Task>)[]
{
    ("aws", AwsAsync), ("rclone", RcloneAsync), ("s3cmd", S3cmdAsync), ("presigned", PresignedAsync), ("virtual-host", VirtualHostAsync),
})
{
    if (only.Length == 0 || only == part)
    {
        await run();
    }
}

Console.WriteLine($"onUpload fired {uploads.Count} times, for {uploads.Distinct().Count()} objects");
Console.WriteLine($"{(failures == 0 ? "all checks passed" : $"{failures} checks FAILED")} in {clock.Elapsed.TotalSeconds:F0} s");
return failures == 0 ? 0 : 1;

async Task<(int Code, string Out)> RunAsync(string program, string log, params string[] arguments)
{
    var start = new ProcessStartInfo(program) { RedirectStandardOutput = true, RedirectStandardError = true, WorkingDirectory = work };
    foreach (string argument in arguments)
    {
        start.ArgumentList.Add(argument);
    }

    // Nothing of the caller's configuration or credentials reaches a client.
    start.Environment.Clear();
    start.Environment["PATH"] = Environment.GetEnvironmentVariable("PATH");
    start.Environment["HOME"] = Path.Combine(work, "home");
    start.Environment["LANG"] = "C.UTF-8";
    start.Environment["PYTHONWARNINGS"] = "ignore";
    start.Environment["AWS_CONFIG_FILE"] = Path.Combine(work, "home", "aws-config");
    start.Environment["AWS_SHARED_CREDENTIALS_FILE"] = Path.Combine(work, "home", "aws-credentials");
    start.Environment["AWS_ACCESS_KEY_ID"] = keys["aws"].Id;
    start.Environment["AWS_SECRET_ACCESS_KEY"] = keys["aws"].Secret;
    start.Environment["AWS_DEFAULT_REGION"] = "us-east-1";
    start.Environment["AWS_ENDPOINT_URL"] = endpoint;
    start.Environment["AWS_EC2_METADATA_DISABLED"] = "true";
    start.Environment["RCLONE_CONFIG"] = Path.Combine(work, "rclone.conf");

    using var process = Process.Start(start)!;
    Task<string> output = process.StandardOutput.ReadToEndAsync();
    Task<string> error = process.StandardError.ReadToEndAsync();
    using var timeout = new CancellationTokenSource(TimeSpan.FromMinutes(5));
    try
    {
        await process.WaitForExitAsync(timeout.Token);
    }
    catch (OperationCanceledException)
    {
        process.Kill(entireProcessTree: true);
    }

    await process.WaitForExitAsync();
    string text = await output;
    File.AppendAllText(Path.Combine(work, log + ".log"), $"$ {Path.GetFileName(program)} {string.Join(' ', arguments)}\n{text}{await error}[exit {process.ExitCode}]\n");
    return (process.ExitCode, text);
}

void Check(string name, bool passed)
{
    Console.WriteLine($"{(passed ? "ok  " : "FAIL")} {name}");
    failures += passed ? 0 : 1;
}

static bool SameTree(string expected, string actual) =>
    Directory.Exists(actual)
    && Directory.GetFiles(expected, "*", SearchOption.AllDirectories).Length == Directory.GetFiles(actual, "*", SearchOption.AllDirectories).Length
    && Directory.GetFiles(expected, "*", SearchOption.AllDirectories).All(f => SameFile(f, Path.Combine(actual, Path.GetRelativePath(expected, f))));

static bool SameFile(string expected, string actual)
{
    if (!File.Exists(actual))
    {
        return false;
    }

    using var a = File.OpenRead(expected);
    using var b = File.OpenRead(actual);
    return SHA256.HashData(a).AsSpan().SequenceEqual(SHA256.HashData(b));
}

int Uploaded(string user)
{
    lock (uploads)
    {
        return uploads.Count(u => u.StartsWith(user + "/", StringComparison.Ordinal));
    }
}

async Task AwsAsync()
{
    Task<(int Code, string Out)> Aws(params string[] a) => RunAsync(aws, "aws", a);
    Console.WriteLine("aws: " + (await Aws("--version")).Out.Trim());
    Check("aws make bucket", (await Aws("s3", "mb", "s3://aws-bucket")).Code == 0);
    Check("aws list buckets", (await Aws("s3", "ls")).Out.Contains("aws-bucket", StringComparison.Ordinal));
    int before = Uploaded("aws");
    Check("aws upload, awkward names", (await Aws("s3", "cp", "--recursive", source, "s3://aws-bucket/names")).Code == 0);
    Check("aws upload events", Uploaded("aws") - before == awkward.Length);
    Check("aws download", (await Aws("s3", "cp", "--recursive", "s3://aws-bucket/names", "aws-down")).Code == 0 && SameTree(source, Path.Combine(work, "aws-down")));
    Check("aws sync finds nothing", (await Aws("s3", "sync", source, "s3://aws-bucket/names")) is { Code: 0, Out: "" });
    Check("aws sync 1100 files", (await Aws("s3", "sync", many, "s3://aws-bucket/many")).Code == 0);
    Check("aws list 1100 keys", (await Aws("s3", "ls", "s3://aws-bucket/many/")).Out.Split('\n', StringSplitOptions.RemoveEmptyEntries).Length == 1100);
    Check("aws sync 1100 finds nothing", (await Aws("s3", "sync", many, "s3://aws-bucket/many")) is { Code: 0, Out: "" });
    Check("aws list v1 by pages", (await Aws("s3api", "list-objects", "--bucket", "aws-bucket", "--prefix", "many/", "--page-size", "300", "--query", "length(Contents)")).Out.Trim() == "1100");
    Check("aws copy", (await Aws("s3", "cp", "--recursive", "s3://aws-bucket/names", "s3://aws-bucket/copy")).Code == 0
        && (await Aws("s3", "cp", "--recursive", "s3://aws-bucket/copy", "aws-copy")).Code == 0 && SameTree(source, Path.Combine(work, "aws-copy")));
    foreach (string algorithm in new[] { "CRC32", "CRC32C", "CRC64NVME", "SHA1", "SHA256" })
    {
        Check($"aws put with {algorithm}", (await Aws("s3api", "put-object", "--bucket", "aws-bucket", "--key", "sum-" + algorithm, "--body", Path.Combine(source, "plain.txt"), "--checksum-algorithm", algorithm)).Code == 0);
    }

    Check("aws put with Content-MD5 and metadata", (await Aws("s3api", "put-object", "--bucket", "aws-bucket", "--key", "meta", "--body", Path.Combine(source, "plain.txt"), "--content-type", "text/x-test", "--metadata", "note=hello")).Code == 0);
    string headOutput = (await Aws("s3api", "head-object", "--bucket", "aws-bucket", "--key", "meta")).Out;
    Check("aws head", headOutput.Contains("ContentLength", StringComparison.Ordinal));
    Check("aws ranged get", (await Aws("s3api", "get-object", "--bucket", "aws-bucket", "--key", "meta", "--range", "bytes=10-19", "range.bin")).Code == 0
        && File.ReadAllBytes(Path.Combine(work, "range.bin")).AsSpan().SequenceEqual(File.ReadAllBytes(Path.Combine(source, "plain.txt")).AsSpan(10, 10)));
    Check("aws conditional create refused", (await Aws("s3api", "put-object", "--bucket", "aws-bucket", "--key", "meta", "--body", Path.Combine(source, "plain.txt"), "--if-none-match", "*")).Code != 0);
    string large = Large("aws-large.bin", 40);
    before = Uploaded("aws");
    Check("aws multipart upload", (await Aws("s3", "cp", large, "s3://aws-bucket/large.bin")).Code == 0);
    Check("aws one event for multipart", Uploaded("aws") - before == 1);
    lock (downloads)
    {
        downloads.Clear();
    }

    Check("aws multipart download", (await Aws("s3", "cp", "s3://aws-bucket/large.bin", "aws-large.down")).Code == 0 && SameFile(large, Path.Combine(work, "aws-large.down")));
    lock (downloads)
    {
        // The client fetches a large object in ranges; each says so.
        long length = new FileInfo(large).Length;
        Check("aws ranged download events", downloads.Count > 1 && downloads.All(d => !d.IsWholeFile) && downloads.Sum(d => d.Range.Length!.Value) == length);
    }

    await AwsChecksumsAsync();
    Check("aws multipart copy", (await Aws("s3", "cp", "s3://aws-bucket/large.bin", "s3://aws-bucket/large.copy")).Code == 0
        && (await Aws("s3", "cp", "s3://aws-bucket/large.copy", "aws-large.copy")).Code == 0 && SameFile(large, Path.Combine(work, "aws-large.copy")));

    Check("aws delete", (await Aws("s3", "rm", "--recursive", "s3://aws-bucket/many")).Code == 0
        && (await Aws("s3api", "list-objects-v2", "--bucket", "aws-bucket", "--prefix", "many/", "--query", "length(Contents || `[]`)")).Out.Trim() == "0");
    Check("aws delete one", (await Aws("s3", "rm", "s3://aws-bucket/meta")).Code == 0 && (await Aws("s3api", "head-object", "--bucket", "aws-bucket", "--key", "meta")).Code != 0);
}

// A multipart upload completed with a checksum of the whole object, of each type, wrong and then right.
async Task AwsChecksumsAsync()
{
    string log = "aws-checksums";
    Task<(int Code, string Out)> Aws(params string[] a) => RunAsync(aws, log, a);
    byte[] first = RandomNumberGenerator.GetBytes(5 << 20);
    byte[] second = RandomNumberGenerator.GetBytes(1000);
    File.WriteAllBytes(Path.Combine(work, "sum-1"), first);
    File.WriteAllBytes(Path.Combine(work, "sum-2"), second);
    File.WriteAllBytes(Path.Combine(work, "sum-whole"), [.. first, .. second]);

    // The client's own full-object value, which the server checks on a single upload.
    string crc = (await Aws("s3api", "put-object", "--bucket", "aws-bucket", "--key", "sum-single", "--body", "sum-whole", "--checksum-algorithm", "CRC32C",
        "--query", "ChecksumCRC32C", "--output", "text")).Out.Trim();
    string sha = Convert.ToBase64String(SHA256.HashData([.. SHA256.HashData(first), .. SHA256.HashData(second)])) + "-2";

    foreach ((string algorithm, string type, string right) in new[] { ("CRC32C", "FULL_OBJECT", crc), ("SHA256", "COMPOSITE", sha) })
    {
        string key = "sum-" + type;
        log = "aws-checksums-" + type;
        string id = (await Aws("s3api", "create-multipart-upload", "--bucket", "aws-bucket", "--key", key, "--checksum-algorithm", algorithm,
            "--checksum-type", type, "--query", "UploadId", "--output", "text")).Out.Trim();
        var listed = new List<string>();
        foreach (int number in new[] { 1, 2 })
        {
            string tag = (await Aws("s3api", "upload-part", "--bucket", "aws-bucket", "--key", key, "--upload-id", id, "--part-number",
                number.ToString(CultureInfo.InvariantCulture), "--body", "sum-" + number.ToString(CultureInfo.InvariantCulture),
                "--checksum-algorithm", algorithm, "--query", "ETag", "--output", "text")).Out.Trim().Trim('"');
            listed.Add($"{{\"PartNumber\":{number},\"ETag\":\"{tag}\"}}");
        }

        File.WriteAllText(Path.Combine(work, "sum-parts.json"), $"{{\"Parts\":[{string.Join(',', listed)}]}}");
        Task<(int Code, string Out)> Complete(string value) => Aws("s3api", "complete-multipart-upload", "--bucket", "aws-bucket", "--key", key,
            "--upload-id", id, "--multipart-upload", "file://sum-parts.json", "--checksum-type", type, algorithm == "CRC32C" ? "--checksum-crc32-c" : "--checksum-sha256", value);
        string wrong = (right[0] == 'A' ? "B" : "A") + right[1..];
        Check($"aws {type} {algorithm} mismatch refused", (await Complete(wrong)).Code != 0
            && File.ReadAllText(Path.Combine(work, log + ".log")).Contains("BadDigest", StringComparison.Ordinal)
            && (await Aws("s3api", "head-object", "--bucket", "aws-bucket", "--key", key)).Code != 0);
        Check($"aws {type} {algorithm} verified", (await Complete(right)).Code == 0
            && (await Aws("s3", "cp", "s3://aws-bucket/" + key, "sum.down")).Code == 0
            && SameFile(Path.Combine(work, "sum-whole"), Path.Combine(work, "sum.down")));
    }
}

// HTTPS with the bucket in the host name: a second server over the same users and storage.
async Task VirtualHostAsync()
{
    const string Domain = "s3.localhost";
    using var caKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    var caRequest = new CertificateRequest("CN=S3 interop test CA", caKey, HashAlgorithmName.SHA256);
    caRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
    caRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
    caRequest.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(caRequest.PublicKey, false));
    using X509Certificate2 ca = caRequest.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(2));
    using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    var request = new CertificateRequest("CN=" + Domain, key, HashAlgorithmName.SHA256);
    var names = new SubjectAlternativeNameBuilder();
    names.AddDnsName(Domain);
    names.AddDnsName("*." + Domain);
    request.CertificateExtensions.Add(names.Build());
    request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.1")], false));
    request.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(ca, true, false));
    using X509Certificate2 leaf = request.Create(ca, DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(1), RandomNumberGenerator.GetBytes(8));
    string bundle = Path.Combine(work, "test-ca.pem");
    File.WriteAllText(bundle, ca.ExportCertificatePem());

    await using S3Server secure = S3Server.Start(new S3ServerSettings
    {
        Host = new TransferHost(new TransferHostSettings { Authenticator = users, Events = events }),
        EndPoint = new IPEndPoint(IPAddress.Loopback, 0),
        Tls = TlsSettings.FromPem(leaf.ExportCertificatePem(), key.ExportPkcs8PrivateKeyPem()),
        BaseHostName = Domain,
        OnError = e => Console.WriteLine("server error: " + e),
    });
    string port = secure.LocalEndPoint.Port.ToString(CultureInfo.InvariantCulture);
    string plain = endpoint;
    endpoint = $"https://{Domain}:{port}";
    string config = Path.Combine(work, "home", "aws-config");
    File.WriteAllText(config, "[default]\ns3 =\n    addressing_style = virtual\n");
    File.WriteAllText(Path.Combine(work, "rclone-vh.conf"), $"""
        [vh]
        type = s3
        provider = Other
        access_key_id = {keys["rclone"].Id}
        secret_access_key = {keys["rclone"].Secret}
        endpoint = {endpoint}
        region = us-east-1
        force_path_style = false

        """);

    string small = Path.Combine(work, "vh-small.bin");
    File.WriteAllBytes(small, RandomNumberGenerator.GetBytes(3000));
    string large = Large("vh-large.bin", 20);

    // aws: --debug writes the URL of each request to the log.
    Task<(int Code, string Out)> Aws(params string[] a) => RunAsync(aws, "aws-vhost", ["--debug", "--ca-bundle", bundle, .. a]);
    Check("virtual host aws make bucket", (await Aws("s3", "mb", "s3://vh-aws")).Code == 0);
    Check("virtual host aws upload", (await Aws("s3", "cp", small, "s3://vh-aws/dir/small.bin")).Code == 0);
    Check("virtual host aws list", (await Aws("s3", "ls", "s3://vh-aws/dir/")).Out.Contains("small.bin", StringComparison.Ordinal));
    Check("virtual host aws download", (await Aws("s3", "cp", "s3://vh-aws/dir/small.bin", "vh-aws-small.down")).Code == 0
        && SameFile(small, Path.Combine(work, "vh-aws-small.down")));
    Check("virtual host aws multipart upload", (await Aws("s3", "cp", large, "s3://vh-aws/large.bin")).Code == 0);
    Check("virtual host aws multipart download", (await Aws("s3", "cp", "s3://vh-aws/large.bin", "vh-aws-large.down")).Code == 0
        && SameFile(large, Path.Combine(work, "vh-aws-large.down")));
    string link = (await Aws("s3", "presign", "s3://vh-aws/dir/small.bin")).Out.Trim();
    Check("virtual host presigned link", link.StartsWith($"https://vh-aws.{Domain}:{port}/", StringComparison.Ordinal)
        && (await RunAsync(curl, "curl-vhost", "-q", "-sS", "-f", "--noproxy", "*", "--cacert", bundle, "-o", "vh-curl.down", link)).Code == 0
        && SameFile(small, Path.Combine(work, "vh-curl.down")));
    Check("virtual host aws delete", (await Aws("s3", "rm", "--recursive", "s3://vh-aws/")).Code == 0
        && (await Aws("s3", "ls", "s3://vh-aws/", "--recursive")).Out.Trim().Length == 0);
    string log = File.ReadAllText(Path.Combine(work, "aws-vhost.log"));
    Check("aws put the bucket in the host name", log.Contains($"https://vh-aws.{Domain}:{port}/", StringComparison.Ordinal)
        && log.Contains("partNumber=", StringComparison.Ordinal) && !log.Contains($"{Domain}:{port}/vh-aws", StringComparison.Ordinal));

    // rclone: --dump headers writes the Host of each request to the log.
    Task<(int Code, string Out)> Rclone(params string[] a) => RunAsync(rclone, "rclone-vhost",
        [.. a, "--config", Path.Combine(work, "rclone-vh.conf"), "--ca-cert", bundle, "--retries", "1", "--low-level-retries", "2", "-vv", "--dump", "headers"]);
    Check("virtual host rclone make bucket", (await Rclone("mkdir", "vh:vh-rclone")).Code == 0);
    Check("virtual host rclone upload", (await Rclone("copyto", small, "vh:vh-rclone/dir/small.bin")).Code == 0);
    Check("virtual host rclone list", (await Rclone("lsf", "vh:vh-rclone/dir")).Out.Contains("small.bin", StringComparison.Ordinal));
    Check("virtual host rclone download", (await Rclone("copyto", "vh:vh-rclone/dir/small.bin", "vh-rclone-small.down")).Code == 0
        && SameFile(small, Path.Combine(work, "vh-rclone-small.down")));
    Check("virtual host rclone multipart upload", (await Rclone("copyto", large, "vh:vh-rclone/large.bin", "--s3-upload-cutoff", "5Mi", "--s3-chunk-size", "5Mi")).Code == 0);
    Check("virtual host rclone multipart download", (await Rclone("copyto", "vh:vh-rclone/large.bin", "vh-rclone-large.down")).Code == 0
        && SameFile(large, Path.Combine(work, "vh-rclone-large.down")));
    Check("virtual host rclone delete", (await Rclone("delete", "vh:vh-rclone")).Code == 0
        && (await Rclone("lsf", "-R", "--files-only", "vh:vh-rclone")).Out.Trim().Length == 0);
    log = File.ReadAllText(Path.Combine(work, "rclone-vhost.log"));
    Check("rclone put the bucket in the host name", log.Contains($"Host: vh-rclone.{Domain}:{port}", StringComparison.Ordinal)
        && log.Contains("partNumber=", StringComparison.Ordinal) && !log.Contains($"Host: {Domain}:{port}", StringComparison.Ordinal));

    File.Delete(config);
    endpoint = plain;
}

async Task RcloneAsync()
{
    Task<(int Code, string Out)> Rclone(params string[] a) => RunAsync(rclone, "rclone", [.. a, "--retries", "1", "--low-level-retries", "2"]);
    Console.WriteLine("rclone: " + (await Rclone("version")).Out.Split('\n')[0]);
    Check("rclone make bucket", (await Rclone("mkdir", "s3:rclone-bucket")).Code == 0);
    Check("rclone upload, awkward names", (await Rclone("copy", source, "s3:rclone-bucket/names")).Code == 0);
    Check("rclone check", (await Rclone("check", source, "s3:rclone-bucket/names")).Code == 0);
    Check("rclone download", (await Rclone("copy", "s3:rclone-bucket/names", "rclone-down")).Code == 0 && SameTree(source, Path.Combine(work, "rclone-down")));
    await NothingToDoAsync("rclone sync finds nothing", source, "s3:rclone-bucket/names");
    Check("rclone sync 1100 files", (await Rclone("sync", many, "s3:rclone-bucket/many")).Code == 0);
    Check("rclone list 1100 keys", (await Rclone("lsf", "s3:rclone-bucket/many")).Out.Split('\n', StringSplitOptions.RemoveEmptyEntries).Length == 1100);
    Check("rclone recursive list", (await Rclone("lsf", "-R", "--files-only", "--fast-list", "s3:rclone-bucket")).Out.Split('\n', StringSplitOptions.RemoveEmptyEntries).Length == 1100 + awkward.Length);
    await NothingToDoAsync("rclone sync 1100 finds nothing", many, "s3:rclone-bucket/many");
    Check("rclone server-side copy", (await Rclone("copy", "s3:rclone-bucket/names", "s3:rclone-bucket/copy")).Code == 0
        && (await Rclone("check", source, "s3:rclone-bucket/copy")).Code == 0);
    string large = Large("rclone-large.bin", 210);
    int before = Uploaded("rclone");
    Directory.CreateDirectory(Path.Combine(work, "rclone-big"));
    File.Move(large, large = Path.Combine(work, "rclone-big", "large.bin"));
    Check("rclone multipart upload", (await Rclone("copy", Path.Combine(work, "rclone-big"), "s3:rclone-bucket/big")).Code == 0);
    Check("rclone one event for multipart", Uploaded("rclone") - before == 1);
    Check("rclone multipart download", (await Rclone("copy", "s3:rclone-bucket/big", "rclone-big-down")).Code == 0 && SameFile(large, Path.Combine(work, "rclone-big-down", "large.bin")));
    await NothingToDoAsync("rclone multipart sync finds nothing", Path.Combine(work, "rclone-big"), "s3:rclone-bucket/big");

    Check("rclone delete", (await Rclone("delete", "s3:rclone-bucket/many")).Code == 0 && (await Rclone("lsf", "s3:rclone-bucket/many")).Out.Length == 0);
    Check("rclone delete one", (await Rclone("deletefile", "s3:rclone-bucket/names/plain.txt")).Code == 0 && (await Rclone("lsf", "s3:rclone-bucket/names/plain.txt")).Out.Length == 0);

    async Task NothingToDoAsync(string name, string from, string to)
    {
        int before = Uploaded("rclone");
        (int code, _) = await Rclone("sync", from, to, "-v", "--log-file", Path.Combine(work, "rclone-sync.log"));
        string log = File.ReadAllText(Path.Combine(work, "rclone-sync.log"));
        File.Delete(Path.Combine(work, "rclone-sync.log"));
        File.AppendAllText(Path.Combine(work, "rclone.log"), log);
        Check(name, code == 0 && Uploaded("rclone") == before && !log.Contains("Copied", StringComparison.Ordinal) && !log.Contains("Updated modification", StringComparison.Ordinal));
    }
}

async Task S3cmdAsync()
{
    string python = Path.Combine(s3cmd, "bin", "python");
    Task<(int Code, string Out)> S3cmd(params string[] a) =>
        RunAsync(python, "s3cmd", [Path.Combine(s3cmd, "bin", "s3cmd"), "-c", Path.Combine(work, "s3cfg"), "--no-progress", "--max-retries=1", .. a]);
    Console.WriteLine((await S3cmd("--version")).Out.Trim());
    Check("s3cmd make bucket", (await S3cmd("mb", "s3://s3cmd-bucket")).Code == 0);
    Check("s3cmd list buckets", (await S3cmd("ls")).Out.Contains("s3cmd-bucket", StringComparison.Ordinal));
    Check("s3cmd upload, awkward names", (await S3cmd("put", "--recursive", source + "/", "s3://s3cmd-bucket/names/")).Code == 0);
    Directory.CreateDirectory(Path.Combine(work, "s3cmd-down"));
    Check("s3cmd download", (await S3cmd("get", "--recursive", "s3://s3cmd-bucket/names/", "s3cmd-down/")).Code == 0 && SameTree(source, Path.Combine(work, "s3cmd-down")));
    int before = Uploaded("s3cmd");
    Check("s3cmd sync finds nothing", (await S3cmd("sync", source + "/", "s3://s3cmd-bucket/names/")).Code == 0 && Uploaded("s3cmd") == before);
    Check("s3cmd sync 1100 files", (await S3cmd("sync", many + "/", "s3://s3cmd-bucket/many/")).Code == 0);
    Check("s3cmd list 1100 keys", (await S3cmd("ls", "s3://s3cmd-bucket/many/")).Out.Split('\n', StringSplitOptions.RemoveEmptyEntries).Length == 1100);
    before = Uploaded("s3cmd");
    Check("s3cmd sync 1100 finds nothing", (await S3cmd("sync", many + "/", "s3://s3cmd-bucket/many/")).Code == 0 && Uploaded("s3cmd") == before);
    Check("s3cmd server-side copy", (await S3cmd("cp", "s3://s3cmd-bucket/names/plain.txt", "s3://s3cmd-bucket/copy.txt")).Code == 0
        && (await S3cmd("get", "s3://s3cmd-bucket/copy.txt", "s3cmd-copy.txt")).Code == 0 && SameFile(Path.Combine(source, "plain.txt"), Path.Combine(work, "s3cmd-copy.txt")));
    Check("s3cmd info", (await S3cmd("info", "s3://s3cmd-bucket/copy.txt")).Code == 0 && (await S3cmd("info", "s3://s3cmd-bucket")).Code == 0);
    string large = Large("s3cmd-large.bin", 40);
    before = Uploaded("s3cmd");
    Check("s3cmd multipart upload", (await S3cmd("put", large, "s3://s3cmd-bucket/large.bin")).Code == 0);
    Check("s3cmd one event for multipart", Uploaded("s3cmd") - before == 1);
    Check("s3cmd multipart download", (await S3cmd("get", "s3://s3cmd-bucket/large.bin", "s3cmd-large.down")).Code == 0 && SameFile(large, Path.Combine(work, "s3cmd-large.down")));

    Check("s3cmd delete", (await S3cmd("rm", "--recursive", "--force", "s3://s3cmd-bucket/many/")).Code == 0 && (await S3cmd("ls", "s3://s3cmd-bucket/many/")).Out.Length == 0);
    Check("s3cmd delete one", (await S3cmd("del", "s3://s3cmd-bucket/copy.txt")).Code == 0 && !(await S3cmd("ls", "s3://s3cmd-bucket/")).Out.Contains("copy.txt", StringComparison.Ordinal));
}

async Task PresignedAsync()
{
    Task<(int Code, string Out)> Curl(params string[] a) => RunAsync(curl, "curl", ["-q", "-sS", "--noproxy", "*", "-w", "\n%{http_code}", .. a]);
    var credentials = new AwsCredentials(keys["aws"].Id, keys["aws"].Secret);
    string host = $"127.0.0.1:{server.LocalEndPoint.Port}";

    // The AWS CLI presigns downloads only; the upload link is signed with the library's own signer.
    string Presign(string method, string path, DateTimeOffset at, TimeSpan lifetime) =>
        endpoint + path + "?" + AwsSignatureV4.PresignedQuery(
            credentials, new CredentialScope(at, "us-east-1"), method, path, [], [new("host", host)], lifetime);

    // There already when the aws part ran first.
    await RunAsync(aws, "curl", "s3", "mb", "s3://aws-bucket");

    DateTimeOffset now = DateTimeOffset.UtcNow;
    string file = Path.Combine(source, "plain.txt");
    string put = Presign("PUT", "/aws-bucket/presigned.txt", now, TimeSpan.FromMinutes(5));
    Check("presigned PUT with curl", (await Curl("-T", file, put)).Out.EndsWith("200", StringComparison.Ordinal));
    (int _, string signed) = await RunAsync(aws, "aws", "s3", "presign", "s3://aws-bucket/presigned.txt", "--expires-in", "300");
    string get = signed.Trim();
    Check("presigned GET with curl", (await Curl("-o", "presigned.down", get)).Out.EndsWith("200", StringComparison.Ordinal) && SameFile(file, Path.Combine(work, "presigned.down")));

    async Task Refused(string name, string code, params string[] a)
    {
        (_, string body) = await Curl(a);
        Check(name, body.EndsWith("403", StringComparison.Ordinal) && body.Contains($"<Code>{code}</Code>", StringComparison.Ordinal));
    }

    await Refused("expired URL", "AccessDenied", Presign("GET", "/aws-bucket/presigned.txt", now.AddMinutes(-10), TimeSpan.FromMinutes(1)));
    await Refused("tampered signature", "SignatureDoesNotMatch", get[..^1] + (get[^1] == '0' ? "1" : "0"));
    await Refused("tampered lifetime", "SignatureDoesNotMatch", get.Replace("X-Amz-Expires=300", "X-Amz-Expires=3000", StringComparison.Ordinal));
    await Refused("replayed for another key", "SignatureDoesNotMatch", get.Replace("presigned.txt", "plain.txt", StringComparison.Ordinal));
    await Refused("GET link used to delete", "SignatureDoesNotMatch", "-X", "DELETE", get);
    await Refused("PUT link used to read", "SignatureDoesNotMatch", put);
}

async Task<int> MemoryAsync(long bytes)
{
    var sink = new SinkStore(bytes);
    var provider = new StaticUserProvider([new StaticUser("aws", Storage.Custom(sink, ""))
    {
        AccessKeys = [new AccessKeyConfiguration { AccessKeyId = keys["aws"].Id, SecretAccessKey = keys["aws"].Secret }],
    }]);
    TransferHost host = new(new TransferHostSettings { Authenticator = provider, Limits = new() { MaxFileBytes = bytes } });
    await using S3Server big = S3Server.Start(new S3ServerSettings { Host = host, EndPoint = new IPEndPoint(IPAddress.Loopback, 0) });
    endpoint = $"http://127.0.0.1:{big.LocalEndPoint.Port}";
    string file = Path.Combine(work, "big.bin");
    using (var created = File.Create(file))
    {
        created.SetLength(bytes);
    }

    static double Resident(string field) =>
        double.Parse(File.ReadLines("/proc/self/status").First(l => l.StartsWith(field + ":", StringComparison.Ordinal)).Split(' ', StringSplitOptions.RemoveEmptyEntries)[1], CultureInfo.InvariantCulture) / 1024;

    double baseline = Resident("VmRSS");
    int up = (await RunAsync(aws, "memory", "s3", "cp", file, "s3://memory-bucket/big.bin", "--only-show-errors")).Code;
    double afterUpload = Resident("VmHWM");
    int down = (await RunAsync(curl, "memory", "-q", "-sS", "-f", "--noproxy", "*", "-o", "/dev/null", (await RunAsync(aws, "memory", "s3", "presign", "s3://memory-bucket/big.bin")).Out.Trim())).Code;
    Console.WriteLine($"{bytes >> 30} GiB each way; exit codes {up} and {down}; received {sink.Received} bytes, sent {sink.Sent}");
    Console.WriteLine($"resident before {baseline:F0} MiB, peak after multipart upload {afterUpload:F0} MiB, peak after download {Resident("VmHWM"):F0} MiB");
    return up == 0 && down == 0 && sink.Received == bytes && sink.Sent == bytes ? 0 : 1;
}
