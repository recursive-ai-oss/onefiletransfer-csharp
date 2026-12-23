using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Interop;
using RecursiveAI.OneFileTransfer.Auditing;
using RecursiveAI.OneFileTransfer.Events;
using RecursiveAI.OneFileTransfer.Sessions;
using RecursiveAI.OneFileTransfer.Stores;
using RecursiveAI.OneFileTransfer.Tls;
using RecursiveAI.OneFileTransfer.Users;
using RecursiveAI.OneFileTransfer.WebDav;
using RecursiveAI.OneFileTransfer.WebDav.Interop;

// Drives real WebDAV clients, as black boxes, against WebDavServer over TLS on loopback:
//   dotnet run --project tests/Interop/WebDav -- [--curl <path>] [--cadaver <path>] [--rclone <path>] [--work <directory>]
//       [--s3 <loopback endpoint> | --serve | --memory <GiB>]
// tools/fetch-webdav-clients.sh fetches cadaver and rclone. --s3 repeats the round trips onto an S3 server started by
// tools/run-s3-peer.sh. --memory lists 50,000 entries, moves that much each way and fills a user's property budget, and
// reports the process's peak resident memory. Client output is kept under the work directory. All credentials and
// certificates are made for the run.

// --desktop serves a share for a client driven by hand (see DesktopShare.cs).
if (args.Contains("--desktop"))
{
    return await DesktopShare.RunAsync(args);
}

string Option(string name, string fallback) => Array.IndexOf(args, name) is var i and >= 0 && i + 1 < args.Length ? args[i + 1] : fallback;

string curl = Option("--curl", "curl");
string cadaver = Option("--cadaver", "cadaver");
string rclone = Option("--rclone", "rclone");
string s3 = Option("--s3", "");
string work = Path.GetFullPath(Option("--work", Path.Combine(Path.GetTempPath(), "webdav-interop")));
if (Directory.Exists(work))
{
    Directory.Delete(work, recursive: true);
}

// The clients get a home of their own, so that nothing of the person running this is read or written.
string home = Path.Combine(work, "home");
string data = Path.Combine(work, "data");
Directory.CreateDirectory(home);
Directory.CreateDirectory(data);
string password = RandomNumberGenerator.GetHexString(32);
const string S3AccessKey = "test-access-key";
const string S3SecretKey = "test-secret-key-not-a-real-one";

// A self-signed certificate for loopback that the clients are told to trust.
using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
var request = new CertificateRequest("CN=localhost", key, HashAlgorithmName.SHA256);
var names = new SubjectAlternativeNameBuilder();
names.AddDnsName("localhost");
names.AddIpAddress(IPAddress.Loopback);
request.CertificateExtensions.Add(names.Build());
using X509Certificate2 certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(1));
string authority = Path.Combine(work, "test-certificate.pem");
File.WriteAllText(authority, certificate.ExportCertificatePem());
using TlsSettings tls = TlsSettings.FromPem(certificate.ExportCertificatePem(), key.ExportPkcs8PrivateKeyPem());

// Local disk below the work directory, or the target the environment names (../Shared/InteropTarget.cs).
Storage local = InteropTarget.Create(Storage.Local(Path.Combine(data, "{user}")));
string only = Option("--only", "");
if (only is not ("" or "curl" or "cadaver" or "rclone"))
{
    Console.WriteLine("no such part: " + only);
    return 64;
}
Storage? remote = null;
if (s3.Length > 0)
{
    var endpoint = new Uri(s3);
    if (!endpoint.IsLoopback)
    {
        throw new ArgumentException("--s3 only takes a server on this machine.");
    }

    string bucket = "webdav-" + RandomNumberGenerator.GetHexString(12, lowercase: true);
    var made = await RunAsync(
        curl,
        ["-q", "-sS", "--fail", "--aws-sigv4", "aws:amz:us-east-1:s3", "--user", $"{S3AccessKey}:{S3SecretKey}", "-X", "PUT", new Uri(endpoint, bucket).ToString()],
        Path.Combine(work, "s3.log"));
    if (made.Code != 0)
    {
        throw new InvalidOperationException("The bucket could not be made: " + made.Out);
    }

    remote = Storage.S3(bucket, "{user}", new S3ClientSettings
    {
        Endpoint = endpoint,
        Region = "us-east-1",
        Credentials = AwsCredentialProviders.Static(S3AccessKey, S3SecretKey),
    });
}

var audit = new List<AuditEvent>();
var uploads = new List<string>();
var errors = new List<Exception>();
var host = new TransferHost(new TransferHostSettings
{
    Authenticator = CallbackAuthenticator.Passwords((name, offered) => !SecretComparer.FixedTimeEquals(offered, password)
        ? null
        : new User(name, name.StartsWith("s3-", StringComparison.Ordinal) ? remote! : local)
        {
            Permissions = name == "reader" ? Permissions.ReadOnly : Permissions.All,
        }),
    Events = new TransferEvents
    {
        OnUpload = (e, _) =>
        {
            lock (uploads)
            {
                uploads.Add($"{e.User.Name}:{e.Path.Value}");
            }

            return default;
        },
    },
    Audit = record =>
    {
        lock (audit)
        {
            audit.Add(record);
        }
    },
});

await using WebDavServer server = WebDavServer.Start(new WebDavServerSettings
{
    Host = host,
    Tls = tls,
    EndPoint = new IPEndPoint(IPAddress.Loopback, 0),
    OnError = e =>
    {
        lock (errors)
        {
            errors.Add(e);
        }
    },
});
string root = $"https://localhost:{server.LocalEndPoint.Port}";
int failures = 0;

if (args.Contains("--serve"))
{
    Console.WriteLine($"{root} user alice password {password} certificate {authority}");
    await Task.Delay(Timeout.Infinite);
}

if (args.Contains("--memory"))
{
    await MemoryAsync(long.Parse(Option("--memory", "4"), CultureInfo.InvariantCulture) << 30);
    return failures == 0 ? 0 : 1;
}

byte[] content = RandomNumberGenerator.GetBytes((12 * 1024 * 1024) + 17);
string source = Path.Combine(work, "source.bin");
File.WriteAllBytes(source, content);

foreach (string prefix in remote is null ? [""] : new[] { "", "s3-" })
{
    Console.WriteLine(prefix.Length == 0 ? $"{InteropTarget.Name} storage:" : "S3 storage:");
    if (only is "" or "curl")
    {
        await CurlAsync(prefix + "curl");
    }

    if (only is "" or "cadaver")
    {
        await CadaverAsync(prefix + "cadaver");
    }

    if (only is "" or "rclone")
    {
        await RcloneAsync(prefix + "rclone");
    }
}

Console.WriteLine("Refusals:");
await RefusalsAsync();
foreach (Exception error in errors)
{
    Check("no server error: " + error, false);
}

Console.WriteLine(failures == 0 ? "all passed" : $"{failures} failed");
return failures == 0 ? 0 : 1;

async Task<(int Code, string Out)> Curl(string user, string log, params string[] arguments) =>
    await RunAsync(curl, ["-q", "-sS", "--cacert", authority, "--user", $"{user}:{password}", "--max-time", "900", .. arguments], log);

async Task<string> Status(string user, string log, params string[] arguments) =>
    (await Curl(user, log, ["-o", "/dev/null", "-w", "%{http_code}", .. arguments])).Out.Trim();

async Task<bool> StoredAsync(string user, string path, byte[] expected)
{
    Storage storage = user.StartsWith("s3-", StringComparison.Ordinal) ? remote! : local;
    var owner = new User(user, storage);
    VirtualPath full = owner.Root.Combine(VirtualPath.Parse(path));
    if (await owner.Store.StatAsync(full) is not { } entry || entry.Length != expected.Length)
    {
        return false;
    }

    await using Stream stream = await owner.Store.OpenReadAsync(full);
    var copy = new MemoryStream();
    await stream.CopyToAsync(copy);
    return copy.ToArray().AsSpan().SequenceEqual(expected);
}

async Task<bool> GoneAsync(string user, string path)
{
    var owner = new User(user, user.StartsWith("s3-", StringComparison.Ordinal) ? remote! : local);
    return await owner.Store.StatAsync(owner.Root.Combine(VirtualPath.Parse(path))) is null;
}

bool Downloaded(string file) => File.Exists(file) && File.ReadAllBytes(file).AsSpan().SequenceEqual(content);

async Task CurlAsync(string user)
{
    string log = Path.Combine(work, user + ".log");
    string back = Path.Combine(work, user + ".out");
    var version = await Curl(user, log, "-v", "-X", "OPTIONS", root + "/");
    string handshake = version.Out.Split('\n').FirstOrDefault(line => line.Contains("SSL connection using", StringComparison.Ordinal))?.Trim('*', ' ', '\r') ?? "";
    Console.WriteLine($" {(await RunAsync(curl, ["-q", "--version"], log)).Out.Split('\n')[0]}; {handshake}");

    Check("curl mkcol", await Status(user, log, "-X", "MKCOL", root + "/d/") == "201");
    Check("curl upload", await Status(user, log, "-T", source, root + "/d/a.bin") == "201" && await StoredAsync(user, "/d/a.bin", content));
    var list = await Curl(user, log, "-X", "PROPFIND", "-H", "Depth: 1", root + "/d/");
    Check("curl list", list.Code == 0 && list.Out.Contains("<D:href>/d/a.bin</D:href>", StringComparison.Ordinal));
    Check("curl download", (await Curl(user, log, "-o", back, root + "/d/a.bin")).Code == 0 && Downloaded(back));
    Check("curl copy", await Status(user, log, "-X", "COPY", "-H", $"Destination: {root}/d/b.bin", root + "/d/a.bin") == "201"
        && await StoredAsync(user, "/d/b.bin", content) && await StoredAsync(user, "/d/a.bin", content));
    Check("curl move", await Status(user, log, "-X", "MOVE", "-H", $"Destination: {root}/d/c.bin", root + "/d/a.bin") == "201"
        && await StoredAsync(user, "/d/c.bin", content) && await GoneAsync(user, "/d/a.bin"));
    Check("curl delete", await Status(user, log, "-X", "DELETE", root + "/d/c.bin") == "204" && await GoneAsync(user, "/d/c.bin"));
    Check("curl delete collection", await Status(user, log, "-X", "DELETE", root + "/d/") == "204" && await GoneAsync(user, "/d/b.bin"));
}

async Task CadaverAsync(string user)
{
    string log = Path.Combine(work, user + ".log");
    string directory = Path.Combine(work, user);
    Directory.CreateDirectory(directory);
    string netrc = Path.Combine(home, ".netrc");
    File.WriteAllText(netrc, $"machine localhost\nlogin {user}\npassword {password}\n");
    if (!OperatingSystem.IsWindows())
    {
        File.SetUnixFileMode(netrc, UnixFileMode.UserRead | UnixFileMode.UserWrite);
    }

    // cadaver asks about a certificate the system does not trust, and only takes the answer from a terminal, so it runs
    // under script(1); the first line answers. Each step is judged by what the server then holds.
    async Task<(int Code, string Out)> Terminal(string commands) =>
        await RunAsync("script", ["-qec", $"'{cadaver}' '{root}/'", "/dev/null"], log, "y\n" + commands + "\nquit\n", directory);
    async Task<string> Run(string commands) => (await Terminal(commands)).Out;

    Console.WriteLine($" {(await RunAsync(cadaver, ["--version"], log)).Out.Split('\n')[0]}");
    await Run($"mkcol c\nput {source} c/a.bin");
    Check("cadaver mkcol and upload", await StoredAsync(user, "/c/a.bin", content));
    Check("cadaver list", (await Run("ls c")).Contains("a.bin", StringComparison.Ordinal));
    await Run("get c/a.bin got.bin");
    Check("cadaver download", Downloaded(Path.Combine(directory, "got.bin")));
    await Run("copy c/a.bin c/b.bin");
    Check("cadaver copy", await StoredAsync(user, "/c/b.bin", content) && await StoredAsync(user, "/c/a.bin", content));
    await Run("move c/a.bin c/m.bin");
    Check("cadaver move", await StoredAsync(user, "/c/m.bin", content) && await GoneAsync(user, "/c/a.bin"));

    // One session, held open, since cadaver keeps the token. Another client's delete meanwhile shows the lock is real.
    string during = "";
    string session = await HeldAsync(
        ["-qec", $"'{cadaver}' '{root}/'", "/dev/null"],
        "y\nlock c/m.bin\ndiscover c/m.bin\n",
        "Owner:",
        async () => during = await Status(user, log, "-X", "DELETE", root + "/c/m.bin"),
        "unlock c/m.bin\ndiscover c/m.bin\nquit\n",
        directory,
        log);
    Check("cadaver lock, discover, unlock", session.Contains("Locking `c/m.bin': succeeded", StringComparison.Ordinal)
        && session.Contains("Lock token <", StringComparison.Ordinal)
        && session.Contains("Unlocking `c/m.bin': succeeded", StringComparison.Ordinal)
        && session.Contains("no locks found", StringComparison.Ordinal));
    Check($"a delete without the token while cadaver held the lock: {during}", during == "423" && await StoredAsync(user, "/c/m.bin", content));

    await Run("delete c/b.bin\ndelete c/m.bin");
    Check("cadaver delete", await GoneAsync(user, "/c/b.bin") && await GoneAsync(user, "/c/m.bin"));
    await Run("rmcol c");
    Check("cadaver delete collection", await GoneAsync(user, "/c"));
}

async Task<(int Code, string Out)> Rclone(string user, params string[] arguments)
{
    string log = Path.Combine(work, user + ".log");
    var obscured = await RunAsync(rclone, ["obscure", "-"], log, password);
    var environment = new Dictionary<string, string>
    {
        ["RCLONE_CONFIG"] = Path.Combine(work, "rclone.conf"),
        ["RCLONE_CONFIG_DAV_TYPE"] = "webdav",
        ["RCLONE_CONFIG_DAV_URL"] = root,
        ["RCLONE_CONFIG_DAV_VENDOR"] = "other",
        ["RCLONE_CONFIG_DAV_USER"] = user,
        ["RCLONE_CONFIG_DAV_PASS"] = obscured.Out.Trim(),
    };
    return await RunAsync(rclone, ["--ca-cert", authority, "--retries", "1", "--low-level-retries", "1", "-vv", "--dump", "headers", .. arguments], log, environment: environment);
}

async Task RcloneAsync(string user)
{
    string back = Path.Combine(work, user + ".out");
    Console.WriteLine($" {(await RunAsync(rclone, ["version"], Path.Combine(work, user + ".log"), environment: new() { ["RCLONE_CONFIG"] = "/dev/null" })).Out.Split('\n')[0]}");
    Check("rclone mkdir", (await Rclone(user, "mkdir", "dav:r")).Code == 0);
    Check("rclone upload", (await Rclone(user, "copyto", source, "dav:r/a.bin")).Code == 0 && await StoredAsync(user, "/r/a.bin", content));
    var list = await Rclone(user, "lsf", "dav:r");
    Check("rclone list", list.Code == 0 && list.Out.Split('\n').Contains("a.bin"));
    Check("rclone download", (await Rclone(user, "copyto", "dav:r/a.bin", back)).Code == 0 && Downloaded(back));
    var copy = await Rclone(user, "copyto", "dav:r/a.bin", "dav:r/b.bin");
    Check("rclone copy on the server", copy.Code == 0 && copy.Out.Contains("COPY /r/a.bin", StringComparison.Ordinal) && await StoredAsync(user, "/r/b.bin", content));
    var move = await Rclone(user, "moveto", "dav:r/a.bin", "dav:r/m.bin");
    Check("rclone move on the server", move.Code == 0 && move.Out.Contains("MOVE /r/a.bin", StringComparison.Ordinal) && await StoredAsync(user, "/r/m.bin", content) && await GoneAsync(user, "/r/a.bin"));
    Check("rclone delete", (await Rclone(user, "deletefile", "dav:r/b.bin")).Code == 0 && await GoneAsync(user, "/r/b.bin"));
    Check("rclone delete collection", (await Rclone(user, "purge", "dav:r")).Code == 0 && await GoneAsync(user, "/r"));
}

async Task RefusalsAsync()
{
    string log = Path.Combine(work, "refusals.log");
    AuditEvent? Seen(int from, AuditAction action, string user)
    {
        lock (audit)
        {
            return audit.Skip(from).FirstOrDefault(e => e.Action == action && e.Outcome == AuditOutcome.Denied && e.UserName == user);
        }
    }

    // A file beside the user's root, which the request tries to reach.
    File.WriteAllText(Path.Combine(data, "outside.txt"), "not this user's");
    int before = audit.Count;
    var escape = await Curl("curl", log, "--path-as-is", "-w", "\nstatus=%{http_code}", root + "/%2e%2e/outside.txt");
    AuditEvent? denied = Seen(before, AuditAction.ResolvePath, "curl");
    Check($"curl GET /%2e%2e/outside.txt refused: {escape.Out.Trim()}; audit {denied?.Action} {denied?.Outcome} {denied?.Path}",
        escape.Out.Contains("status=403", StringComparison.Ordinal) && !escape.Out.Contains("not this", StringComparison.Ordinal) && denied is not null);

    before = audit.Count;
    var move = await Curl("curl", log, "-w", "status=%{http_code}", "-X", "MOVE", "-H", $"Destination: {root}/%2e%2e/outside.txt", root + "/outside.txt");
    denied = Seen(before, AuditAction.ResolvePath, "curl");
    Check($"curl MOVE to /%2e%2e/ refused: {move.Out.Trim()}; audit {denied?.Action} {denied?.Outcome}", move.Out.Contains("status=403", StringComparison.Ordinal) && denied is not null);

    before = audit.Count;
    var upload = await Rclone("reader", "copyto", source, "dav:denied.bin");
    string? reply = upload.Out.Split('\n').FirstOrDefault(line => line.Contains("403", StringComparison.Ordinal))?.Trim();
    AuditEvent? refused = null;
    lock (audit)
    {
        refused = audit.Skip(before).FirstOrDefault(e => e.Outcome == AuditOutcome.Denied && e.UserName == "reader");
    }

    Check($"rclone upload by a read-only user refused (exit {upload.Code}): {reply}; audit {refused?.Action} {refused?.Outcome} {refused?.Path}",
        upload.Code != 0 && reply is not null && refused is not null && await GoneAsync("reader", "/denied.bin"));
}

// A depth-1 listing of 50,000 files, one large upload and download, and a user's property budget filled.
async Task MemoryAsync(long bytes)
{
    const int Entries = 50_000;
    string log = Path.Combine(work, "memory.log");
    string many = Path.Combine(data, "alice", "many");
    Directory.CreateDirectory(many);
    for (int i = 0; i < Entries; i++)
    {
        File.Create(Path.Combine(many, $"file-{i:d5}.txt")).Dispose();
    }

    // One small round trip first, so that what is loaded once is not counted against what follows.
    Check("warm up", await Status("alice", log, "-X", "PROPFIND", "-H", "Depth: 1", root + "/") == "207");

    async Task Phase(string what, Func<Task<bool>> run)
    {
        GC.Collect();
        File.WriteAllText("/proc/self/clear_refs", "5");
        double before = Memory("VmRSS");
        var clock = Stopwatch.StartNew();
        bool passed = await run();
        Check($"{what}: {clock.Elapsed.TotalSeconds:f1} s, resident {before:f0} MiB before, peak {Memory("VmHWM"):f0} MiB", passed);
    }

    await Phase($"PROPFIND depth 1 of {Entries} files", async () =>
    {
        string listing = Path.Combine(work, "listing.xml");
        var run = await Curl("alice", log, "-o", listing, "-X", "PROPFIND", "-H", "Depth: 1", root + "/many/");
        string xml = File.ReadAllText(listing);
        int responses = (xml.Length - xml.Replace("</D:response>", "", StringComparison.Ordinal).Length) / "</D:response>".Length;
        Console.WriteLine($"    {responses} responses, {xml.Length} characters");
        return run.Code == 0 && responses == Entries + 1;
    });

    string big = Path.Combine(work, "big.bin");
    using (var file = File.Create(big))
    {
        file.SetLength(bytes);
        foreach (long at in new[] { 0, bytes / 2, bytes - 32 })
        {
            file.Position = at;
            file.Write(RandomNumberGenerator.GetBytes(32));
        }
    }

    byte[] sent;
    using (FileStream file = File.OpenRead(big))
    {
        sent = await SHA256.HashDataAsync(file);
    }

    await Phase($"PUT of {bytes >> 30} GiB", async () =>
    {
        bool created = await Status("alice", log, "-T", big, root + "/big.bin") == "201";
        using FileStream file = File.OpenRead(Path.Combine(data, "alice", "big.bin"));
        return created && (await SHA256.HashDataAsync(file)).AsSpan().SequenceEqual(sent);
    });
    File.Delete(big);

    await Phase($"GET of {bytes >> 30} GiB", async () =>
    {
        var run = await RunAsync(
            "/bin/sh",
            ["-c", "\"$0\" -q -sS --cacert \"$1\" --user \"$2\" \"$3\" | sha256sum", curl, authority, $"alice:{password}", root + "/big.bin"],
            log);
        return run.Out.StartsWith(Convert.ToHexStringLower(sent), StringComparison.Ordinal);
    });

    // The largest values, then the smallest properties, which cost the most objects for their text.
    foreach ((string what, string user, string properties) in new[]
    {
        ("4000-character values", "large", $"<a xmlns='x:'>{new string('v', 4000)}</a>"),
        ("32 empty properties each", "small", string.Concat(Enumerable.Range(0, 32).Select(i => $"<p{i} xmlns='x:'/>"))),
    })
    {
        Directory.CreateDirectory(Path.Combine(data, user));
        using var client = new System.Net.Http.HttpClient(new System.Net.Http.SocketsHttpHandler
        {
            SslOptions = { RemoteCertificateValidationCallback = (_, remote, _, _) => remote?.GetCertHashString() == certificate.GetCertHashString() },
            UseProxy = false,
        });
        client.DefaultRequestHeaders.Authorization = new("Basic", Convert.ToBase64String(Encoding.UTF8.GetBytes($"{user}:{password}")));
        for (int i = 0; i < 4000; i++)
        {
            File.Create(Path.Combine(data, user, $"p{i:d4}")).Dispose();
        }

        async Task<string> Patch(string path, string set)
        {
            using var message = new System.Net.Http.HttpRequestMessage(new System.Net.Http.HttpMethod("PROPPATCH"), root + path)
            {
                Content = new System.Net.Http.StringContent($"<propertyupdate xmlns='DAV:'><set><prop>{set}</prop></set></propertyupdate>"),
            };
            using var response = await client.SendAsync(message);
            return await response.Content.ReadAsStringAsync();
        }

        await Patch("/p0000", "<warm xmlns='x:'/>");
        long before = GC.GetTotalMemory(forceFullCollection: true);
        int kept = 0;
        while (kept < 3999 && !(await Patch($"/p{kept + 1:d4}", properties)).Contains(" 507 ", StringComparison.Ordinal))
        {
            kept++;
        }

        long retained = GC.GetTotalMemory(forceFullCollection: true) - before;
        Check($"property budget of 4 MiB, {what}: 507 after {kept} resources, managed heap grew {retained / 1048576.0:f1} MiB", kept is > 0 and < 4000 && retained < 8 << 20);
    }

    foreach (Exception error in errors)
    {
        Check("no server error: " + error, false);
    }
}

static double Memory(string field) =>
    long.Parse(File.ReadLines("/proc/self/status").First(l => l.StartsWith(field, StringComparison.Ordinal)).Split(' ', StringSplitOptions.RemoveEmptyEntries)[1], CultureInfo.InvariantCulture) / 1024.0;

void Check(string what, bool passed)
{
    failures += passed ? 0 : 1;
    Console.WriteLine($"  {(passed ? "ok  " : "FAIL")} {what}");
}

// Runs cadaver under script(1), sends the first commands, waits for the marker, calls between, then sends the rest.
async Task<string> HeldAsync(string[] arguments, string first, string marker, Func<Task> between, string rest, string directory, string log)
{
    var start = Start("script", arguments, directory, null);
    using Process process = Process.Start(start)!;
    var seen = new StringBuilder();
    using var limit = new CancellationTokenSource(TimeSpan.FromMinutes(1));
    await process.StandardInput.WriteAsync(first);
    await process.StandardInput.FlushAsync();
    var buffer = new char[4096];
    try
    {
        while (!seen.ToString().Contains(marker, StringComparison.Ordinal))
        {
            int read = await process.StandardOutput.ReadAsync(buffer, limit.Token);
            if (read == 0)
            {
                break;
            }

            seen.Append(buffer, 0, read);
        }

        await between();
        await process.StandardInput.WriteAsync(rest);
        process.StandardInput.Close();
        seen.Append(await process.StandardOutput.ReadToEndAsync(limit.Token));
        await process.WaitForExitAsync(limit.Token);
    }
    catch (OperationCanceledException)
    {
        process.Kill(entireProcessTree: true);
    }

    await File.AppendAllTextAsync(log, $"$ held session\n{seen}\n".Replace(password, "(password)", StringComparison.Ordinal));
    return seen.ToString();
}

async Task<(int Code, string Out)> RunAsync(
    string program, string[] arguments, string log, string? input = null, string? directory = null, Dictionary<string, string>? environment = null)
{
    var start = Start(program, arguments, directory, environment);

    using Process process = Process.Start(start)!;
    Task<string> output = process.StandardOutput.ReadToEndAsync();
    Task<string> error = process.StandardError.ReadToEndAsync();
    await process.StandardInput.WriteAsync(input ?? "");
    process.StandardInput.Close();
    using var limit = new CancellationTokenSource(TimeSpan.FromMinutes(15));
    try
    {
        await process.WaitForExitAsync(limit.Token);
    }
    catch (OperationCanceledException)
    {
        process.Kill(entireProcessTree: true);
    }

    string all = await output + await error;

    // The password is made for the run, and still does not need to be on disk.
    await File.AppendAllTextAsync(log, $"$ {program} {string.Join(' ', arguments)}\n{input}\n{all}\n".Replace(password, "(password)", StringComparison.Ordinal));
    return (process.ExitCode, all);
}

ProcessStartInfo Start(string program, string[] arguments, string? directory, Dictionary<string, string>? environment)
{
    var start = new ProcessStartInfo(program)
    {
        RedirectStandardInput = true,
        RedirectStandardOutput = true,
        RedirectStandardError = true,
        WorkingDirectory = directory ?? work,
    };
    foreach (string argument in arguments)
    {
        start.ArgumentList.Add(argument);
    }

    foreach (string name in start.Environment.Keys.Where(k => k.EndsWith("_proxy", StringComparison.OrdinalIgnoreCase) || k.StartsWith("RCLONE_", StringComparison.Ordinal)).ToList())
    {
        start.Environment.Remove(name);
    }

    start.Environment["HOME"] = home;
    start.Environment.Remove("XDG_CONFIG_HOME");
    foreach ((string name, string value) in environment ?? [])
    {
        start.Environment[name] = value;
    }

    return start;
}
