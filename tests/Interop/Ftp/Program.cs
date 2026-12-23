using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Auditing;
using RecursiveAI.OneFileTransfer.Events;
using RecursiveAI.OneFileTransfer.Ftp;
using RecursiveAI.OneFileTransfer.Interop;
using RecursiveAI.OneFileTransfer.Interop.Ftp;
using RecursiveAI.OneFileTransfer.Sessions;
using RecursiveAI.OneFileTransfer.Stores;
using RecursiveAI.OneFileTransfer.Tls;
using RecursiveAI.OneFileTransfer.Users;

// Drives real FTP clients, as black boxes, against FtpServer on loopback:
//   dotnet run --project tests/Interop/Ftp -- [--curl <path>] [--lftp <path>] [--work <directory>] [--serve | --memory <GiB>]
// --memory moves that much each way through a store that keeps nothing and reports the process's peak resident memory.
// Client output is kept under the work directory. All credentials and certificates are made for the run.

// --peer drives our client against an FTP server that peers.sh started (see PeerServers.cs).
if (args.Contains("--peer"))
{
    return await PeerServers.RunAsync(args);
}

// --share serves a folder of local disk for a client a script drives (see LocalShare.cs).
if (args.Contains("--share"))
{
    return await LocalShare.RunAsync(args);
}

// --story runs the release story instead (see ReleaseStory.cs): configured users on local disk and S3, curl, and our
// client pulling from vsftpd.
if (args.Contains("--story"))
{
    return await ReleaseStory.RunAsync(args);
}

string Option(string name, string fallback) => Array.IndexOf(args, name) is var i and >= 0 && i + 1 < args.Length ? args[i + 1] : fallback;

string curl = Option("--curl", "curl");
string lftp = Option("--lftp", "lftp");
string work = Path.GetFullPath(Option("--work", Path.Combine(Path.GetTempPath(), "ftp-interop")));
if (Directory.Exists(work))
{
    Directory.Delete(work, recursive: true);
}

Directory.CreateDirectory(work);
string password = RandomNumberGenerator.GetHexString(32);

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
Storage storage = InteropTarget.Create(Storage.Local(Path.Combine(work, "files")));
string only = Option("--only", "");
if (only is not ("" or "curl" or "lftp"))
{
    Console.WriteLine("no such part: " + only);
    return 64;
}

Console.WriteLine($"target: {InteropTarget.Name}");
var events = new List<string>();
var audit = new List<AuditEvent>();
var host = new TransferHost(new TransferHostSettings
{
    Authenticator = CallbackAuthenticator.Passwords((name, offered) => SecretComparer.FixedTimeEquals(offered, password) ? new User(name, storage) : null),
    Events = new TransferEvents
    {
        OnUpload = (e, _) =>
        {
            lock (events)
            {
                events.Add(e.Path.Value);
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

await using FtpServer explicitServer = FtpServer.Start(new FtpServerSettings { Host = host, Tls = tls, EndPoint = new IPEndPoint(IPAddress.Loopback, 0) });
await using FtpServer implicitServer = FtpServer.Start(new FtpServerSettings { Host = host, Tls = tls, ImplicitTls = true, EndPoint = new IPEndPoint(IPAddress.Loopback, 0) });

if (args.Contains("--serve"))
{
    Console.WriteLine($"explicit {explicitServer.LocalEndPoint.Port} implicit {implicitServer.LocalEndPoint.Port} password {password} certificate {authority}");
    await Task.Delay(Timeout.Infinite);
}

if (args.Contains("--memory"))
{
    long bytes = long.Parse(Option("--memory", "4"), CultureInfo.InvariantCulture) << 30;
    var sink = new SinkStore(bytes);
    await using FtpServer server = FtpServer.Listen(
        0, tls, CallbackAuthenticator.Passwords((name, _) => new User(name, Storage.Custom(sink, ""))), address: IPAddress.Loopback);
    string big = Path.Combine(work, "big.bin");
    using (var file = File.Create(big))
    {
        file.SetLength(bytes);
    }

    string[] options = ["-q", "-sS", "--ipv4", "--cacert", authority, "--ssl-reqd", "--user", $"memory:{password}"];
    string target = $"ftp://localhost:{server.LocalEndPoint.Port}/big.bin";
    double baseline = ProcessMemory.Read("VmRSS");
    int up = (await RunAsync(curl, [.. options, "-T", big, target], Path.Combine(work, "memory.log"))).Code;
    double afterUpload = ProcessMemory.Read("VmHWM");
    int down = (await RunAsync(curl, [.. options, "-o", "/dev/null", target], Path.Combine(work, "memory.log"))).Code;
    Console.WriteLine($"{bytes >> 30} GiB each way; curl exit codes {up} and {down}; stored {sink.Received} bytes");
    Console.WriteLine($"resident before {baseline:F0} MiB, peak after upload {afterUpload:F0} MiB, peak after download {ProcessMemory.Read("VmHWM"):F0} MiB");
    return up == 0 && down == 0 && sink.Received == bytes ? 0 : 1;
}

int failures = 0;
byte[] content = RandomNumberGenerator.GetBytes(20 * 1024 * 1024);
string source = Path.Combine(work, "source.bin");
File.WriteAllBytes(source, content);
string empty = Path.Combine(work, "empty");
File.WriteAllBytes(empty, []);

foreach (bool isImplicit in new[] { false, true })
{
    int port = (isImplicit ? implicitServer : explicitServer).LocalEndPoint.Port;
    string mode = isImplicit ? "implicit" : "explicit";
    if (only is "" or "curl")
    {
        await CurlAsync(mode, port, isImplicit);
    }

    if (only is "" or "lftp")
    {
        await LftpAsync(mode, port, isImplicit);
    }
}

Console.WriteLine(failures == 0 ? "all checks passed" : $"{failures} checks FAILED");
return failures == 0 ? 0 : 1;

async Task CurlAsync(string mode, int port, bool isImplicit)
{
    string user = $"curl-{mode}";
    string url = $"{(isImplicit ? "ftps" : "ftp")}://localhost:{port}/";
    string log = Path.Combine(work, user + ".log");
    string[] common = ["-q", "-sS", "-v", "--ipv4", "--cacert", authority, "--ssl-reqd", "--user", $"{user}:{password}", "--max-time", "120"];
    Task<(int Code, string Out)> Curl(params string[] more) => RunAsync(curl, [.. common, .. more], log);
    string local = Path.Combine(work, user + ".out");

    Console.WriteLine($"curl, {mode} FTPS: {(await RunAsync(curl, ["--version"], log)).Out.Split('\n')[0]}");
    Check("upload", (await Curl("-T", source, url + "a.bin")).Code == 0 && await StoredAsync(user, "a.bin", content));
    (int code, string output) = await Curl(url);
    Check("list (LIST)", code == 0 && output.Contains(" a.bin", StringComparison.Ordinal));
    (code, output) = await Curl("--list-only", url);
    Check("list (NLST)", code == 0 && output.Contains("a.bin", StringComparison.Ordinal));
    (code, output) = await Curl("--request", "MLSD", url);
    Check("list (MLSD)", code == 0 && output.Contains("type=file;", StringComparison.Ordinal));
    Check("download", (await Curl("-o", local, url + "a.bin")).Code == 0 && File.ReadAllBytes(local).AsSpan().SequenceEqual(content));
    File.WriteAllBytes(local, content.AsSpan(0, 7_000_000).ToArray());
    Check("resume download", (await Curl("-C", "-", "-o", local, url + "a.bin")).Code == 0 && File.ReadAllBytes(local).AsSpan().SequenceEqual(content));

    // Cut an upload off by killing the client, then let it carry on.
    await KilledAsync(curl, [.. common, "--limit-rate", "4M", "-T", source, url + "cut.bin"], log);
    Check("a killed upload is not published", await new StoredFiles(storage, user).StatAsync("cut.bin") is null && !Uploaded("/cut.bin", user));
    long? kept = await KeptAsync(user, "cut.bin");
    Check($"a killed upload is kept ({kept} bytes)", kept is > 0);
    Check("resume upload", (await Curl("-C", "-", "-T", source, url + "cut.bin")).Code == 0 && await StoredAsync(user, "cut.bin", content));

    Check("TLS 1.2 upload and download", (await Curl("--tls-max", "1.2", "-T", source, url + "tls12.bin")).Code == 0 && await StoredAsync(user, "tls12.bin", content)
        && (await Curl("--tls-max", "1.2", "-o", local, url + "tls12.bin")).Code == 0 && File.ReadAllBytes(local).AsSpan().SequenceEqual(content));
    Check("empty upload", (await Curl("-T", empty, url + "empty")).Code == 0 && await StoredAsync(user, "empty", []));
    File.Delete(local);
    (code, _) = await Curl("-o", local, url + "empty");
    Check("empty download", code == 0 && (!File.Exists(local) || new FileInfo(local).Length == 0));
    Check("active mode", (await Curl("--ftp-port", "127.0.0.1", "-T", source, url + "active.bin")).Code == 0 && await StoredAsync(user, "active.bin", content));
    (code, _) = await Curl("--quote", "RNFR a.bin", "--quote", "RNTO b.bin", url);
    Check("rename", code == 0 && await StoredAsync(user, "b.bin", content));
    (code, _) = await Curl("--quote", "DELE b.bin", url);
    Check("delete", code == 0 && await new StoredFiles(storage, user).StatAsync("b.bin") is null);

    // What must be refused, with the reply the client was given.
    async Task RefusedAsync(string what, string reply, Func<Task<(int Code, string Out)>> attempt)
    {
        long from = new FileInfo(log).Length;
        int status = (await attempt()).Code;
        string? seen = File.ReadAllText(log)[(int)from..].Split('\n').LastOrDefault(line => line.StartsWith("< " + reply, StringComparison.Ordinal));
        Check($"refused {what}: {seen?[2..].TrimEnd()} (exit {status})", status != 0 && seen is not null);
    }

    if (!isImplicit)
    {
        await RefusedAsync("plaintext login", "530", () => RunAsync(curl, ["-q", "-sS", "-v", "--ipv4", "--user", $"{user}:{password}", "--max-time", "30", url], log));
    }

    await RefusedAsync("PORT to another address", "504", () => Curl("--ftp-port", "127.0.0.2", url));
    await RefusedAsync("path escape", "550", () => Curl("--quote", "DELE ../curl-explicit/tls12.bin", url));
}

async Task LftpAsync(string mode, int port, bool isImplicit)
{
    string user = $"lftp-{mode}";
    string log = Path.Combine(work, user + ".log");
    string local = Path.Combine(work, user + ".out");
    string setup = $"""
        set cmd:fail-exit yes
        set net:max-retries 1
        set net:timeout 20
        set ssl:ca-file "{authority}"
        set ssl:verify-certificate yes
        set ftp:ssl-force yes
        set ftp:ssl-protect-data yes
        set ftp:ssl-protect-list yes
        set xfer:clobber yes
        debug -o "{log}.protocol" 5
        open -u {user},{password} {(isImplicit ? "ftps" : "ftp")}://localhost:{port}

        """;
    async Task<(int Code, string Out)> Lftp(string commands)
    {
        string script = Path.Combine(work, user + ".lftp");
        File.WriteAllText(script, setup + commands + "\n");
        return await RunAsync(lftp, ["-f", script], log);
    }

    Console.WriteLine($"lftp, {mode} FTPS: {(await RunAsync(lftp, ["--version"], log)).Out.Split('\n')[0]}");
    Check("upload", (await Lftp($"put \"{source}\" -o a.bin")).Code == 0 && await StoredAsync(user, "a.bin", content));
    (int code, string output) = await Lftp("ls");
    Check("list (ls)", code == 0 && output.Contains(" a.bin", StringComparison.Ordinal));
    (code, output) = await Lftp("cls -l --block-size=1\nrecls -1");
    Check("list (cls)", code == 0 && output.Contains("a.bin", StringComparison.Ordinal));
    Check("download", (await Lftp($"get a.bin -o \"{local}\"")).Code == 0 && File.ReadAllBytes(local).AsSpan().SequenceEqual(content));
    File.WriteAllBytes(local, content.AsSpan(0, 7_000_000).ToArray());
    Check("resume download", (await Lftp($"get -c a.bin -o \"{local}\"")).Code == 0 && File.ReadAllBytes(local).AsSpan().SequenceEqual(content));

    string slow = Path.Combine(work, user + ".slow");
    File.WriteAllText(slow, setup + $"set net:limit-rate 4000000\nput \"{source}\" -o cut.bin\n");
    await KilledAsync(lftp, ["-f", slow], log);
    Check("a killed upload is not published", await new StoredFiles(storage, user).StatAsync("cut.bin") is null && !Uploaded("/cut.bin", user));
    long? kept = await KeptAsync(user, "cut.bin");
    Check($"a killed upload is kept ({kept} bytes)", kept is > 0);
    Check("resume upload", (await Lftp($"put -c \"{source}\" -o cut.bin")).Code == 0 && await StoredAsync(user, "cut.bin", content));

    Check("TLS 1.2 upload", (await Lftp($"set ssl:priority \"NORMAL:-VERS-TLS1.3\"\nput \"{source}\" -o tls12.bin")).Code == 0 && await StoredAsync(user, "tls12.bin", content));
    Check("empty upload", (await Lftp($"put \"{empty}\" -o empty")).Code == 0 && await StoredAsync(user, "empty", []));
    File.Delete(local);
    (code, _) = await Lftp($"get empty -o \"{local}\"");
    Check("empty download", code == 0 && File.Exists(local) && new FileInfo(local).Length == 0);
    Check("active mode", (await Lftp($"set ftp:passive-mode no\nput \"{source}\" -o active.bin")).Code == 0 && await StoredAsync(user, "active.bin", content));
    Check("rename", (await Lftp("mv a.bin b.bin")).Code == 0 && await StoredAsync(user, "b.bin", content));
    Check("delete", (await Lftp("rm b.bin")).Code == 0 && await new StoredFiles(storage, user).StatAsync("b.bin") is null);
    Check("directories", (await Lftp("mkdir d\ncd d\nput \"" + empty + "\" -o f\nrm f\ncd ..\nrmdir d")).Code == 0);
}

void Check(string what, bool passed)
{
    failures += passed ? 0 : 1;
    Console.WriteLine($"  {(passed ? "ok  " : "FAIL")} {what}");
}

bool Uploaded(string path, string user)
{
    lock (audit)
    {
        return audit.Any(a => a.UserName == user && a.Path == path && a.Action == AuditAction.Upload && a.Outcome == AuditOutcome.Succeeded);
    }
}

Task<bool> StoredAsync(string user, string name, byte[] expected) => new StoredFiles(storage, user).HoldsAsync(name, expected);

async Task<long?> KeptAsync(string user, string name)
{
    StorageLocation location = storage.Resolve(user);
    return location.Store is IResumableFileStore resumable
        ? await resumable.GetSuspendedLengthAsync(location.Root.Combine(VirtualPath.ParseRelative(name)), user)
        : null;
}

ProcessStartInfo Start(string program, string[] arguments)
{
    var start = new ProcessStartInfo(program, arguments) { RedirectStandardOutput = true, RedirectStandardError = true, WorkingDirectory = work };

    // The clients must not pick up anyone's own settings.
    start.Environment["HOME"] = work;
    start.Environment["LFTP_HOME"] = Path.Combine(work, "lftp-home");
    return start;
}

async Task<(int Code, string Out)> RunAsync(string program, string[] arguments, string log)
{
    using var process = Process.Start(Start(program, arguments))!;
    Task<string> output = process.StandardOutput.ReadToEndAsync();
    Task<string> errors = process.StandardError.ReadToEndAsync();
    using var limit = new CancellationTokenSource(TimeSpan.FromMinutes(3));
    try
    {
        await process.WaitForExitAsync(limit.Token);
    }
    catch (OperationCanceledException)
    {
        process.Kill();
        await process.WaitForExitAsync();
    }

    File.AppendAllText(log, $"$ {string.Join(' ', arguments).Replace(password, "***", StringComparison.Ordinal)}\n{(await errors).Replace(password, "***", StringComparison.Ordinal)}exit {process.ExitCode}\n");
    return (process.ExitCode, await output);
}

// Starts a transfer and kills the client half way through it.
async Task KilledAsync(string program, string[] arguments, string log)
{
    using var process = Process.Start(Start(program, arguments))!;
    Task<string> output = process.StandardOutput.ReadToEndAsync();
    Task<string> errors = process.StandardError.ReadToEndAsync();
    await Task.Delay(TimeSpan.FromSeconds(2.5));
    process.Kill();
    await process.WaitForExitAsync();
    File.AppendAllText(log, $"$ killed: {string.Join(' ', arguments).Replace(password, "***", StringComparison.Ordinal)}\n{(await errors).Replace(password, "***", StringComparison.Ordinal)}");
    await output;

    // Give the server a moment to see the connections close.
    await Task.Delay(TimeSpan.FromSeconds(1));
}
