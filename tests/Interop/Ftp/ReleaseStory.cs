using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using RecursiveAI.OneFileTransfer.Auditing;
using RecursiveAI.OneFileTransfer.Clients;
using RecursiveAI.OneFileTransfer.Events;
using RecursiveAI.OneFileTransfer.Ftp;
using RecursiveAI.OneFileTransfer.Sessions;
using RecursiveAI.OneFileTransfer.Stores;
using RecursiveAI.OneFileTransfer.Tls;
using RecursiveAI.OneFileTransfer.Users;

namespace RecursiveAI.OneFileTransfer.Interop.Ftp;

/// <summary>
/// The whole FTP story in one run: a server with users from configuration, one whose files go to a local directory and one
/// whose files go to an S3 prefix; curl against it over explicit and implicit FTPS; and our client pulling a file from
/// another FTPS server straight into the S3 prefix.
/// <code>
/// dotnet run --project tests/Interop/Ftp -- --story --minio &lt;path&gt; [--vsftpd &lt;path&gt;] [--curl &lt;path&gt;] [--work &lt;directory&gt;] [--serve]
/// </code>
/// With <c>--serve</c> the server and MinIO stay up for another client, after writing how to reach them to
/// <c>&lt;work&gt;/server.env</c>; audit records are then printed. All credentials and certificates are made for the run.
/// </summary>
internal static class ReleaseStory
{
    private const string Bucket = "release-story";
    private const string AccessKey = "test-access-key";
    private const string SecretKey = "test-secret-key-not-a-real-one";

    private static int _failures;

    public static async Task<int> RunAsync(string[] args)
    {
        string Option(string name, string fallback) =>
            Array.IndexOf(args, name) is var i and >= 0 && i + 1 < args.Length ? args[i + 1] : fallback;

        string curl = Option("--curl", "curl");
        string minio = Option("--minio", "");
        string vsftpd = Option("--vsftpd", "");
        bool serve = args.Contains("--serve");
        if (!serve && (minio.Length == 0 || vsftpd.Length == 0))
        {
            Console.Error.WriteLine("--story needs --minio <path> and, unless serving, --vsftpd <path>");
            return 64;
        }

        string work = Path.GetFullPath(Option("--work", Path.Combine(Path.GetTempPath(), "ftp-story")));
        if (Directory.Exists(work))
        {
            Directory.Delete(work, recursive: true);
        }

        string files = Directory.CreateDirectory(Path.Combine(work, "files")).FullName;

        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using X509Certificate2 certificate = SelfSigned(key);
        string authority = Path.Combine(work, "test-certificate.pem");
        File.WriteAllText(authority, certificate.ExportCertificatePem());
        using TlsSettings tls = TlsSettings.FromPem(certificate.ExportCertificatePem(), key.ExportPkcs8PrivateKeyPem());

        int minioPort = FreePorts(1);
        // Serving, sam's files are on the target the environment names, which whoever calls has started.
        using Process? minioServer = serve ? null : StartMinio(minio, Path.Combine(work, "minio"), minioPort);
        try
        {
            if (minioServer is not null)
            {
                await WaitUntilListeningAsync(minioServer, minioPort);
            }

            var endpoint = new Uri($"http://127.0.0.1:{minioPort}");
            string[] signed = ["-q", "-sS", "--fail", "--aws-sigv4", "aws:amz:us-east-1:s3", "--user", $"{AccessKey}:{SecretKey}"];

            // MinIO listens before it is ready, and answers 503 until then.
            if (!serve && (await RunAsync(curl, work, [.. signed, "--retry", "20", "--retry-delay", "1", "-X", "PUT", $"{endpoint}{Bucket}"])).Code != 0)
            {
                Console.Error.WriteLine("the bucket could not be made");
                return 1;
            }

            var settings = new S3ClientSettings
            {
                Endpoint = endpoint,
                Region = "us-east-1",
                Credentials = AwsCredentialProviders.Static(AccessKey, SecretKey),
                AllowInsecureHttp = true,
            };
            var s3 = Storage.S3(Bucket, settings: settings);
            var targets = new Dictionary<string, Storage>
            {
                ["disk"] = Storage.Local(files),
                ["s3"] = serve ? InteropTarget.Create(Storage.Local(files)) : s3,
            };

            // The users come from a JSON configuration, as an application would ship it.
            string password = RandomNumberGenerator.GetHexString(32);
            string usersFile = Path.Combine(work, "users.json");
            File.WriteAllText(usersFile, $$"""
                {
                  "users": [
                    { "name": "lena", "passwordHash": "{{PasswordHash.Create(password)}}", "storage": "disk" },
                    { "name": "sam", "passwordHash": "{{PasswordHash.Create(password)}}", "storage": "s3" }
                  ]
                }
                """);
            var users = StaticUserProvider.FromJsonFile(usersFile, targets);

            ValueTask OnUpload(UploadEvent upload, CancellationToken cancellationToken)
            {
                Console.WriteLine($"  onUpload {upload.User.Name} {upload.Path}");
                return default;
            }

            await using FtpServer explicitServer = FtpServer.Listen(0, tls, users, OnUpload, IPAddress.Loopback);

            // The one-line form is explicit FTPS; implicit FTPS is a setting.
            await using FtpServer implicitServer = FtpServer.Start(new FtpServerSettings
            {
                Host = new TransferHost(new TransferHostSettings
                {
                    Authenticator = users,
                    Events = new TransferEvents { OnUpload = OnUpload },
                    Audit = serve ? Print : null,
                }),
                EndPoint = new IPEndPoint(IPAddress.Loopback, 0),
                Tls = tls,
                ImplicitTls = true,
            });

            if (serve)
            {
                // A second explicit listener that shows its audit trail.
                await using FtpServer audited = FtpServer.Start(new FtpServerSettings
                {
                    Host = new TransferHost(new TransferHostSettings
                    {
                        Authenticator = users,
                        Events = new TransferEvents { OnUpload = OnUpload },
                        Audit = Print,
                    }),
                    EndPoint = new IPEndPoint(IPAddress.Loopback, 0),
                    Tls = tls,
                });
                // A third, behind a relay that can drop the network part way through a transfer.
                const int RelayedPorts = 16;
                int passive = FreePorts(RelayedPorts);
                await using FtpServer relayed = FtpServer.Start(new FtpServerSettings
                {
                    Host = new TransferHost(new TransferHostSettings
                    {
                        Authenticator = users,
                        Events = new TransferEvents { OnUpload = OnUpload },
                        Audit = Print,
                    }),
                    EndPoint = new IPEndPoint(IPAddress.Loopback, 0),
                    Tls = tls,
                    PublicAddress = CuttingRelay.Address,
                    PassivePorts = new PassivePortRange(passive, passive + RelayedPorts - 1),
                });
                string cutFile = Path.Combine(work, "cut");
                using var relay = new CuttingRelay(relayed.LocalEndPoint.Port, passive, RelayedPorts, cutFile);
                string environment = Path.Combine(work, "server.env");
                File.WriteAllText(environment + ".part", $"""
                    EXPLICIT_PORT={audited.LocalEndPoint.Port}
                    IMPLICIT_PORT={implicitServer.LocalEndPoint.Port}
                    RELAY_PORT={relay.ControlPort}
                    CUT_FILE={cutFile}
                    PASSWORD={password}
                    CERTIFICATE={authority}
                    FILES={files}

                    """);
                File.Move(environment + ".part", environment);
                Console.WriteLine($"serving; see {environment}");
                await StopRequestedAsync();
                return 0;
            }

            var bucket = new S3Client(settings);
            byte[] content = RandomNumberGenerator.GetBytes(12 * 1024 * 1024 + 3); // Over one S3 part.
            string source = Path.Combine(work, "source.bin");
            File.WriteAllBytes(source, content);
            Console.WriteLine((await RunAsync(curl, work, ["--version"])).Out.Split('\n')[0]);

            foreach (bool isImplicit in new[] { false, true })
            {
                string mode = isImplicit ? "implicit" : "explicit";
                string url = $"{(isImplicit ? "ftps" : "ftp")}://localhost:{(isImplicit ? implicitServer : explicitServer).LocalEndPoint.Port}/";
                foreach (string user in new[] { "lena", "sam" })
                {
                    string[] common = ["-q", "-sS", "--ipv4", "--cacert", authority, "--ssl-reqd", "--user", $"{user}:{password}", "--max-time", "120"];
                    Task<(int Code, string Out, string Error)> Curl(params string[] more) => RunAsync(curl, work, [.. common, .. more]);
                    string name = mode + ".bin";
                    var upload = await Curl("-T", source, url + name);
                    bool stored = user == "lena"
                        ? File.Exists(Path.Combine(files, "lena", name)) && Same(File.ReadAllBytes(Path.Combine(files, "lena", name)), content)
                        : Same(await ReadAsync(bucket, "sam/" + name), content);
                    Check($"{user}, {mode} FTPS: upload, found in {(user == "lena" ? "files/lena/" : $"s3://{Bucket}/sam/")}", upload.Code == 0 && stored);
                    var list = await Curl(url);
                    Check($"{user}, {mode} FTPS: list", list.Code == 0 && list.Out.Contains(" " + name, StringComparison.Ordinal));
                    string back = Path.Combine(work, $"{user}-{name}");
                    var download = await Curl("-o", back, url + name);
                    Check($"{user}, {mode} FTPS: download", download.Code == 0 && Same(File.ReadAllBytes(back), content));
                }
            }

            string[] expectedFiles = ["lena/explicit.bin", "lena/implicit.bin"];
            string[] expectedKeys = ["sam/explicit.bin", "sam/implicit.bin"];
            Check("the local directory holds lena's files and nothing else", LocalFiles(files).SequenceEqual(expectedFiles));
            Check("the bucket holds sam's files and nothing else", (await KeysAsync(bucket)).SequenceEqual(expectedKeys));

            // sam reaches for lena's file from below sam's own root.
            string[] asSam = ["-q", "-sS", "-v", "--ipv4", "--cacert", authority, "--ssl-reqd", "--user", $"sam:{password}"];
            var climb = await RunAsync(curl, work, [.. asSam, "--quote", "DELE ../lena/explicit.bin", $"ftp://localhost:{explicitServer.LocalEndPoint.Port}/"]);
            string refusal = Replies(climb.Error).LastOrDefault(l => l.StartsWith('5')) ?? "";
            Check($"traversal DELE ../lena/explicit.bin refused: {refusal}",
                climb.Code != 0 && refusal.Length > 0 && LocalFiles(files).SequenceEqual(expectedFiles));

            var clear = await RunAsync(curl, work,
                ["-q", "-sS", "-v", "--ipv4", "--user", $"sam:{password}", $"ftp://localhost:{explicitServer.LocalEndPoint.Port}/"]);
            refusal = Replies(clear.Error).LastOrDefault(l => l.StartsWith('5')) ?? "";
            Check($"plaintext login refused: {refusal}",
                clear.Code != 0 && refusal.Length > 0 && !clear.Error.Contains("> PASS", StringComparison.Ordinal));

            await PullAsync(vsftpd, work, certificate, key, s3, bucket, async (name, back) =>
                (await RunAsync(curl, work,
                    ["-q", "-sS", "--ipv4", "--cacert", authority, "--ssl-reqd", "--user", $"sam:{password}", "-o", back,
                        $"ftp://localhost:{explicitServer.LocalEndPoint.Port}/{name}"])).Code == 0);

            Console.WriteLine(_failures == 0 ? "all checks passed" : $"{_failures} checks FAILED");
            return _failures == 0 ? 0 : 1;
        }
        finally
        {
            minioServer?.Kill(entireProcessTree: true);
            minioServer?.WaitForExit(5000);
        }
    }

    // A partner's server (vsftpd, unprivileged, anonymous logins only), and our client pulling from it into sam's prefix.
    private static async Task PullAsync(
        string vsftpd,
        string work,
        X509Certificate2 certificate,
        ECDsa key,
        Storage s3,
        S3Client bucket,
        Func<string, string, Task<bool>> downloadAsSam)
    {
        string directory = Path.Combine(work, "partner");
        string root = Directory.CreateDirectory(Path.Combine(directory, "root")).FullName;
        Directory.CreateDirectory(Path.Combine(directory, "empty"));
        File.WriteAllText(Path.Combine(directory, "cert.pem"), certificate.ExportCertificatePem() + "\n");
        File.WriteAllText(Path.Combine(directory, "key.pem"), key.ExportPkcs8PrivateKeyPem() + "\n");
        byte[] content = RandomNumberGenerator.GetBytes(20 * 1024 * 1024 + 7);
        File.WriteAllBytes(Path.Combine(root, "partner.bin"), content);

        const int PassivePorts = 8;
        int port = FreePorts(1);
        int passive = FreePorts(PassivePorts);
        string configuration = Path.Combine(directory, "vsftpd.conf");

        // vsftpd.conf(5) documents each option; require_ssl_reuse is its default, spelled out.
        File.WriteAllLines(configuration,
        [
            "listen=YES", "listen_address=127.0.0.1", $"listen_port={port}", "background=NO", "run_as_launching_user=YES",
            "anonymous_enable=YES", "local_enable=NO", "anon_world_readable_only=NO", $"ftp_username={Environment.UserName}",
            $"anon_root={root}", $"secure_chroot_dir={directory}/empty",
            $"pasv_min_port={passive}", $"pasv_max_port={passive + PassivePorts - 1}",
            "ssl_enable=YES", "allow_anon_ssl=YES", "force_anon_logins_ssl=YES", "force_anon_data_ssl=YES", "require_ssl_reuse=YES",
            $"rsa_cert_file={directory}/cert.pem", $"rsa_private_key_file={directory}/key.pem", "ssl_ciphers=HIGH",
            "xferlog_enable=YES", $"vsftpd_log_file={directory}/vsftpd.log",
        ]);
        using Process server = Process.Start(new ProcessStartInfo(vsftpd, [configuration]))!;
        try
        {
            await WaitUntilListeningAsync(server, port);
            await using FtpClient client = await FtpClient.ConnectAsync(new FtpClientSettings
            {
                Host = "localhost",
                Port = port,
                TrustedRoots = [certificate],
            });
            TransferResult result = await client.DownloadAsync("partner.bin", s3.Resolve("sam"));
            byte[] stored = await ReadAsync(bucket, "sam/partner.bin");
            string sent = Convert.ToHexStringLower(SHA256.HashData(content));
            string got = Convert.ToHexStringLower(SHA256.HashData(stored));
            Check($"pulled {result.Length} bytes from vsftpd into s3://{Bucket}/sam/partner.bin, SHA-256 {got}", got == sent);
            string back = Path.Combine(work, "pulled-back.bin");
            Check("sam downloads the pulled file from our server", await downloadAsSam("partner.bin", back) && Same(File.ReadAllBytes(back), content));
        }
        finally
        {
            server.Kill(entireProcessTree: true);
            server.WaitForExit(5000);
        }
    }

    // Interrupt and terminate end the serving so that the finally block stops MinIO.
    private static async Task StopRequestedAsync()
    {
        var stop = new TaskCompletionSource();
        void Handle(PosixSignalContext context)
        {
            context.Cancel = true;
            stop.TrySetResult();
        }

        using var terminate = PosixSignalRegistration.Create(PosixSignal.SIGTERM, Handle);
        using var interrupt = PosixSignalRegistration.Create(PosixSignal.SIGINT, Handle);
        await stop.Task;
    }

    private static void Print(AuditEvent record) =>
        Console.WriteLine($"  audit {record.Action} {record.Outcome} user={record.UserName} path={record.Path} bytes={record.Bytes} {record.Detail}");

    private static void Check(string what, bool passed)
    {
        _failures += passed ? 0 : 1;
        Console.WriteLine($"{(passed ? "ok  " : "FAIL")} {what}");
    }

    private static bool Same(byte[] left, byte[] right) => left.AsSpan().SequenceEqual(right);

    private static IEnumerable<string> Replies(string verbose) =>
        verbose.Split('\n').Where(l => l.StartsWith("< ", StringComparison.Ordinal)).Select(l => l[2..].Trim());

    private static IEnumerable<string> LocalFiles(string directory) =>
        Directory.EnumerateFiles(directory, "*", SearchOption.AllDirectories)
            .Select(f => Path.GetRelativePath(directory, f).Replace('\\', '/'))
            .Order(StringComparer.Ordinal);

    private static async Task<IEnumerable<string>> KeysAsync(S3Client bucket) =>
        (await bucket.ListObjectsAsync(Bucket)).Items.Select(item => item.Key).Order(StringComparer.Ordinal).ToList();

    private static async Task<byte[]> ReadAsync(S3Client bucket, string key)
    {
        try
        {
            await using Stream source = await bucket.GetObjectAsync(Bucket, key);
            var copy = new MemoryStream();
            await source.CopyToAsync(copy);
            return copy.ToArray();
        }
        catch (PathNotFoundException)
        {
            return [];
        }
    }

    private static X509Certificate2 SelfSigned(ECDsa key)
    {
        var request = new CertificateRequest("CN=localhost", key, HashAlgorithmName.SHA256);
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName("localhost");
        names.AddIpAddress(IPAddress.Loopback);
        request.CertificateExtensions.Add(names.Build());
        return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(1));
    }

    private static Process StartMinio(string binary, string data, int port)
    {
        Directory.CreateDirectory(Path.Combine(data, "files"));
        var start = new ProcessStartInfo(
            binary,
            ["server", "--quiet", "--address", $"127.0.0.1:{port}", "--certs-dir", Path.Combine(data, "certs"), Path.Combine(data, "files")])
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        start.Environment["HOME"] = data;
        start.Environment["MINIO_ROOT_USER"] = AccessKey;
        start.Environment["MINIO_ROOT_PASSWORD"] = SecretKey;
        start.Environment["MINIO_SITE_REGION"] = "us-east-1";
        start.Environment["MINIO_BROWSER"] = "off";
        start.Environment["MINIO_UPDATE"] = "off";
        Process process = Process.Start(start)!;
        process.BeginOutputReadLine();
        process.BeginErrorReadLine();
        return process;
    }

    private static int FreePorts(int count)
    {
        var used = IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpListeners().Select(e => e.Port).ToHashSet();
        while (true)
        {
            // Below the ephemeral range, so that connections made meanwhile do not take one.
            int first = RandomNumberGenerator.GetInt32(20000, 32000);
            if (Enumerable.Range(first, count).All(port => !used.Contains(port)))
            {
                return first;
            }
        }
    }

    private static async Task WaitUntilListeningAsync(Process process, int port)
    {
        var clock = Stopwatch.StartNew();
        while (!process.HasExited && clock.Elapsed < TimeSpan.FromSeconds(30))
        {
            if (IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpListeners().Any(e => e.Port == port))
            {
                return;
            }

            await Task.Delay(50);
        }

        throw new InvalidOperationException("A test server did not start listening.");
    }

    private static async Task<(int Code, string Out, string Error)> RunAsync(string program, string work, string[] arguments)
    {
        var start = new ProcessStartInfo(program, arguments) { RedirectStandardOutput = true, RedirectStandardError = true, WorkingDirectory = work };
        start.Environment["HOME"] = work; // The clients must not pick up anyone's own settings.
        using var process = Process.Start(start)!;
        Task<string> output = process.StandardOutput.ReadToEndAsync();
        Task<string> errors = process.StandardError.ReadToEndAsync();
        await process.WaitForExitAsync();
        return (process.ExitCode, await output, await errors);
    }
}
