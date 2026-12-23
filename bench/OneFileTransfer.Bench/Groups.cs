using System.Diagnostics;
using System.Linq;
using System.Reflection;
using System.Security.Cryptography.X509Certificates;
using System.Threading.Tasks;
using RecursiveAI.OneFileTransfer.Ftp;
using RecursiveAI.OneFileTransfer.S3;
using RecursiveAI.OneFileTransfer.WebDav;

namespace OneFileTransfer.Bench;

internal sealed record Setup(string Work, string Password, string Sshd, string? Minio, bool SshNetAsync)
{
    /// <summary>A directory for one series, holding the certificate.</summary>
    public string SideDirectory(string name)
    {
        string directory = Directory.CreateDirectory(Path.Combine(Work, name)).FullName;
        File.Copy(Path.Combine(Work, "server.pem"), Path.Combine(directory, "server.pem"), overwrite: true);
        File.Copy(Path.Combine(Work, "server.key"), Path.Combine(directory, "server.key"), overwrite: true);
        return directory;
    }
}

/// <summary>A group with whatever has to be stopped when it is done.</summary>
internal sealed class GroupRun(Group group, params IAsyncDisposable[] owned) : IAsyncDisposable
{
    public Group Group => group;

    public async ValueTask DisposeAsync()
    {
        foreach (Side side in group.Sides)
        {
            await side.DisposeAsync();
        }

        foreach (IAsyncDisposable item in owned)
        {
            await item.DisposeAsync();
        }
    }
}

internal static partial class Groups
{
    public static readonly string[] Names = ["ftp", "ftps", "webdav", "sftp-client", "sftp-server", "s3"];

    private static readonly string[] Series = ["ours", "other", "ours-again"];

    public static Task<GroupRun> StartAsync(string name, Setup setup) => name switch
    {
        "ftp" or "ftps" or "webdav" => StartServersAsync(name, setup),
        "s3" => StartS3Async(setup),
#if SFTP_SSH
        "sftp-client" => StartSftpClientAsync(setup),
        "sftp-server" => StartSftpServerAsync(setup),
#endif
        _ => throw new InvalidOperationException($"Build with -p:IncludeSftp=true to run {name}."),
    };

    public static string VersionOf(Type type) =>
        $"{type.Assembly.GetName().Name} {type.Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion}";

    // The server groups: our server against FubarDev's, one client for both.
    private static async Task<GroupRun> StartServersAsync(string protocol, Setup setup)
    {
        using var certificate = X509Certificate2.CreateFromPem(File.ReadAllText(Path.Combine(setup.Work, "server.pem")));
        Tls? tls = protocol == "ftp" ? null : new Tls(X509CertificateLoader.LoadCertificate(certificate.RawData));
        var sides = new List<Side>();
        foreach (string series in Series)
        {
            string kind = series == "other" ? "fubar" : "ours";
            string directory = setup.SideDirectory(series);
            ServerProcess server = await ServerProcess.StartAsync(protocol, kind, directory, setup.Password);
            Func<Task<IBenchClient>> connect = protocol == "webdav"
                ? () => Task.FromResult<IBenchClient>(new WebDavWireClient(server.Port, tls!, Servers.User, setup.Password))
                : async () => await FtpWireClient.ConnectAsync(server.Port, tls, Servers.User, setup.Password);

            // Where a server keeps a user's files is its own business: upload one file and see where it lands.
            await using (IBenchClient probe = await connect())
            {
                await probe.UploadAsync("probe", new byte[1]);
            }

            string root = Path.GetDirectoryName(Directory.GetFiles(Path.Combine(directory, "files"), "probe", SearchOption.AllDirectories).Single())!;
            sides.Add(new Side
            {
                Name = series == "other" ? "fubardev" : series,
                Library = (kind, protocol) switch
                {
                    ("ours", "webdav") => VersionOf(typeof(WebDavServer)),
                    ("ours", _) => VersionOf(typeof(FtpServer)),
                    (_, "webdav") => VersionOf(typeof(FubarDev.WebDavServer.AspNetCore.WebDavControllerBase)) + " on Kestrel",
                    _ => VersionOf(typeof(FubarDev.FtpServer.FtpServerOptions)),
                },
                ConnectAsync = connect,
                Store = new DiskStore(root),
                UsageAsync = server.UsageAsync,
                Process = server,
            });
        }

        List<string> notes =
        [
            "One client of our own for both servers, one connection, one request at a time. Login is not timed.",
            "Ours writes an upload to a temporary file and renames it when complete, and keeps its default limits and default auditing, where no audit sink is set. "
                + "The FubarDev server has no temporary-file commit or audit events in the configuration its documentation shows.",
            "Neither has log output. Both check the password with PBKDF2 at the same iteration count.",
        ];
        if (protocol == "webdav")
        {
            notes.Add("FubarDev runs on Kestrel limited to HTTP/1.1, with properties and locks in memory and the request size limit lifted. "
                + "Both remember an accepted login for 30 seconds.");
        }

        return new GroupRun(new Group(protocol, false, sides, tls, notes));
    }

    // For information: our S3 server against MinIO, both driven by our S3 client.
    private static async Task<GroupRun> StartS3Async(Setup setup)
    {
        string minio = setup.Minio ?? throw new InvalidOperationException("The s3 group needs --minio PATH.");
        var sides = new List<Side>();
        foreach (string series in Series)
        {
            string directory = setup.SideDirectory(series);
            int port;
            IAsyncDisposable process;
            Func<Task<Usage>> usage;
            string library;
            if (series == "other")
            {
                port = ServerProcess.FreePort();
                Directory.CreateDirectory(Path.Combine(directory, "data", S3BenchClient.Bucket));
                var server = new ExternalServer(minio,
                    ["server", Path.Combine(directory, "data"), "--address", $"127.0.0.1:{port}", "--console-address", $"127.0.0.1:{ServerProcess.FreePort()}", "--quiet"],
                    new() { ["MINIO_ROOT_USER"] = Servers.User, ["MINIO_ROOT_PASSWORD"] = setup.Password, ["MINIO_BROWSER"] = "off", ["MINIO_UPDATE"] = "off", ["HOME"] = directory });
                await server.WaitForPortAsync(port);
                (process, usage, library) = (server, server.UsageAsync, Machine.Run(minio, "--version"));
            }
            else
            {
                ServerProcess server = await ServerProcess.StartAsync("s3", "ours", directory, setup.Password);
                (port, process, usage, library) = (server.Port, server, server.UsageAsync, VersionOf(typeof(S3Server)));
            }

            var client = new S3BenchClient(port, setup.Password);
            if (series != "other")
            {
                Directory.CreateDirectory(Path.Combine(directory, "files", Servers.User, S3BenchClient.Bucket));
            }

            await client.WaitUntilReadyAsync();
            sides.Add(new Side
            {
                Name = series == "other" ? "minio" : series,
                Library = library,
                ConnectAsync = () => Task.FromResult<IBenchClient>(new S3BenchClient(port, setup.Password)),
                Store = client,
                UsageAsync = usage,
                Process = process,
            });
        }

        return new GroupRun(new Group("s3", true, sides, null,
            ["Information only. Our S3 client drives both over plain HTTP; a large file goes in one PUT."]));
    }
}

/// <summary>A server that is a program of someone else's.</summary>
internal sealed class ExternalServer : IAsyncDisposable
{
    private readonly Process _process;

    public ExternalServer(string program, IEnumerable<string> arguments, Dictionary<string, string>? environment = null)
    {
        var start = new ProcessStartInfo(program) { RedirectStandardOutput = true, RedirectStandardError = true };
        foreach (string argument in arguments)
        {
            start.ArgumentList.Add(argument);
        }

        foreach ((string name, string value) in environment ?? [])
        {
            start.Environment[name] = value;
        }

        _process = Process.Start(start)!;
        _process.OutputDataReceived += (_, e) => Echo(e.Data);
        _process.ErrorDataReceived += (_, e) => Echo(e.Data);
        _process.BeginOutputReadLine();
        _process.BeginErrorReadLine();

        static void Echo(string? line)
        {
            if (line is not null)
            {
                Console.Error.WriteLine(line);
            }
        }
    }

    public async Task WaitForPortAsync(int port)
    {
        for (int attempt = 0; attempt < 200 && !_process.HasExited; attempt++)
        {
            try
            {
                using var probe = new System.Net.Sockets.TcpClient();
                await probe.ConnectAsync(System.Net.IPAddress.Loopback, port);
                return;
            }
            catch (System.Net.Sockets.SocketException)
            {
                await Task.Delay(50);
            }
        }

        throw new InvalidOperationException($"{_process.StartInfo.FileName} did not start listening.");
    }

    public Task<Usage> UsageAsync()
    {
        _process.Refresh();
        return Task.FromResult(new Usage(_process.TotalProcessorTime.TotalMilliseconds, 0));
    }

    public async ValueTask DisposeAsync()
    {
        if (!_process.HasExited)
        {
            _process.Kill(entireProcessTree: true);
            await _process.WaitForExitAsync();
        }

        _process.Dispose();
    }
}
