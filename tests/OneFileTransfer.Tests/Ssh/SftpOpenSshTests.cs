using System.Diagnostics;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Security.Cryptography;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Auditing;
using RecursiveAI.OneFileTransfer.Events;
using RecursiveAI.OneFileTransfer.Sftp;
using RecursiveAI.OneFileTransfer.Stores;
using RecursiveAI.OneFileTransfer.Users;
using RecursiveAI.OneSsh;
using RecursiveAI.OneSsh.Client;
using RecursiveAI.OneSsh.Server;

namespace OneFileTransfer.Tests;

/// <summary>A process whose configuration, keys and home are all in one scratch directory.</summary>
internal static class OpenSsh
{
    /// <summary>The directory holding <c>ssh</c>, <c>sftp</c> and <c>ssh-keygen</c>.</summary>
    public static string Tools
    {
        get
        {
            string? directory = Environment.GetEnvironmentVariable("ONEFILETRANSFER_OPENSSH");
            Assert.SkipWhen(string.IsNullOrEmpty(directory), "No OpenSSH directory is configured.");
            return directory!;
        }
    }

    public static Process Start(string program, string home, IEnumerable<string> arguments, IReadOnlyDictionary<string, string>? environment = null)
    {
        var start = new ProcessStartInfo(program, arguments)
        {
            WorkingDirectory = home,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        start.Environment["HOME"] = home;
        start.Environment.Remove("SSH_AUTH_SOCK");
        foreach ((string name, string value) in environment ?? new Dictionary<string, string>())
        {
            start.Environment[name] = value;
        }

        return Process.Start(start)!;
    }

    public static async Task<(int ExitCode, string Output)> RunAsync(
        string program, string home, IEnumerable<string> arguments, IReadOnlyDictionary<string, string>? environment = null)
    {
        using Process process = Start(program, home, arguments, environment);
        process.StandardInput.Close();
        Task<string> output = process.StandardOutput.ReadToEndAsync();
        Task<string> error = process.StandardError.ReadToEndAsync();
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        try
        {
            await process.WaitForExitAsync(limit.Token);
        }
        finally
        {
            if (!process.HasExited)
            {
                process.Kill(entireProcessTree: true);
            }
        }

        return (process.ExitCode, await output + await error);
    }

    /// <summary>Writes a new Ed25519 key pair and returns the public line.</summary>
    public static async Task<string> NewKeyAsync(string home, string name)
    {
        (int code, string output) = await RunAsync(
            Path.Join(Tools, "ssh-keygen"), home, ["-q", "-t", "ed25519", "-N", "", "-C", "test", "-f", Path.Join(home, name)]);
        Assert.True(code == 0, output);
        string[] fields = (await File.ReadAllTextAsync(Path.Join(home, name + ".pub"))).Split(' ');
        return fields[0] + " " + fields[1].Trim();
    }
}

/// <summary>
/// OpenSSH's <c>sftp</c> and <c>ssh</c> against our server, and our client against OpenSSH's <c>sshd</c>. Skipped unless
/// <c>ONEFILETRANSFER_OPENSSH</c> names the client programs; the <c>sshd</c> test also needs <c>ONEFILETRANSFER_SSHD</c>, and
/// the S3 cases <c>ONEFILETRANSFER_S3_ENDPOINT</c>.
/// </summary>
public sealed class SftpOpenSshTests
{
    private const string AccessKey = "test-access-key";
    private const string SecretKey = "test-secret-key-not-a-real-one";

    private sealed class Home : IDisposable
    {
        public string Directory { get; } = System.IO.Directory.CreateTempSubdirectory("openssh-").FullName;

        public string At(string name) => Path.Join(Directory, name);

        // Everything ssh would otherwise take from the real user's files is named here.
        // The keys in before are offered first, in order.
        public List<string> Options(SshRig rig, bool password, params string[] before)
        {
            string hostKey = SshRig.PublicKeyLine(rig.HostKey);
            File.WriteAllText(At("known_hosts"), $"[127.0.0.1]:{rig.Port} {hostKey}\n");
            File.WriteAllText(At("config"), "");
            List<string> options =
            [
                "-F", At("config"),
                "-o", "UserKnownHostsFile=" + At("known_hosts"),
                "-o", "GlobalKnownHostsFile=/dev/null",
                "-o", "StrictHostKeyChecking=yes",
                "-o", "IdentityAgent=none",
                "-o", "IdentitiesOnly=yes",
                "-o", password ? "PreferredAuthentications=password" : "PreferredAuthentications=publickey",
                "-o", password ? "BatchMode=no" : "BatchMode=yes",
                "-o", "NumberOfPasswordPrompts=1",
            ];
            foreach (string key in before.Append("id"))
            {
                options.AddRange(["-o", "IdentityFile=" + At(key)]);
            }

            return options;
        }

        public Dictionary<string, string> AskPass(string password)
        {
            File.WriteAllText(At("askpass"), $"#!/bin/sh\necho '{password}'\n");
            if (!OperatingSystem.IsWindows())
            {
                File.SetUnixFileMode(At("askpass"), UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            }

            return new() { ["SSH_ASKPASS"] = At("askpass"), ["SSH_ASKPASS_REQUIRE"] = "force" };
        }

        public Task<(int ExitCode, string Output)> SftpAsync(SshRig rig, bool password, params string[] commands)
        {
            File.WriteAllLines(At("batch"), commands);

            // The options come first: the first setting of an option wins, and -b sets BatchMode.
            List<string> arguments = [.. Options(rig, password), "-b", At("batch"), "-P", rig.Port.ToString(), "alice@127.0.0.1"];
            return OpenSsh.RunAsync(Path.Join(OpenSsh.Tools, "sftp"), Directory, arguments, password ? AskPass(SshRig.Password) : null);
        }

        public void Dispose() => System.IO.Directory.Delete(Directory, recursive: true);
    }

    private static async Task<SshRig> RigAsync(Home home, Storage storage, Permissions permissions = Permissions.All)
    {
        var user = new StaticUser("alice", storage)
        {
            PasswordHash = PasswordHash.Create(SshRig.Password, iterations: 100_000),
            AuthorizedKeys = [await OpenSsh.NewKeyAsync(home.Directory, "id")],
            Permissions = permissions,
        };
        return new SshRig(authenticator: new StaticUserProvider([user]));
    }

    public static TheoryData<string, bool> Targets => new() { { "local", false }, { "local", true }, { "s3", false }, { "s3", true } };

    [Theory]
    [MemberData(nameof(Targets))]
    public async Task SftpUploadsListsDownloadsRenamesAndDeletes(string target, bool password)
    {
        using var home = new Home();
        Storage storage;
        Func<Task<string[]>> stored;
        if (target == "local")
        {
            string root = System.IO.Directory.CreateDirectory(home.At("root")).FullName;
            storage = Storage.Local(root, "{user}");
            stored = () => Task.FromResult(System.IO.Directory.EnumerateFiles(root, "*", SearchOption.AllDirectories)
                .Select(f => Path.GetRelativePath(root, f).Replace('\\', '/')).Order().ToArray());
        }
        else
        {
            (string bucket, S3ClientSettings settings) = await NewBucketAsync();
            storage = Storage.S3(bucket, "users/{user}", settings);
            var store = new S3FileStore(bucket, settings);
            stored = async () => (await store.ListAsync(VirtualPath.Root, new ListRequest { Recursive = true }))
                .Entries.Where(e => !e.IsDirectory).Select(e => e.Path.Value.TrimStart('/')).Order().ToArray();
        }

        await using SshRig rig = await RigAsync(home, storage);
        string prefix = target == "local" ? "alice/" : "users/alice/";
        byte[] content = RandomNumberGenerator.GetBytes(12_000_003);
        await File.WriteAllBytesAsync(home.At("big"), content);

        (int code, string output) = await home.SftpAsync(
            rig, password, "mkdir docs", "put big docs/big", "ls -l docs", "get docs/big back", "rename docs/big docs/renamed");

        Assert.True(code == 0, output);
        Assert.Contains("docs/big", output);
        Assert.Equal(content, await File.ReadAllBytesAsync(home.At("back")));
        Assert.Contains(prefix + "docs/renamed", await stored());
        Assert.Equal(["login alice", "upload /docs/big"], rig.Events);

        (code, output) = await home.SftpAsync(rig, password, "rm docs/renamed", "ls docs");

        Assert.True(code == 0, output);
        Assert.DoesNotContain(prefix + "docs/renamed", await stored());
    }

    [Fact]
    public async Task SftpWithFourKeysTheRightOneLastLogsInTimeAfterTime()
    {
        using var home = new Home();
        await using SshRig rig = await RigAsync(home, Storage.Memory());
        string[] others = ["first", "second", "third"];
        foreach (string name in others)
        {
            await OpenSsh.NewKeyAsync(home.Directory, name);
        }

        await File.WriteAllLinesAsync(home.At("batch"), ["ls"]);
        for (int i = 0; i < 10; i++)
        {
            (int code, string output) = await OpenSsh.RunAsync(
                Path.Join(OpenSsh.Tools, "sftp"),
                home.Directory,
                [.. home.Options(rig, password: false, others), "-b", home.At("batch"), "-P", rig.Port.ToString(), "alice@127.0.0.1"]);
            Assert.True(code == 0, $"login {i + 1}: {output}");
        }

        // The SSH layer saw all the refused offers; the host counted none of them.
        Assert.Equal(30, rig.SshAudit.OfType<SshAuthenticationAudit>().Count(a => a is { Method: "publickey", Accepted: false }));
        Assert.DoesNotContain(rig.Audit, a => a.Outcome == AuditOutcome.Denied);
    }

    [Fact]
    public async Task SshIsGivenNoShellCommandForwardingOrOtherSubsystem()
    {
        using var home = new Home();
        await using SshRig rig = await RigAsync(home, Storage.Memory());
        string ssh = Path.Join(OpenSsh.Tools, "ssh");

        async Task RefusedAsync(string expected, string[] before, params string[] after)
        {
            List<string> arguments =
                [.. home.Options(rig, password: false), .. before, "-p", rig.Port.ToString(), "alice@127.0.0.1", .. after];
            (int code, string output) = await OpenSsh.RunAsync(ssh, home.Directory, arguments);
            Assert.True(code != 0, output);
            Assert.Contains(expected, output);
        }

        await RefusedAsync("shell request failed", ["-T"]);
        await RefusedAsync("exec request failed", [], "id");
        await RefusedAsync("PTY allocation request failed", ["-tt"]);
        await RefusedAsync("subsystem request failed", ["-s"], "netconf");
        await RefusedAsync("administratively prohibited", ["-W", "127.0.0.1:9"]);
        await RefusedAsync("remote port forwarding failed", ["-N", "-o", "ExitOnForwardFailure=yes", "-R", "0:127.0.0.1:9"]);
    }

    [Fact]
    public async Task SftpIsRefusedWithAWrongPasswordAnUnknownKeyAndForWritingWhenReadOnly()
    {
        using var home = new Home();
        await using SshRig rig = await RigAsync(home, Storage.Memory(), Permissions.Read | Permissions.List);
        await File.WriteAllTextAsync(home.At("small"), "x");

        (int code, string output) = await home.SftpAsync(rig, password: false, "put small small");
        Assert.True(code != 0, output);
        Assert.Contains("Permission denied", output);

        List<string> wrong = [.. home.Options(rig, password: true), "-P", rig.Port.ToString(), "alice@127.0.0.1"];
        (code, output) = await OpenSsh.RunAsync(Path.Join(OpenSsh.Tools, "sftp"), home.Directory, wrong, home.AskPass("wrong"));
        Assert.True(code != 0, output);

        File.Delete(home.At("id"));
        File.Delete(home.At("id.pub"));
        await OpenSsh.NewKeyAsync(home.Directory, "id");
        (code, output) = await home.SftpAsync(rig, password: false, "ls");
        Assert.True(code != 0, output);
        Assert.Contains("Permission denied (publickey", output);
    }

    [Fact]
    public async Task KillingSftpMidUploadCommitsNothing()
    {
        using var home = new Home();
        string root = System.IO.Directory.CreateDirectory(home.At("root")).FullName;
        await using SshRig rig = await RigAsync(home, Storage.Local(root, "{user}"));
        await File.WriteAllBytesAsync(home.At("big"), new byte[8 * 1024 * 1024]);
        await File.WriteAllLinesAsync(home.At("batch"), ["put big big"]);
        using Process sftp = OpenSsh.Start(
            Path.Join(OpenSsh.Tools, "sftp"),
            home.Directory,
            [.. home.Options(rig, password: false), "-l", "8000", "-b", home.At("batch"), "-P", rig.Port.ToString(), "alice@127.0.0.1"]);

        // Wait until some of the file is on the server's disk.
        await SshRig.EventuallyAsync(
            () => System.IO.Directory.EnumerateFiles(root, "*", SearchOption.AllDirectories).Any(f => new FileInfo(f).Length > 100_000),
            "part of the upload to arrive");
        sftp.Kill(entireProcessTree: true);

        await SshRig.EventuallyAsync(
            () => rig.Audit.Any(a => a.Path == "/big" && a.Bytes > 0), "the server to end the upload");
        Assert.False(File.Exists(Path.Join(root, "alice", "big")));
        Assert.Equal(["login alice"], rig.Events);
    }

    [Fact]
    public async Task OurClientPullsAFileFromSshdAndRefusesAnotherHostKey()
    {
        string? sshd = Environment.GetEnvironmentVariable("ONEFILETRANSFER_SSHD");
        Assert.SkipWhen(string.IsNullOrEmpty(sshd), "No sshd is configured.");
        using var home = new Home();
        string hostKey = await OpenSsh.NewKeyAsync(home.Directory, "host");
        string otherKey = await OpenSsh.NewKeyAsync(home.Directory, "other");
        string userKey = await OpenSsh.NewKeyAsync(home.Directory, "id");
        await File.WriteAllTextAsync(home.At("authorized_keys"), userKey + "\n");
        string served = System.IO.Directory.CreateDirectory(home.At("served")).FullName;
        byte[] content = RandomNumberGenerator.GetBytes(3_000_001);
        await File.WriteAllBytesAsync(Path.Join(served, "file"), content);

        int port;
        using (var probe = new Socket(SocketType.Stream, ProtocolType.Tcp))
        {
            probe.Bind(new IPEndPoint(IPAddress.IPv6Loopback, 0));
            port = ((IPEndPoint)probe.LocalEndPoint!).Port;
        }

        List<string> config =
        [
            $"Port {port}", "ListenAddress 127.0.0.1", $"HostKey {home.At("host")}",
            $"AuthorizedKeysFile {home.At("authorized_keys")}", $"PidFile {home.At("sshd.pid")}", "UsePAM no", "StrictModes no",
            "PasswordAuthentication no", "KbdInteractiveAuthentication no",

            // Served inside sshd, so no login shell and none of its start-up files run.
            $"Subsystem sftp internal-sftp -d {served}",
        ];

        // A daemon unpacked into a directory of its own is told where its helpers are.
        string helpers = Path.GetFullPath(Path.Join(Path.GetDirectoryName(sshd), "..", "lib", "openssh"));
        if (File.Exists(Path.Join(helpers, "sshd-session")))
        {
            config.Add($"SshdSessionPath {Path.Join(helpers, "sshd-session")}");
            config.Add($"SshdAuthPath {Path.Join(helpers, "sshd-auth")}");
        }

        await File.WriteAllLinesAsync(home.At("sshd_config"), config);
        using Process daemon = OpenSsh.Start(sshd!, home.Directory, ["-D", "-e", "-f", home.At("sshd_config")]);
        try
        {
            using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(20));
            var log = new List<string>();
            while (true)
            {
                string? line = await daemon.StandardError.ReadLineAsync(limit.Token);
                Assert.True(line is not null, string.Join('\n', log));
                log.Add(line!);
                if (line!.StartsWith("Server listening", StringComparison.Ordinal))
                {
                    break;
                }
            }

            _ = daemon.StandardError.ReadToEndAsync();
            using var key = (IDisposable)SshCredential.ReadPrivateKey(await File.ReadAllBytesAsync(home.At("id")));
            await File.WriteAllTextAsync(home.At("known_hosts"), $"[127.0.0.1]:{port} {hostKey}\n");
            var connection = new SftpConnectionSettings
            {
                Host = "127.0.0.1",
                Port = port,
                UserName = Environment.UserName,
                PrivateKey = (RecursiveAI.OneCrypto.Keys.ISigningKey)key,
                HostKeyVerifier = SshHostKeyVerifiers.KnownHosts(home.At("known_hosts")),
            };
            await using (SftpClient client = await SftpClient.ConnectAsync(connection))
            {
                var pulled = new MemoryStream();
                await client.DownloadAsync("file", pulled);
                Assert.Equal(content, pulled.ToArray());
            }

            await File.WriteAllTextAsync(home.At("known_hosts"), $"[127.0.0.1]:{port} {otherKey}\n");
            await Assert.ThrowsAsync<SshHostKeyMismatchException>(() => SftpClient.ConnectAsync(connection));
            await File.WriteAllTextAsync(home.At("known_hosts"), "");
            await Assert.ThrowsAsync<SshHostKeyUnknownException>(() => SftpClient.ConnectAsync(connection));
        }
        finally
        {
            daemon.Kill(entireProcessTree: true);
        }
    }

    private static async Task<(string Bucket, S3ClientSettings Settings)> NewBucketAsync()
    {
        string? value = Environment.GetEnvironmentVariable("ONEFILETRANSFER_S3_ENDPOINT");
        Assert.SkipWhen(string.IsNullOrEmpty(value), "No local S3 server is configured.");
        var endpoint = new Uri(value!);
        Assert.True(endpoint.IsLoopback, "These tests only run against a server on this machine.");

        string bucket = "test-" + RandomNumberGenerator.GetHexString(12, lowercase: true);
        var scope = new CredentialScope(DateTimeOffset.UtcNow, "us-east-1");
        var canonical = new CanonicalRequest(
            "PUT",
            "/" + bucket,
            [],
            [new("host", endpoint.Authority), new("x-amz-content-sha256", CanonicalRequest.EmptyPayloadHash), new("x-amz-date", scope.AmzDate)],
            CanonicalRequest.EmptyPayloadHash);
        using var http = new HttpClient();
        using var request = new HttpRequestMessage(HttpMethod.Put, new Uri(endpoint, bucket));
        request.Headers.Add("x-amz-content-sha256", CanonicalRequest.EmptyPayloadHash);
        request.Headers.Add("x-amz-date", scope.AmzDate);
        request.Headers.TryAddWithoutValidation(
            "Authorization", AwsSignatureV4.AuthorizationHeader(new AwsCredentials(AccessKey, SecretKey), scope, canonical));
        using HttpResponseMessage response = await http.SendAsync(request);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return (bucket, new S3ClientSettings
        {
            Endpoint = endpoint,
            Region = "us-east-1",
            Credentials = AwsCredentialProviders.Static(AccessKey, SecretKey),
            PartSize = 5 * 1024 * 1024,
        });
    }
}
