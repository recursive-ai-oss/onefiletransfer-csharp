using System.Diagnostics;
using System.Linq;
using System.Threading.Tasks;
using RecursiveAI.OneFileTransfer.Sftp;
using RecursiveAI.OneSsh.Client;
using Renci.SshNet;

namespace OneFileTransfer.Bench;

internal static partial class Groups
{
    // Both libraries' clients against one OpenSSH server.
    private static async Task<GroupRun> StartSftpClientAsync(Setup setup)
    {
        SftpKeys keys = SftpKeys.Create(setup.Work);
        (ExternalServer sshd, int port, string fingerprint) = await StartSshdAsync(setup, keys);
        var sides = new List<Side>();
        foreach (string series in Series)
        {
            string root = Directory.CreateDirectory(Path.Combine(setup.SideDirectory(series), "files")).FullName;
            bool other = series == "other";
            sides.Add(new Side
            {
                Name = other ? "sshnet" : series,
                Library = other
                    ? VersionOf(typeof(Renci.SshNet.SftpClient)) + (setup.SshNetAsync ? " (asynchronous transfers)" : "")
                    : VersionOf(typeof(RecursiveAI.OneFileTransfer.Sftp.SftpClient)),
                ConnectAsync = other
                    ? async () => await SshNetBenchClient.ConnectAsync(port, keys.ClientKey, fingerprint, root + "/", setup.SshNetAsync)
                    : async () => await OurSftpBenchClient.ConnectAsync(port, keys.ClientKey, fingerprint, root + "/"),
                Store = new DiskStore(root),
                UsageAsync = () => Task.FromResult(Usage.OfThisProcess()),
            });
        }

        return new GroupRun(
            new Group("sftp-client", false, sides, null,
            [
                $"Both clients against one unprivileged sshd ({Machine.Run("ssh", "-V")}) with internal-sftp, aes128-gcm, curve25519 and an Ed25519 key.",
                "Each library with its default block and request-window sizes; connecting is not timed. The processor time and allocations are the client's.",
            ]),
            sshd);
    }

    // For information: our server against OpenSSH's sftp-server, both driven by SSH.NET.
    private static async Task<GroupRun> StartSftpServerAsync(Setup setup)
    {
        SftpKeys keys = SftpKeys.Create(setup.Work);
        (ExternalServer sshd, int sshdPort, string sshdFingerprint) = await StartSshdAsync(setup, keys);
        var sides = new List<Side>();
        foreach (string series in Series)
        {
            string directory = setup.SideDirectory(series);
            bool other = series == "other";
            int port = sshdPort;
            string fingerprint = sshdFingerprint;
            string prefix = "/";
            string root;
            ServerProcess? server = null;
            if (other)
            {
                root = Directory.CreateDirectory(Path.Combine(directory, "files")).FullName;
                prefix = root + "/";
            }
            else
            {
                File.Copy(keys.ClientKey + ".pub", Path.Combine(directory, "client_key.pub"));
                server = await ServerProcess.StartAsync("sftp", "ours", directory, setup.Password);
                port = server.Port;
                fingerprint = SftpKeys.Fingerprint(Path.Combine(directory, "host_key"));
                root = Directory.CreateDirectory(Path.Combine(directory, "files", Servers.User)).FullName;
            }

            string user = other ? Environment.UserName : Servers.User;
            sides.Add(new Side
            {
                Name = other ? "openssh" : series,
                Library = other ? Machine.Run("ssh", "-V") : VersionOf(typeof(SftpServer)),
                ConnectAsync = async () => await SshNetBenchClient.ConnectAsync(port, keys.ClientKey, fingerprint, prefix, setup.SshNetAsync, user),
                Store = new DiskStore(root),
                UsageAsync = server is null ? () => Task.FromResult(default(Usage)) : server.UsageAsync,
                Process = server,
            });
        }

        return new GroupRun(
            new Group("sftp-server", true, sides, null,
                [$"Information only. {VersionOf(typeof(Renci.SshNet.SftpClient))} drives both servers. OpenSSH's processor time is not measured."]),
            sshd);
    }

    private static async Task<(ExternalServer Server, int Port, string Fingerprint)> StartSshdAsync(Setup setup, SftpKeys keys)
    {
        string directory = Directory.CreateDirectory(Path.Combine(setup.Work, "sshd")).FullName;
        string hostKey = Path.Combine(directory, "host_key");
        SftpKeys.Generate(hostKey);
        File.Copy(keys.ClientKey + ".pub", Path.Combine(directory, "authorized_keys"));
        int port = ServerProcess.FreePort();
        string config = Path.Combine(directory, "sshd_config");
        List<string> lines =
        [
            $"Port {port}",
            "ListenAddress 127.0.0.1",
            $"HostKey {hostKey}",
            $"AuthorizedKeysFile {Path.Combine(directory, "authorized_keys")}",
            $"PidFile {Path.Combine(directory, "sshd.pid")}",
            "UsePAM no",
            "PasswordAuthentication no",
            "KbdInteractiveAuthentication no",
            "StrictModes no",
            "Subsystem sftp internal-sftp",
            "Ciphers aes128-gcm@openssh.com",
            "KexAlgorithms curve25519-sha256",
            "HostKeyAlgorithms ssh-ed25519",
            "LogLevel ERROR",
        ];

        // A newer sshd unpacked somewhere else than the system has to be told where its helpers are.
        string helpers = Path.GetFullPath(Path.Combine(Path.GetDirectoryName(setup.Sshd)!, "..", "lib", "openssh"));
        if (File.Exists(Path.Combine(helpers, "sshd-session")))
        {
            lines.Add($"SshdSessionPath {Path.Combine(helpers, "sshd-session")}");
            if (File.Exists(Path.Combine(helpers, "sshd-auth")))
            {
                lines.Add($"SshdAuthPath {Path.Combine(helpers, "sshd-auth")}");
            }
        }

        File.WriteAllLines(config, lines);
        var server = new ExternalServer(setup.Sshd, ["-D", "-e", "-f", config]);
        await server.WaitForPortAsync(port);
        return (server, port, SftpKeys.Fingerprint(hostKey));
    }
}

internal sealed record SftpKeys(string ClientKey)
{
    public static SftpKeys Create(string work)
    {
        string key = Path.Combine(work, "client_key");
        Generate(key);
        return new SftpKeys(key);
    }

    public static void Generate(string path)
    {
        using var process = Process.Start("ssh-keygen", ["-q", "-t", "ed25519", "-N", "", "-C", "bench-test-key", "-f", path]);
        process.WaitForExit();
        if (process.ExitCode != 0)
        {
            throw new InvalidOperationException("ssh-keygen failed.");
        }
    }

    // "256 SHA256:... comment (ED25519)".
    public static string Fingerprint(string keyPath) => Machine.Run("ssh-keygen", $"-lf \"{keyPath}\"").Split(' ')[1];
}
