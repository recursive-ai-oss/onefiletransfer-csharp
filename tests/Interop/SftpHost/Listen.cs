// The SFTP server over SSH, for driving desktop clients such as WinSCP and FileZilla. It is SftpServer.Listen with users
// each in a folder of their own, and a relay in front that can drop the network part way through a transfer.

using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Interop.Ftp;
using RecursiveAI.OneFileTransfer.Sftp;
using RecursiveAI.OneFileTransfer.Stores;
using RecursiveAI.OneFileTransfer.Users;
using RecursiveAI.OneSsh.Server;

/// <summary>
/// <c>--listen --work DIR --key FILE [--port N] [--s3 ENDPOINT]</c>. The password of every user is in SFTPHOST_PASSWORD.
/// <c>lena</c> keeps files in DIR/files/lena; with --s3, <c>sam</c> keeps them under sam/ in the bucket <c>interop</c>, with
/// the S3 keys in SFTPHOST_S3_KEY and SFTPHOST_S3_SECRET. Public keys are read from DIR/keys/NAME. DIR/server.env says
/// where the server and the relay listen; DIR/cut is the relay's cut file.
/// </summary>
internal static class Listen
{
    public static async Task<int> RunAsync(string[] args)
    {
        string Option(string name, string fallback) =>
            Array.IndexOf(args, name) is var i and >= 0 && i + 1 < args.Length ? args[i + 1] : fallback;

        string work = Path.GetFullPath(Option("--work", "sftp-host"));
        string key = Path.GetFullPath(Option("--key", Path.Combine(work, "host_key")));
        int port = int.Parse(Option("--port", "0"), System.Globalization.CultureInfo.InvariantCulture);
        string? s3 = Option("--s3", "") is { Length: > 0 } endpoint ? endpoint : null;
        string password = Environment.GetEnvironmentVariable("SFTPHOST_PASSWORD")
            ?? throw new InvalidOperationException("Set SFTPHOST_PASSWORD.");
        Console.OutputEncoding = new System.Text.UTF8Encoding(false);

        string files = Directory.CreateDirectory(Path.Combine(work, "files")).FullName;
        Directory.CreateDirectory(Path.Combine(work, "keys"));
        string hash = PasswordHash.Create(password);
        List<StaticUser> users = [new("lena", Storage.Local(files)) { PasswordHash = hash }];
        if (s3 is not null)
        {
            var settings = new S3ClientSettings
            {
                Endpoint = new Uri(s3),
                Region = "us-east-1",
                Credentials = AwsCredentialProviders.Static(
                    Environment.GetEnvironmentVariable("SFTPHOST_S3_KEY")!, Environment.GetEnvironmentVariable("SFTPHOST_S3_SECRET")!),
            };
            users.Add(new StaticUser("sam", Storage.S3("interop", settings: settings)) { PasswordHash = hash });
        }

        // The test's key files sit below a directory that others may be able to read, so their permissions are not checked.
        var auth = new CompositeUserProvider(
            new StaticUserProvider(users),
            new AuthorizedKeysUserProvider(Path.Combine(work, "keys", "{user}"), users) { StrictModes = false });

        await using var server = SftpServer.Listen(port, key, auth: auth,
            onUpload: async (user, path, stream) =>
            {
                byte[] sha = await SHA256.HashDataAsync(stream);
                Console.WriteLine($"upload user={user.Name} path={path} bytes={stream.Length} sha256={Convert.ToHexStringLower(sha)}");
            },
            address: IPAddress.Loopback);
        using var relay = new CuttingRelay(server.LocalEndPoint.Port, 0, 0, Path.Combine(work, "cut"));

        var hostKey = new SshHostKey(SftpHostKey.LoadOrCreate(key));
        string fingerprint = AuthorizedKeysUserProvider.Fingerprint(hostKey.PublicKey.Blob.Span);
        string ready = Path.Combine(work, "server.env");
        File.WriteAllText(ready + ".tmp",
            $"PORT={server.LocalEndPoint.Port}\nRELAY_PORT={relay.ControlPort}\nFINGERPRINT={fingerprint}\n");
        File.Move(ready + ".tmp", ready, overwrite: true);
        Console.WriteLine($"SFTP on {server.LocalEndPoint}, relay on {relay.ControlPort}, host key {fingerprint}");
        await server.RunAsync();
        return 0;
    }
}
