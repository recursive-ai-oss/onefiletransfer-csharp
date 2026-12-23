using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading.Tasks;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Clients;
using RecursiveAI.OneFileTransfer.Ftp;
using RecursiveAI.OneFileTransfer.Interop;
using RecursiveAI.OneFileTransfer.Sftp;
using RecursiveAI.OneFileTransfer.WebDav;

// Our clients against a server somebody else wrote, with the client's local side on the storage target the environment names
// (../Shared/InteropTarget.cs): push from the target, list, pull into the target, rename and delete, each judged by the
// server's own disk. The calling script starts the server.
//
//   ClientPeer ftp <work> <served> <port> <ca.pem>          anonymous login, explicit FTPS
//   ClientPeer sftp <work> <served> <sftp-server program>   over the program's standard input and output
//   ClientPeer webdav <work> <served> <url> <ca.pem>        user alice, her password in PEER_PASSWORD
//
// <served> is the server's root directory on disk, empty at the start.
if (args.Length < 4)
{
    Console.Error.WriteLine("usage: ClientPeer ftp|sftp|webdav <work> <served> ...");
    return 64;
}

string protocol = args[0];
string work = Directory.CreateDirectory(args[1]).FullName;
string served = Path.GetFullPath(args[2]);
int failures = 0;
byte[] content = RandomNumberGenerator.GetBytes((12 << 20) + 1);

Storage target = InteropTarget.Create(Storage.Local(Path.Combine(work, "target"), "{user}"));
Console.WriteLine($"target: {InteropTarget.Name}");

switch (protocol)
{
    case "ftp":
        {
            var roots = new X509Certificate2Collection();
            roots.ImportFromPemFile(args[4]);
            var settings = new FtpClientSettings { Host = "localhost", Port = int.Parse(args[3], CultureInfo.InvariantCulture), TrustedRoots = roots };
            await using FtpClient client = await FtpClient.ConnectAsync(settings);
            await ChecksAsync(settings.UserName, new Peer(
                path => client.DownloadAsync(path, target, "pulled.bin"),
                path => client.UploadAsync(target, "push.bin", path),
                async () => (await client.ListAsync("d")).Select(e => (e.Name, (long?)e.Length)),
                () => client.CreateDirectoryAsync("d"),
                (from, to) => client.RenameAsync(from, to),
                path => client.DeleteFileAsync(path)));
            break;
        }

    case "sftp":
        {
            var start = new ProcessStartInfo(args[3], ["-d", served]) { RedirectStandardInput = true, RedirectStandardOutput = true };
            start.Environment["HOME"] = work;
            using Process server = Process.Start(start)!;
            try
            {
                var settings = new SftpClientSettings { UserName = "alice" };
                await using SftpClient client = await SftpClient.ConnectAsync(server.StandardOutput.BaseStream, server.StandardInput.BaseStream, settings);
                await ChecksAsync("alice", new Peer(
                    path => client.DownloadAsync(path, target, "pulled.bin"),
                    path => client.UploadAsync(target, "push.bin", path),
                    async () => (await client.ListAsync("d")).Select(e => (e.Name, (long?)e.Length)),
                    () => client.CreateDirectoryAsync("d"),
                    (from, to) => client.RenameAsync(from, to),
                    path => client.DeleteFileAsync(path)));
            }
            finally
            {
                if (!server.HasExited)
                {
                    server.Kill();
                }
            }

            break;
        }

    case "webdav":
        {
            var roots = new X509Certificate2Collection();
            roots.ImportFromPemFile(args[4]);
            var settings = new WebDavClientSettings
            {
                Url = new Uri(args[3]),
                UserName = "alice",
                Password = Environment.GetEnvironmentVariable("PEER_PASSWORD") ?? throw new InvalidOperationException("Set PEER_PASSWORD."),
                TrustedRoots = [.. roots],
            };
            await using WebDavClient client = await WebDavClient.ConnectAsync(settings);
            await ChecksAsync("alice", new Peer(
                path => client.DownloadAsync(path, target, "pulled.bin"),
                path => client.UploadAsync(target, "push.bin", path),
                async () => (await client.ListAsync("d")).Select(e => (e.Name, (long?)e.Length)),
                () => client.CreateDirectoryAsync("d"),
                (from, to) => client.RenameAsync(from, to),
                path => client.DeleteFileAsync(path)));
            break;
        }

    default:
        Console.Error.WriteLine("unknown protocol: " + protocol);
        return 64;
}

Console.WriteLine(failures == 0 ? "all checks passed" : $"{failures} checks FAILED");
return failures == 0 ? 0 : 1;

async Task ChecksAsync(string user, Peer peer)
{
    var stored = new StoredFiles(target, user);
    await stored.WriteAsync("push.bin", new MemoryStream(content));
    string OnServer(string name) => Path.Combine(served, "d", name);
    bool Same(string name) => File.Exists(OnServer(name)) && File.ReadAllBytes(OnServer(name)).AsSpan().SequenceEqual(content);

    await CheckAsync("create directory, push from the target", async () =>
    {
        await peer.CreateDirectory();
        await peer.Push("d/a.bin");
        return Same("a.bin");
    });
    await CheckAsync("list", async () => (await peer.List()).Any(e => e.Name == "a.bin" && e.Length == content.Length));
    await CheckAsync("pull into the target", async () =>
    {
        await peer.Pull("d/a.bin");
        return await stored.HoldsAsync("pulled.bin", content);
    });
    await CheckAsync("rename", async () =>
    {
        await peer.Rename("d/a.bin", "d/b.bin");
        return !File.Exists(OnServer("a.bin")) && Same("b.bin");
    });
    await CheckAsync("delete", async () =>
    {
        await peer.Delete("d/b.bin");
        return !File.Exists(OnServer("b.bin"));
    });
}

async Task CheckAsync(string what, Func<Task<bool>> check)
{
    try
    {
        bool passed = await check();
        failures += passed ? 0 : 1;
        Console.WriteLine($"{(passed ? "ok  " : "FAIL")} {what}");
    }
    catch (Exception e)
    {
        failures++;
        Console.WriteLine($"FAIL {what}: {e.GetType().Name}: {e.Message}");
    }
}

// What the three clients do, under one set of names.
internal sealed record Peer(
    Func<string, Task> Pull,
    Func<string, Task> Push,
    Func<Task<IEnumerable<(string Name, long? Length)>>> List,
    Func<Task> CreateDirectory,
    Func<string, string, Task> Rename,
    Func<string, Task> Delete);
