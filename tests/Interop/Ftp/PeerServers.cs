using System.Globalization;
using System.Net;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Interop;
using RecursiveAI.OneFileTransfer.Ftp;

namespace RecursiveAI.OneFileTransfer.Interop.Ftp;

/// <summary>
/// Drives our FTP client against a server somebody else wrote, which peers.sh runs on loopback, and checks every upload by
/// reading the server's own disk. Transfers go through <see cref="CuttingRelay"/>, which cuts them and reports whether each
/// data connection resumed the TLS session.
/// </summary>
internal static class PeerServers
{
    private const int MiB = 1024 * 1024;

    private static int _failures;

    public static async Task<int> RunAsync(string[] args)
    {
        string Option(string name, string? fallback = null) =>
            Array.IndexOf(args, name) is var i and >= 0 && i + 1 < args.Length ? args[i + 1]
                : fallback ?? throw new ArgumentException($"{name} is missing.");
        int Number(string name) => int.Parse(Option(name), CultureInfo.InvariantCulture);

        string label = Option("--peer");
        string root = Option("--root");
        string work = Option("--work");
        string user = Option("--user");
        string password = Environment.GetEnvironmentVariable("PEER_PASSWORD") ?? throw new ArgumentException("PEER_PASSWORD is not set.");
        var roots = new X509Certificate2Collection();
        roots.ImportFromPemFile(Option("--ca"));
        int port = Number("--port");
        int implicitPort = int.Parse(Option("--implicit-port", "0"), CultureInfo.InvariantCulture);
        int firstPassive = Number("--passive");
        int passivePorts = Number("--passive-count");

        var modes = new List<(string Name, FtpSecurity Security, int Port)> { ("explicit", FtpSecurity.ExplicitTls, port) };
        if (implicitPort != 0)
        {
            modes.Add(("implicit", FtpSecurity.ImplicitTls, implicitPort));
        }

        foreach ((string mode, FtpSecurity security, int serverPort) in modes)
        {
            Console.WriteLine($"== {label}: {mode} FTPS, passive, password login, client to server, onto the server's local disk");
            var tls = new TlsObserver();
            string cut = Path.Combine(work, "cut");
            File.Delete(cut);
            using var relay = new CuttingRelay(serverPort, firstPassive, passivePorts, cut, CuttingRelay.Address, tls.Watch);
            var settings = new FtpClientSettings
            {
                Host = CuttingRelay.Address.ToString(),
                Port = relay.ControlPort,
                UserName = user,
                Password = password,
                Security = security,
                CertificateHostName = "localhost",
                TrustedRoots = roots,
                DataTimeout = TimeSpan.FromSeconds(20),
                ReplyTimeout = TimeSpan.FromSeconds(30),
            };

            // Without the relay and without a name to resume a session under: does the server take that?
            var withoutResumption = settings with { Host = "127.0.0.1", Port = serverPort, CertificateHostName = null };

            await ModeAsync(label, mode, settings, withoutResumption, tls, Path.Combine(root, mode), Path.Combine(work, mode), cut, root);
        }

        Console.WriteLine(_failures == 0 ? "all checks passed" : $"{_failures} checks FAILED");
        return _failures == 0 ? 0 : 1;
    }

    private static async Task ModeAsync(
        string label, string mode, FtpClientSettings settings, FtpClientSettings withoutResumption, TlsObserver tls, string served, string local,
        string cut, string root)
    {
        Directory.CreateDirectory(local);
        string Local(string name) => Path.Combine(local, name);
        string Served(string name) => Path.Combine(served, name);
        byte[] Random(int bytes, string name)
        {
            byte[] content = RandomNumberGenerator.GetBytes(bytes);
            File.WriteAllBytes(Local(name), content);
            return content;
        }

        async Task<FtpClient> Connect() => await FtpClient.ConnectAsync(settings);

        await CheckAsync("login", async () =>
        {
            await using FtpClient client = await Connect();
            return "";
        });

        byte[] content = Random(12 * MiB, "new.bin");
        await CheckAsync("create directory", async () =>
        {
            await using FtpClient client = await Connect();
            await client.CreateDirectoryAsync(mode);
            Expect(Directory.Exists(served), "the directory is not on the server's disk");
            return "";
        });
        tls.Take();
        await CheckAsync("upload", async () =>
        {
            await using FtpClient client = await Connect();
            await client.UploadAsync(Local("new.bin"), $"{mode}/a.bin");
            ExpectSame(content, Served("a.bin"));
            return "12 MiB, bytes compared on the server's disk";
        });
        await CheckAsync("list", async () =>
        {
            await using FtpClient client = await Connect();
            var entry = (await client.ListAsync(mode)).SingleOrDefault(e => e.Name == "a.bin");
            Expect(entry?.Length == content.Length, $"listed as {entry}");
            return $"size {entry!.Length}";
        });
        await CheckAsync("download", async () =>
        {
            await using FtpClient client = await Connect();
            await client.DownloadAsync($"{mode}/a.bin", Local("down.bin"));
            ExpectSame(content, Local("down.bin"));
            return "bytes compared";
        });

        // The client's local side is the storage target the environment names (../Shared/InteropTarget.cs).
        await CheckAsync($"pull into the {InteropTarget.Name} target and push from it", async () =>
        {
            Storage target = InteropTarget.Create(Storage.Local(Path.Combine(local, "target"), "{user}"));
            await using FtpClient client = await Connect();
            await client.DownloadAsync($"{mode}/a.bin", target, "pulled.bin");
            Expect(await new StoredFiles(target, settings.UserName).HoldsAsync("pulled.bin", content), "the target does not hold what was pulled");
            await client.UploadAsync(target, "pulled.bin", $"{mode}/pushed.bin");
            ExpectSame(content, Served("pushed.bin"));
            await client.DeleteFileAsync($"{mode}/pushed.bin");
            return "bytes compared on the target and on the server's disk";
        });
        string[] handshakes = tls.Take();
        if (label.StartsWith("pure-ftpd", StringComparison.Ordinal) && handshakes.Contains("client offered no ticket") && !handshakes.Any(h => h.EndsWith("resumed", StringComparison.Ordinal)))
        {
            // Seen with openssl s_client too: it issues no TLS 1.3 ticket, so there is nothing to resume with.
            Console.WriteLine($"note no TLS 1.3 data connection resumed, the server having issued no ticket: {Counted(handshakes)}");
        }
        else
        {
            CheckResumed("TLS session resumed on every data connection", handshakes);
        }

        await CheckAsync("upload, list and download with TLS 1.2 only", async () =>
        {
            await using FtpClient client = await FtpClient.ConnectAsync(settings with { TlsProtocols = SslProtocols.Tls12 });
            tls.Take();
            await client.UploadAsync(Local("new.bin"), $"{mode}/old-tls.bin");
            ExpectSame(content, Served("old-tls.bin"));
            await client.ListAsync(mode);
            await client.DownloadAsync($"{mode}/old-tls.bin", Local("down12.bin"));
            ExpectSame(content, Local("down12.bin"));
            return "bytes compared";
        });
        CheckResumed("TLS 1.2 session resumed on every data connection", tls.Take());

        try
        {
            await using FtpClient client = await FtpClient.ConnectAsync(withoutResumption);
            await client.UploadAsync(Local("new.bin"), $"{mode}/fresh.bin");
            ExpectSame(content, Served("fresh.bin"));
            Console.WriteLine("note the server does not demand session resumption: a data connection with a new session was accepted");
        }
        catch (Exception e) when (e is FileTransferException or IOException)
        {
            Console.WriteLine($"note the server demands session resumption: a data connection with a new session was refused ({e.Message})");
        }

        await CheckAsync("download resumed after a cut, over an existing longer local file", async () =>
        {
            Random(16 * MiB, "over.bin");
            byte[] before = File.ReadAllBytes(Local("over.bin"));
            File.WriteAllText(cut, $"down {4 * MiB}");
            string broke = await BreaksAsync(async () =>
            {
                await using FtpClient client = await Connect();
                await client.ResumeDownloadAsync($"{mode}/a.bin", Local("over.bin"));
            });
            Expect(!File.Exists(cut), "the transfer was not cut");
            ExpectSame(before, Local("over.bin"));
            await using FtpClient again = await Connect();
            var result = await again.ResumeDownloadAsync($"{mode}/a.bin", Local("over.bin"));
            ExpectSame(content, Local("over.bin"));
            Expect(result.StartOffset > 0, "it started again from the beginning");
            return $"cut ({broke}); the old file stayed until the end; carried on from {result.StartOffset}";
        });

        // The old file on the server is longer than the new one, and shorter than the point of the cut.
        await ResumeUploadAsync("longer", 16 * MiB, 12 * MiB, 5 * MiB);
        await ResumeUploadAsync("shorter", 2 * MiB, 12 * MiB, 6 * MiB);

        async Task ResumeUploadAsync(string kind, int oldBytes, int newBytes, int cutAt)
        {
            string name = $"over-{kind}.bin";
            string what = $"upload resumed after a cut, over an existing {kind} file";
            byte[] old = Random(oldBytes, "old-" + kind);
            byte[] replacement = Random(newBytes, "new-" + kind);
            try
            {
                await using (FtpClient client = await Connect())
                {
                    await client.UploadAsync(Local("old-" + kind), $"{mode}/{name}");
                }

                ExpectSame(old, Served(name));
                File.WriteAllText(cut, $"up {cutAt}");
                string broke = await BreaksAsync(async () =>
                {
                    await using FtpClient client = await Connect();
                    await client.UploadAsync(Local("new-" + kind), $"{mode}/{name}");
                });
                Expect(!File.Exists(cut), "the transfer was not cut");

                // The server may still be writing out what it received.
                await Task.Delay(1000);
                Console.WriteLine($"note after the cut ({broke}) the file on the server is {Describe(File.ReadAllBytes(Served(name)), old, replacement)}");

                string outcome;
                try
                {
                    await using FtpClient again = await Connect();
                    var result = await again.ResumeUploadAsync(Local("new-" + kind), $"{mode}/{name}");
                    outcome = $"resumed from {result.StartOffset}";
                }
                catch (FileTransferException refusal)
                {
                    outcome = $"refused: {refusal.Message}";
                }

                byte[] after = File.ReadAllBytes(Served(name));
                string state = Describe(after, old, replacement);
                Check(what, after.AsSpan().SequenceEqual(replacement), $"{outcome}; the file on the server is {state}");
            }
            catch (Exception e)
            {
                Check(what, false, $"{e.GetType().Name}: {e.Message}");
            }
        }

        await CheckAsync("rename", async () =>
        {
            await using FtpClient client = await Connect();
            await client.RenameAsync($"{mode}/a.bin", $"{mode}/b.bin");
            Expect(!File.Exists(Served("a.bin")), "the old name is still there");
            ExpectSame(content, Served("b.bin"));
            return "";
        });
        await CheckAsync("delete", async () =>
        {
            await using FtpClient client = await Connect();
            await client.DeleteFileAsync($"{mode}/b.bin");
            Expect(!File.Exists(Served("b.bin")), "the file is still there");
            return "";
        });

        await CheckAsync("denied login (wrong password)", async () =>
        {
            try
            {
                await using FtpClient client = await FtpClient.ConnectAsync(settings with { Password = "not the password" });
            }
            catch (FileTransferException e)
            {
                return $"refused: {e.ReplyCode} {e.Message}";
            }

            throw new InvalidOperationException("the server let the client in");
        });

        // A file next to the user's root, which no path the client sends may reach. The names differ between modes, as a
        // server that reads "../" at its root as the root itself keeps an upload made this way.
        string outsideName = $"outside-{mode}.bin";
        string outside = Path.Combine(Path.GetDirectoryName(root)!, outsideName);
        byte[] secret = RandomNumberGenerator.GetBytes(1024);
        File.WriteAllBytes(outside, secret);
        await CheckAsync("../ escape, download", async () =>
        {
            try
            {
                await using FtpClient client = await Connect();
                await client.DownloadAsync($"../{outsideName}", Local("stolen.bin"));
            }
            catch (FileTransferException e)
            {
                Expect(!File.Exists(Local("stolen.bin")), "a file arrived");
                return $"refused: {e.ReplyCode} {e.Message}";
            }

            throw new InvalidOperationException("the download succeeded");
        });
        await CheckAsync("../ escape, upload", async () =>
        {
            string answer;
            try
            {
                await using FtpClient client = await Connect();
                await client.UploadAsync(Local("new.bin"), $"../{outsideName}");
                ExpectSame(content, Path.Combine(root, outsideName));
                answer = "the server took the path as one inside the user's root";
            }
            catch (FileTransferException e)
            {
                answer = $"refused: {e.ReplyCode} {e.Message}";
            }

            ExpectSame(secret, outside);
            return answer + "; the file outside is unchanged";
        });
    }

    private static string Counted(string[] handshakes) =>
        string.Join(", ", handshakes.GroupBy(h => h).Select(g => $"{g.Count()} x {g.Key}"));

    private static void CheckResumed(string what, string[] handshakes)
    {
        string[] answered = [.. handshakes.Where(h => h.StartsWith("TLS", StringComparison.Ordinal))];
        Check(what, answered.Length > 0 && answered.All(h => h.EndsWith("resumed", StringComparison.Ordinal)), Counted(handshakes));
    }

    private static string Describe(byte[] found, byte[] old, byte[] replacement)
    {
        ReadOnlySpan<byte> bytes = found;
        string size = $"{found.Length} bytes";
        return bytes.SequenceEqual(replacement) ? $"{size}, the new file"
            : bytes.SequenceEqual(old) ? $"{size}, the old file, unchanged"
            : replacement.AsSpan().StartsWith(bytes) ? $"{size}, the start of the new file"
            : old.AsSpan().StartsWith(bytes) ? $"{size}, the start of the old file"
            : $"{size}, NEITHER the old nor the new file nor the start of one (contents mixed)";
    }

    private static async Task<string> BreaksAsync(Func<Task> transfer)
    {
        try
        {
            await transfer();
        }
        catch (Exception e) when (e is FileTransferException or IOException)
        {
            return e.GetType().Name;
        }

        throw new InvalidOperationException("the transfer did not fail");
    }

    private static void Expect(bool condition, string otherwise)
    {
        if (!condition)
        {
            throw new InvalidOperationException(otherwise);
        }
    }

    private static void ExpectSame(byte[] expected, string path)
    {
        byte[] found = File.ReadAllBytes(path);
        Expect(found.AsSpan().SequenceEqual(expected), $"{Path.GetFileName(path)} has {found.Length} bytes that are not the {expected.Length} expected");
    }

    private static async Task CheckAsync(string what, Func<Task<string>> check)
    {
        try
        {
            Check(what, true, await check());
        }
        catch (Exception e)
        {
            Check(what, false, $"{e.GetType().Name}: {e.Message}");
        }
    }

    private static void Check(string what, bool passed, string detail = "")
    {
        _failures += passed ? 0 : 1;
        Console.WriteLine($"{(passed ? "ok  " : "FAIL")} {what}{(detail.Length == 0 ? "" : ": " + detail)}");
    }
}
