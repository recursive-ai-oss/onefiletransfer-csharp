using System.Linq;
using System.Security.Cryptography;
using Renci.SshNet;
using Renci.SshNet.Common;

// SSH.NET, as a black box, against SftpServer.Listen (tests/Interop/SftpHost --listen), which sshnet.sh starts. Every upload
// is checked against what the server holds (its disk, or the storage target OFT_TARGET names, read with the Store tool that
// STORE_DLL names), and cuts are made by the relay in front of the server.
//
// Usage: SshNetClient <host work directory> <client work directory> <private key> ; SFTPHOST_PASSWORD, PORT, RELAY_PORT and
// FINGERPRINT in the environment.

const int MiB = 1024 * 1024;
string host = args[0];
string local = Directory.CreateDirectory(args[1]).FullName;
string keyFile = args[2];
string Variable(string name) => Environment.GetEnvironmentVariable(name) ?? throw new ArgumentException(name + " is not set.");
string password = Variable("SFTPHOST_PASSWORD");
int port = int.Parse(Variable("PORT"), System.Globalization.CultureInfo.InvariantCulture);
int relayPort = int.Parse(Variable("RELAY_PORT"), System.Globalization.CultureInfo.InvariantCulture);
string fingerprint = Variable("FINGERPRINT")["SHA256:".Length..].TrimEnd('=');
string target = Environment.GetEnvironmentVariable("OFT_TARGET") is { Length: > 0 } given ? given : "local";
string copies = Path.Combine(local, "stored");
string cut = Path.Combine(host, "cut");
int failures = 0;

string Local(string name) => Path.Combine(local, name);
string Served(string name) => StoredAt("sam", name);

// The path of a file with what the user's path holds now; nothing is there when it holds nothing. On local disk it is the
// server's own file.
string StoredAt(string user, string name)
{
    if (target == "local")
    {
        return Path.Combine(host, "files", user, name);
    }

    string copy = Path.Combine(copies, user, name);
    Store("get", user, name, copy);
    return copy;
}

void Store(params string[] arguments)
{
    using var process = System.Diagnostics.Process.Start("dotnet", [Variable("STORE_DLL"), .. arguments]);
    process.WaitForExit();
    Expect(process.ExitCode == 0, "the storage target could not be read");
}

SftpClient Connect(int to, AuthenticationMethod method)
{
    var client = new SftpClient(new ConnectionInfo("127.0.0.1", to, "sam", method) { Timeout = TimeSpan.FromSeconds(30) })
    {
        OperationTimeout = TimeSpan.FromSeconds(30),
    };
    client.HostKeyReceived += (_, e) => e.CanTrust = e.FingerPrintSHA256.TrimEnd('=') == fingerprint;
    client.Connect();
    return client;
}

AuthenticationMethod Password(string value) => new PasswordAuthenticationMethod("sam", value);
AuthenticationMethod Key() => new PrivateKeyAuthenticationMethod("sam", new PrivateKeyFile(keyFile));

byte[] Random(int bytes, string name)
{
    byte[] content = RandomNumberGenerator.GetBytes(bytes);
    File.WriteAllBytes(Local(name), content);
    return content;
}

void Upload(SftpClient client, string name, string remote)
{
    using var source = File.OpenRead(Local(name));
    client.UploadFile(source, remote, canOverride: true);
}

void Download(SftpClient client, string remote, string name)
{
    using var sink = File.Create(Local(name));
    client.DownloadFile(remote, sink);
}

void Check(string what, Func<string> check)
{
    try
    {
        string detail = check();
        Console.WriteLine($"ok   {what}{(detail.Length == 0 ? "" : ": " + detail)}");
    }
    catch (Exception e)
    {
        failures++;
        Console.WriteLine($"FAIL {what}: {e.GetType().Name}: {e.Message}");
    }
}

void Expect(bool condition, string otherwise)
{
    if (!condition)
    {
        throw new InvalidOperationException(otherwise);
    }
}

void Same(byte[] expected, string path)
{
    byte[] found = File.ReadAllBytes(path);
    Expect(found.AsSpan().SequenceEqual(expected), $"{Path.GetFileName(path)} has {found.Length} bytes that are not the {expected.Length} expected");
}

string Breaks(Action transfer)
{
    try
    {
        transfer();
    }
    catch (Exception e) when (e is SshException or IOException or System.Net.Sockets.SocketException or ObjectDisposedException)
    {
        return e.GetType().Name;
    }

    throw new InvalidOperationException("the transfer did not fail");
}

byte[] content = Random(12 * MiB, "new.bin");
foreach ((string auth, Func<AuthenticationMethod> method) in new (string, Func<AuthenticationMethod>)[] { ("password", () => Password(password)), ("public key", Key) })
{
    string directory = auth.Replace(' ', '-');
    Console.WriteLine($"== SSH.NET, {auth} login, client to server, {target} target");
    Check("login", () =>
    {
        using SftpClient client = Connect(port, method());
        ConnectionInfo info = client.ConnectionInfo;
        return $"{info.ClientVersion} to {info.ServerVersion}, SFTP version {client.ProtocolVersion}, {info.CurrentKeyExchangeAlgorithm}, "
            + $"host key {info.CurrentHostKeyAlgorithm}, {info.CurrentClientEncryption}";
    });
    Check("create directory, upload", () =>
    {
        using SftpClient client = Connect(port, method());
        client.CreateDirectory(directory);
        Upload(client, "new.bin", directory + "/a.bin");
        Same(content, Served(directory + "/a.bin"));
        return "12 MiB, bytes compared on the server's disk";
    });
    Check("list", () =>
    {
        using SftpClient client = Connect(port, method());
        var file = client.ListDirectory(directory).Single(f => f.Name == "a.bin");
        Expect(file.Length == content.Length, $"listed with {file.Length} bytes");
        return $"size {file.Length}";
    });
    Check("download", () =>
    {
        using SftpClient client = Connect(port, method());
        Download(client, directory + "/a.bin", "down.bin");
        Same(content, Local("down.bin"));
        return "bytes compared";
    });
    Check("rename", () =>
    {
        using SftpClient client = Connect(port, method());
        client.RenameFile(directory + "/a.bin", directory + "/b.bin");
        Expect(!File.Exists(Served(directory + "/a.bin")), "the old name is still there");
        Same(content, Served(directory + "/b.bin"));
        return "";
    });
    Check("delete", () =>
    {
        using SftpClient client = Connect(port, method());
        client.DeleteFile(directory + "/b.bin");
        Expect(!File.Exists(Served(directory + "/b.bin")), "the file is still there");
        return "";
    });
}

Console.WriteLine("== SSH.NET, transfers cut by the network and resumed (password login, the same target)");
Check("download resumed after a cut, over an existing longer local file", () =>
{
    using (SftpClient client = Connect(port, Password(password)))
    {
        Upload(client, "new.bin", "whole.bin");
    }

    byte[] old = Random(16 * MiB, "over.bin");
    File.WriteAllText(cut, $"down {4 * MiB}");

    // SSH.NET has no resume of its own: the old file is replaced from the start, and the rest is read by position.
    string broke = Breaks(() =>
    {
        using SftpClient client = Connect(relayPort, Password(password));
        Download(client, "whole.bin", "over.bin");
    });
    Expect(!File.Exists(cut), "the transfer was not cut");
    long there = new FileInfo(Local("over.bin")).Length;
    Expect(there is > 0 and < 12 * MiB, $"{there} bytes arrived before the cut");
    using (SftpClient client = Connect(relayPort, Password(password)))
    using (var source = client.OpenRead("whole.bin"))
    using (var sink = new FileStream(Local("over.bin"), FileMode.Append))
    {
        source.Seek(there, SeekOrigin.Begin);
        source.CopyTo(sink);
    }

    Same(content, Local("over.bin"));
    return $"cut ({broke}); carried on from {there}";
});

// The old file on the server is longer than the new one, or shorter than the point of the cut. The cuts lie late enough that
// an S3 target, which keeps whole parts of 8 MiB, has often taken one; when it has not, nothing is kept and the size is 0.
foreach ((string kind, int oldBytes, int cutAt) in new[] { ("longer", 16 * MiB, 10 * MiB), ("shorter", 2 * MiB, 11 * MiB) })
{
    Check($"upload resumed after a cut, over an existing {kind} file", () =>
    {
        string name = $"over-{kind}.bin";
        byte[] old = Random(oldBytes, "old-" + kind);
        byte[] replacement = Random(12 * MiB, "new-" + kind);
        using (SftpClient client = Connect(port, Password(password)))
        {
            Upload(client, "old-" + kind, name);
        }

        Same(old, Served(name));
        File.WriteAllText(cut, $"up {cutAt}");
        string broke = Breaks(() =>
        {
            using SftpClient client = Connect(relayPort, Password(password));
            Upload(client, "new-" + kind, name);
        });
        Expect(!File.Exists(cut), "the transfer was not cut");
        Thread.Sleep(3000);
        Same(old, Served(name));

        // What a client does to resume: ask how much is there, and write the rest from that position.
        long there;
        using (SftpClient client = Connect(relayPort, Password(password)))
        {
            // Until the server has noticed the cut and kept what arrived, it reports the old file, and would refuse to add
            // to it: a client asks again.
            var patience = System.Diagnostics.Stopwatch.StartNew();
            while ((there = client.GetAttributes(name).Size) == oldBytes && patience.Elapsed < TimeSpan.FromSeconds(30))
            {
                Thread.Sleep(200);
            }

            Expect(there != oldBytes && there < replacement.Length, $"the server reports {there} bytes to resume from");
            using var remote = client.Open(name, FileMode.Open, FileAccess.Write);
            using var source = File.OpenRead(Local("new-" + kind));
            remote.Seek(there, SeekOrigin.Begin);
            source.Position = there;
            source.CopyTo(remote);
        }

        Same(replacement, Served(name));
        return $"cut ({broke}); the old file stayed; carried on from {there}; the file on the server is the new one";
    });
}

Console.WriteLine("== SSH.NET, what must be refused");
Check("denied login (wrong password)", () =>
{
    try
    {
        using SftpClient client = Connect(port, Password("not the password"));
    }
    catch (SshAuthenticationException e)
    {
        return "refused: " + e.Message;
    }

    throw new InvalidOperationException("the server let the client in");
});
// A file of another user, beside this one's root.
byte[] secret = RandomNumberGenerator.GetBytes(1024);
File.WriteAllBytes(Local("secret.bin"), secret);
if (target == "local")
{
    Directory.CreateDirectory(Path.Combine(host, "files", "other"));
    File.WriteAllBytes(Path.Combine(host, "files", "other", "outside.bin"), secret);
}
else
{
    Store("put", Local("secret.bin"), "other", "outside.bin");
}

foreach (string path in new[] { "../other/outside.bin", "/../other/outside.bin" })
{
    Check($"escape, download {path}", () =>
    {
        try
        {
            using SftpClient client = Connect(port, Password(password));
            Download(client, path, "stolen.bin");
        }
        catch (SshException e)
        {
            return $"refused: {e.GetType().Name}: {e.Message}";
        }

        throw new InvalidOperationException("the download succeeded");
    });
    Check($"escape, upload {path}", () =>
    {
        try
        {
            using SftpClient client = Connect(port, Password(password));
            Upload(client, "new.bin", path);
        }
        catch (SshException e)
        {
            Same(secret, StoredAt("other", "outside.bin"));
            return $"refused: {e.GetType().Name}: {e.Message}; the file outside is unchanged";
        }

        throw new InvalidOperationException("the upload succeeded");
    });
}

Console.WriteLine(failures == 0 ? "all checks passed" : $"{failures} checks FAILED");
return failures == 0 ? 0 : 1;
