using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Wire.Ssh;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.AspNetCore;
using RecursiveAI.OneFileTransfer.Ftp;
using RecursiveAI.OneFileTransfer.Sftp;
using RecursiveAI.OneFileTransfer.Tls;
using RecursiveAI.OneSsh.Client;

namespace OneFileTransfer.AspNetCore.Tests;

/// <summary>A rig with a hosted SFTP server, its host key in the content root.</summary>
internal static class SftpRig
{
    public const string HostKeyName = "keys/host_key";

    public static Dictionary<string, string?> Settings(string hostKeyPath, Dictionary<string, string?>? settings = null)
    {
        settings ??= Rig.Users();
        settings["FileTransfer:sftp:address"] = "127.0.0.1";
        settings["FileTransfer:sftp:port"] = "0";
        settings["FileTransfer:sftp:hostKeys:0:path"] = hostKeyPath;
        return settings;
    }

    /// <summary>A host key outside any rig's content root; the caller deletes its directory.</summary>
    public static (string Directory, string Path, string Fingerprint) HostKey()
    {
        string directory = System.IO.Directory.CreateTempSubdirectory("hostkey").FullName;
        string path = System.IO.Path.Combine(directory, "host_key");
        return (directory, path, HostKeyFile.Write(path));
    }

    public static int Port(this Rig rig) => rig.App.Services.GetRequiredService<SftpServerService>().LocalEndPoint!.Port;

    public static Task<SftpClient> ConnectAsync(
        int port, string fingerprint, string user = "alice", string? password = Rig.Password, ISigningKey? key = null) =>
        SftpClient.ConnectAsync(new SftpConnectionSettings
        {
            Host = "127.0.0.1",
            Port = port,
            UserName = user,
            Password = password,
            PrivateKey = key,
            HostKeyVerifier = SshHostKeyVerifiers.Fingerprint(fingerprint),
        });
}

public sealed class SftpHostingTests : IDisposable
{
    private readonly (string Directory, string Path, string Fingerprint) _hostKey = SftpRig.HostKey();

    public void Dispose() => Directory.Delete(_hostKey.Directory, recursive: true);

    private Dictionary<string, string?> Settings(Dictionary<string, string?>? settings = null) =>
        SftpRig.Settings(_hostKey.Path, settings);

    private Task<SftpClient> ConnectAsync(Rig rig, string? password = Rig.Password, ISigningKey? key = null) =>
        SftpRig.ConnectAsync(rig.Port(), _hostKey.Fingerprint, password: password, key: key);

    [Fact]
    public async Task ConfiguredUsersLogInByPasswordOrAuthorizedKeyAndShareFilesWithTheWebProtocols()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var clientKey = (IDisposable)PrivateKey.FromECDsa(key, ownsKey: false);
        var signing = (ISigningKey)clientKey;
        Dictionary<string, string?> settings = Settings();
        settings["FileTransfer:users:0:authorizedKeys:0"] =
            "ecdsa-sha2-nistp256 " + Convert.ToBase64String(SshPublicKey.FromPublicKeyInfo(signing.PublicKey).Blob.Span);
        await using Rig rig = await Rig.StartAsync(app => app.MapWebDav("/dav"), settings);
        using HttpClient http = Rig.Client();

        byte[] content = RandomNumberGenerator.GetBytes(300_000);
        await using (SftpClient client = await ConnectAsync(rig))
        {
            await client.UploadAsync(new MemoryStream(content), "from-sftp");
        }

        Assert.Equal(content, await http.GetByteArrayAsync(new Uri(rig.Https, "/dav/from-sftp")));
        using (HttpResponseMessage put = await http.PutAsync(new Uri(rig.Https, "/dav/from-webdav"), new ByteArrayContent(content)))
        {
            Assert.Equal(HttpStatusCode.Created, put.StatusCode);
        }

        await using (SftpClient client = await ConnectAsync(rig, password: null, signing))
        {
            var read = new MemoryStream();
            await client.DownloadAsync("from-webdav", read);
            Assert.Equal(content, read.ToArray());
        }

        Assert.Contains("/from-sftp", rig.Uploaded);
        Assert.Contains(rig.Logs.Entries, e => e.Id.Id == 1203);

        // The SSH layer's records, under their own ids.
        Assert.Contains(rig.Logs.Entries, e => e.Id.Id == 1400 && Equals(e.Fields["Result"], "accepted"));
        Assert.Contains(rig.Logs.Entries, e => e.Id.Id == 1401);
        Assert.Contains(rig.Logs.Entries, e => e.Id.Id == 1402 && Equals(e.Fields["Subsystem"], "sftp"));
        Assert.DoesNotContain(Rig.Password, rig.Logs.Text, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task LoginBackOffCountsAcrossProtocols(bool failOverSftp)
    {
        Dictionary<string, string?> settings = Settings();
        settings["FileTransfer:limits:maxLoginFailuresPerUser"] = "2";
        settings["FileTransfer:limits:maxLoginFailuresPerAddress"] = "1000";
        settings["FileTransfer:limits:loginBackoff"] = "00:01:00";
        await using Rig rig = await Rig.StartAsync(app => app.MapWebDav("/dav"), settings);
        using var http = new HttpClient(Rig.TrustAll());

        async Task<HttpStatusCode> PutAsync(string password)
        {
            using var request = new HttpRequestMessage(HttpMethod.Put, new Uri(rig.Https, "/dav/file")) { Content = new ByteArrayContent([1]) };
            request.Headers.Authorization = Rig.Basic(password: password);
            using HttpResponseMessage response = await http.SendAsync(request);
            return response.StatusCode;
        }

        for (int i = 0; i < 3; i++)
        {
            if (failOverSftp)
            {
                await Assert.ThrowsAnyAsync<Exception>(() => ConnectAsync(rig, "wrong password"));
            }
            else
            {
                await PutAsync("wrong password");
            }
        }

        // The right password is now refused over both.
        await Assert.ThrowsAnyAsync<Exception>(() => ConnectAsync(rig));
        Assert.False((int)await PutAsync(Rig.Password) < 300);
        Assert.Contains(rig.Logs.Entries, e => e.Id.Id == 1400 && Equals(e.Fields["Result"], "rejected"));
        Assert.DoesNotContain("wrong password", rig.Logs.Text, StringComparison.Ordinal);
    }

    [Fact]
    public async Task SessionsPerUserCountAcrossProtocols()
    {
        Dictionary<string, string?> settings = Settings();
        settings["FileTransfer:limits:maxSessionsPerUser"] = "1";
        await using Rig rig = await Rig.StartAsync(
            settings: settings,
            services: (_, transfer) => transfer.ConfigureFtpServer((_, ftp) => ftp with
            {
                EndPoint = new IPEndPoint(IPAddress.Loopback, 0),
                Tls = new TlsSettings(Rig.Certificate),
            }));
        int ftpPort = rig.App.Services.GetRequiredService<FtpServerService>().LocalEndPoint!.Port;
        await using (await FtpClient.ConnectAsync(new FtpClientSettings
        {
            Host = "127.0.0.1",
            Port = ftpPort,
            UserName = "alice",
            Password = Rig.Password,
            CertificateHostName = "localhost",
            TrustedRoots = [Rig.Certificate],
        }))
        {
            await Assert.ThrowsAnyAsync<Exception>(async () =>
            {
                await using SftpClient client = await ConnectAsync(rig);
                await client.UploadAsync(new MemoryStream([1]), "over-the-limit");
            });
        }

        Assert.DoesNotContain("/over-the-limit", rig.Uploaded);

        // With the FTP session gone, the same login works.
        var clock = System.Diagnostics.Stopwatch.StartNew();
        while (!rig.Uploaded.Contains("/within-the-limit"))
        {
            try
            {
                await using SftpClient client = await ConnectAsync(rig);
                await client.UploadAsync(new MemoryStream([1]), "within-the-limit");
            }
            catch (Exception) when (clock.Elapsed < TimeSpan.FromSeconds(10))
            {
                await Task.Delay(100);
            }
        }
    }

    public static TheoryData<string, string, string> Mistakes => new()
    {
        { "hostKeys:0:path", "missing", "ssh-keygen" },
        { "hostKeys:0:path", "garbage", "not an OpenSSH private key" },
        { "hostKeys:0:path", "exposed", "chmod 600" },
        { "hostKeys:0:path", "unreadable", "cannot be read" },
        { "hostKeys:0:path", "a directory", "cannot be read" },
        { "hostKeys:0:passphrase", "encrypted", "needs its passphrase" },
        { "hostKeys:0:passphrase", "wrong passphrase", "does not open" },
        { "hostKeys:1:path", "twice", "already a host key" },
        { "hostKeys", "none", "ssh-keygen" },
    };

    [Theory]
    [MemberData(nameof(Mistakes))]
    public async Task AHostKeyThatCannotBeUsedStopsStartupNamingOnlyTheSetting(string setting, string mistake, string says)
    {
        Assert.SkipWhen(mistake is "exposed" or "unreadable" && (OperatingSystem.IsWindows() || Environment.IsPrivilegedProcess),
            "Needs Unix file permissions and an ordinary user.");
        const string Passphrase = "not-the-passphrase-12345";
        string path = System.IO.Path.Combine(_hostKey.Directory, "secretly-named-key");
        HostKeyFile.Write(path, encrypted: mistake is "encrypted" or "wrong passphrase");
        Dictionary<string, string?> settings = SftpRig.Settings(path);
        switch (mistake)
        {
            case "missing":
                File.Delete(path);
                break;
            case "a directory":
                File.Delete(path);
                Directory.CreateDirectory(path);
                break;
            case "garbage":
                File.WriteAllText(path, "private-material-that-is-not-a-key");
                break;
            case "exposed" when !OperatingSystem.IsWindows():
                File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.GroupRead);
                break;
            case "unreadable" when !OperatingSystem.IsWindows():
                File.SetUnixFileMode(path, UnixFileMode.None);
                break;
            case "wrong passphrase":
                settings["FileTransfer:sftp:hostKeys:0:passphrase"] = Passphrase;
                break;
            case "twice":
                settings["FileTransfer:sftp:hostKeys:1:path"] = _hostKey.Path;
                break;
            case "none":
                settings.Remove("FileTransfer:sftp:hostKeys:0:path");
                break;
        }

        var error = await Assert.ThrowsAsync<FileTransferConfigurationException>(() => Rig.StartAsync(settings: settings));
        Assert.Equal($"FileTransfer:sftp:{setting}", error.Setting);
        Assert.Contains(says, error.Message, StringComparison.Ordinal);
        string all = error.ToString();
        Assert.DoesNotContain("secretly-named-key", all, StringComparison.Ordinal);
        Assert.DoesNotContain("private-material", all, StringComparison.Ordinal);
        Assert.DoesNotContain(Passphrase, all, StringComparison.Ordinal);
        Assert.Null(error.InnerException);
    }

    [Theory]
    [InlineData("port", "70000")]
    [InlineData("address", "somewhere")]
    [InlineData("maxDataBytes", "1")]
    [InlineData("maxVersion", "7")]
    [InlineData("idleTimeout", "00:00:00")]
    [InlineData("unknown", "1")]
    public async Task ABadSftpSettingStopsStartup(string name, string value)
    {
        Dictionary<string, string?> settings = Settings();
        settings[$"FileTransfer:sftp:{name}"] = value;
        var error = await Assert.ThrowsAsync<FileTransferConfigurationException>(() => Rig.StartAsync(settings: settings));
        Assert.Equal($"FileTransfer:sftp:{name}", error.Setting);
    }
}

public partial class IdentityTests
{
    [Fact]
    public async Task SftpHonoursIdentityPasswordsLockoutAndTwoFactor()
    {
        (string directory, string path, string fingerprint) = SftpRig.HostKey();
        try
        {
            await using Rig rig = await StartAsync(
                ("FileTransfer:sftp:address", "127.0.0.1"),
                ("FileTransfer:sftp:port", "0"),
                ("FileTransfer:sftp:hostKeys:0:path", path));
            await CreateAsync(rig, "carol");
            await CreateAsync(rig, "dave", twoFactor: true);

            Task<SftpClient> ConnectAsync(string user, string password) =>
                SftpRig.ConnectAsync(rig.Port(), fingerprint, user, password);

            await using (SftpClient client = await ConnectAsync("carol", Password))
            {
                await client.UploadAsync(new MemoryStream([1]), "file");
            }

            Assert.True(File.Exists(System.IO.Path.Combine(rig.Root, "files", "carol", "file")));
            await Assert.ThrowsAnyAsync<Exception>(() => ConnectAsync("dave", Password));

            // Locked out over one protocol is locked out over the other.
            for (int i = 0; i < 3; i++)
            {
                await PutAsync(rig, "carol", "wrong");
            }

            await Assert.ThrowsAnyAsync<Exception>(() => ConnectAsync("carol", Password));
            Assert.Contains(rig.Logs.Entries, e => e.Id.Id == 1300 && e.Message.Contains("locked out", StringComparison.Ordinal));
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }
}

public partial class LifecycleTests
{
    [Theory]
    [InlineData(30, true)]
    [InlineData(1, false)]
    public async Task AnSftpTransferUnderWayHasTheShutdownTimeoutToFinish(int timeoutSeconds, bool finishes)
    {
        (string directory, string path, string fingerprint) = SftpRig.HostKey();
        try
        {
            Rig rig = await Rig.StartAsync(
                settings: SftpRig.Settings(path),
                services: (services, _) => services.Configure<HostOptions>(o => o.ShutdownTimeout = TimeSpan.FromSeconds(timeoutSeconds)));
            try
            {
                int port = rig.Port();
                await using SftpClient client = await SftpRig.ConnectAsync(port, fingerprint);
                var source = new PausedStream();
                Task upload = client.UploadAsync(source, "slow");
                await source.Started.Task.WaitAsync(TimeSpan.FromSeconds(20));

                Task stop = rig.App.StopAsync();
                if (finishes)
                {
                    await Task.Delay(500);
                    Assert.False(stop.IsCompleted);
                    await Assert.ThrowsAnyAsync<Exception>(() => SftpRig.ConnectAsync(port, fingerprint));
                    source.Resume.SetResult();
                    await upload.WaitAsync(TimeSpan.FromSeconds(20));
                }

                await Record.ExceptionAsync(() => stop.WaitAsync(TimeSpan.FromSeconds(20)));
                Assert.True(stop.IsCompleted);
                source.Resume.TrySetResult();
                if (!finishes)
                {
                    await Assert.ThrowsAnyAsync<Exception>(() => upload.WaitAsync(TimeSpan.FromSeconds(20)));
                }

                Assert.Equal(finishes, rig.Uploaded.Contains("/slow"));
                Assert.Equal(finishes, File.Exists(rig.FilePath("slow")));
                Assert.Contains(rig.Logs.Entries, e => e.Id.Id == 1204);
            }
            finally
            {
                await rig.DisposeAsync();
            }
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }
}
