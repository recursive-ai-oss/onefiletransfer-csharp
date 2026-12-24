using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using RecursiveAI.OneFileTransfer.As2;
using RecursiveAI.OneFileTransfer.S3;
using RecursiveAI.OneFileTransfer.Users;
using RecursiveAI.OneFileTransfer.WebDav;
using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.AspNetCore;
using RecursiveAI.OneFileTransfer.AspNetCore.Configuration;
using RecursiveAI.OneFileTransfer.Sessions;

namespace OneFileTransfer.AspNetCore.Tests;

public class ConfigurationTests
{
    // Stands for anything secret that could sit where a mistake is found.
    private const string Canary = "canary-secret-value";

    [Theory]
    [InlineData("users:0:password", Canary, "FileTransfer:users:0:password")]
    [InlineData("users:0:passwordHash", Canary, "FileTransfer:users:0:passwordHash")]
    [InlineData("users:0:permision", "read", "FileTransfer:users:0:permision")]
    [InlineData("users:0:permissions:0", "raed", "FileTransfer:users:0:permissions")]
    [InlineData("users:0:permissions", Canary, "FileTransfer:users:0:permissions")]
    [InlineData("users:0:quotaBytes", Canary, "FileTransfer:users:0:quotaBytes")]
    [InlineData("users:0:storage", "nowhere", "FileTransfer:users:0:storage")]
    [InlineData("users:0:accessKeys:0:secretKey", Canary, "FileTransfer:users:0:accessKeys:0:secretKey")]
    [InlineData("storage:default:type", "ftp", "FileTransfer:storage:default:type")]
    [InlineData("storage:cloud:type", "s3", "FileTransfer:storage:cloud:bucket")]
    [InlineData("limits:maxFileBytes", "-1", "FileTransfer:limits:maxFileBytes")]
    [InlineData("limits:idleTimeout", "30", "FileTransfer:limits:idleTimeout")]
    [InlineData("limits:loginTimeout", "25.00:00:00", "FileTransfer:limits:loginTimeout")]
    [InlineData("limits:loginFailureMemory", "366.00:00:00", "FileTransfer:limits:loginFailureMemory")]
    [InlineData("ftp:dataConnectionTimeout", "25.00:00:00", "FileTransfer:ftp:dataConnectionTimeout")]
    [InlineData("temporaryUploadSuffixes:0", "a/b", "FileTransfer:temporaryUploadSuffixes")]
    [InlineData("webDav:allowBasicOverPlaintext", "yes", "FileTransfer:webDav:allowBasicOverPlaintext")]
    [InlineData("s3:region:x", "y", "FileTransfer:s3:region")]
    [InlineData("ftp:port", "70000", "FileTransfer:ftp:port")]
    [InlineData("ftp:port", "2121", "FileTransfer:ftp:certificate")]
    [InlineData("ftp:certificate:path", "missing.pfx", "FileTransfer:ftp:certificate:path")]
    [InlineData("as2:identity:name", "me", "FileTransfer:as2:identity:certificates")]
    [InlineData("sftp:port", "22", "FileTransfer:sftp:hostKeys")]
    [InlineData("usres:0:name", "bob", "FileTransfer:usres")]
    public async Task AMistakeStopsStartupAndNamesTheSetting(string key, string value, string setting)
    {
        var settings = Rig.Users();
        settings["FileTransfer:" + key] = value;
        if (key == "users:0:password")
        {
            settings.Remove("FileTransfer:users:0:passwordHash");
        }

        var error = await Assert.ThrowsAsync<FileTransferConfigurationException>(() => Rig.StartAsync(settings: settings));
        Assert.Equal(setting, error.Setting);
        Assert.Contains(setting, error.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(Canary, error.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain(Rig.Secret, error.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task AMissingSectionAndAnApplicationWithoutUsersDoNotStart()
    {
        var error = await Assert.ThrowsAsync<FileTransferConfigurationException>(() => Rig.StartAsync(settings: []));
        Assert.Equal("FileTransfer", error.Setting);

        error = await Assert.ThrowsAsync<FileTransferConfigurationException>(
            () => Rig.StartAsync(settings: new() { ["FileTransfer:storage:default:type"] = "memory" }));
        Assert.Equal("FileTransfer:users", error.Setting);
    }

    [Fact]
    public void TheLimitsOnWhatARequestMayCostAreRead()
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=test.invalid", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using X509Certificate2 certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(1));
        string folder = Directory.CreateTempSubdirectory("config-").FullName;
        string pem = Path.Combine(folder, "station.pem");
        string keyFile = Path.Combine(folder, "station.key");
        File.WriteAllText(pem, certificate.ExportCertificatePem());
        File.WriteAllText(keyFile, key.ExportPkcs8PrivateKeyPem());
        var settings = new Dictionary<string, string?>
        {
            ["f:storage:default:type"] = "memory",
            ["f:webDav:maxLocksPerResource"] = "3",
            ["f:webDav:maxLockOwnerCharacters"] = "200",
            ["f:webDav:maxRequestedPropertyNameCharacters"] = "300",
            ["f:webDav:maxLockDiscoveryCharacters"] = "5000",
            ["f:s3:maxRequestDocumentElements"] = "400",
            ["f:as2:identity:name"] = "Station",
            ["f:as2:identity:certificates:0:path"] = pem,
            ["f:as2:identity:certificates:0:keyPath"] = keyFile,
            ["f:as2:partners:0:name"] = "Partner",
            ["f:as2:partners:0:signingCertificates:0"] = pem,
            ["f:as2:maxMessageBytes"] = "500",
            ["f:as2:maxUnverifiedBytes"] = "700",
            ["f:as2:maxUnverifiedBytesPerAddress"] = "600",
            ["f:as2:maxReceiveTime"] = "00:02:00",
        };
        IConfigurationRoot configuration = new ConfigurationBuilder().AddInMemoryCollection(settings).Build();

        ConfigurationReader read = ConfigurationReader.Read(
            configuration.GetSection("f"), "f", folder, new Dictionary<string, Storage>());

        var host = new TransferHost(new TransferHostSettings { Authenticator = CallbackAuthenticator.Passwords((_, _) => null) });
        WebDavSettings webDav = read.WebDav(new WebDavSettings { Host = host });
        Assert.Equal((3, 200, 300), (webDav.MaxLocksPerResource, webDav.MaxLockOwnerCharacters, webDav.MaxRequestedPropertyNameCharacters));
        Assert.Equal(5000, webDav.MaxLockDiscoveryCharacters);
        S3ServerSettings s3 = read.S3(new S3ServerSettings { Host = host, EndPoint = new IPEndPoint(IPAddress.Loopback, 0) });
        Assert.Equal(400, s3.MaxRequestDocumentElements);
        As2ServerSettings as2 = read.As2!.Apply(new As2ServerSettings
        {
            Host = host,
            Identity = read.As2.Identity,
            Partners = read.As2.Partners,
        });
        var limits = as2.Processing.Limits;
        Assert.Equal((500, 700, 600), (limits.MaxMessageBytes, limits.MaxUnverifiedBytes, limits.MaxUnverifiedBytesPerAddress));
        Assert.Equal(TimeSpan.FromMinutes(2), limits.MaxReceiveTime);
        Directory.Delete(folder, recursive: true);
    }

    [Theory]
    [InlineData("", null)]
    [InlineData(", \"temporaryUploadSuffixes\": []", "")]
    [InlineData(", \"temporaryUploadSuffixes\": [\".part\", \".tmp\"]", ".part .tmp")]
    public void TemporaryUploadSuffixesComeFromAJsonFile(string setting, string? expected)
    {
        string json = $$"""{ "FileTransfer": { "storage": { "default": { "type": "memory" } }{{setting}} } }""";
        IConfigurationRoot configuration = new ConfigurationBuilder().AddJsonStream(new MemoryStream(Encoding.UTF8.GetBytes(json))).Build();

        ConfigurationReader read = ConfigurationReader.Read(
            configuration.GetSection("FileTransfer"), "FileTransfer", AppContext.BaseDirectory, new Dictionary<string, Storage>());

        Assert.Equal(expected, read.TemporaryUploadSuffixes is { } suffixes ? string.Join(' ', suffixes) : null);
    }

    // appsettings.json itself, since an empty list and a null reach configuration differently.
    [Theory]
    [InlineData("[]", HttpStatusCode.Forbidden)]
    [InlineData("[\"read\"]", HttpStatusCode.OK)]
    [InlineData("null", null)]
    [InlineData("{}", null)]
    public async Task PermissionsFromAJsonFileNeverDefaultToMoreThanIsWritten(string permissions, HttpStatusCode? expected)
    {
        string hash = RecursiveAI.OneFileTransfer.Users.PasswordHash.Create(Rig.Password, iterations: 1000);
        string json = $$"""
            { "FileTransfer": {
                "storage": { "default": { "type": "memory" } },
                "users": [ { "name": "alice", "passwordHash": "{{hash}}", "permissions": {{permissions}} } ] } }
            """;
        IConfigurationRoot configuration = new ConfigurationBuilder().AddJsonStream(new MemoryStream(Encoding.UTF8.GetBytes(json))).Build();
        var settings = configuration.AsEnumerable().Where(p => p.Key.StartsWith("FileTransfer:", StringComparison.Ordinal))
            .ToDictionary(p => p.Key, p => p.Value);
        WebApplicationBuilder builder = WebApplication.CreateBuilder();
        builder.Configuration.Sources.Clear();
        builder.Configuration.AddJsonStream(new MemoryStream(Encoding.UTF8.GetBytes(json)));
        builder.Services.AddOneFileTransfer(builder.Configuration.GetSection("FileTransfer"));
        await using WebApplication app = builder.Build();
        if (expected is null)
        {
            var error = Assert.Throws<FileTransferConfigurationException>(() => app.Services.GetRequiredService<TransferHost>());
            Assert.Equal("FileTransfer:users:0:permissions", error.Setting);
            return;
        }

        TransferHost host = app.Services.GetRequiredService<TransferHost>();
        await using var session = await host.LoginAsync(
            new RecursiveAI.OneFileTransfer.Users.PasswordCredential("alice", Rig.Password),
            new TransferConnection("test", null, true));
        if (expected == HttpStatusCode.Forbidden)
        {
            Assert.Equal(RecursiveAI.OneFileTransfer.Permissions.None, session.User.Permissions);
        }
        else
        {
            Assert.Equal(RecursiveAI.OneFileTransfer.Permissions.Read, session.User.Permissions);
        }
    }

    [Fact]
    public async Task LimitsAndAUsersFileApply()
    {
        string directory = Directory.CreateTempSubdirectory("users").FullName;
        try
        {
            string file = System.IO.Path.Combine(directory, "users.json");
            string hash = RecursiveAI.OneFileTransfer.Users.PasswordHash.Create(Rig.Password, iterations: 1000);
            File.WriteAllText(file, $$"""{ "users": [ { "name": "alice", "passwordHash": "{{hash}}" } ] }""");
            var settings = new Dictionary<string, string?>
            {
                ["FileTransfer:storage:default:type"] = "local",
                ["FileTransfer:storage:default:directory"] = "files/{user}",
                ["FileTransfer:usersFile"] = file,
                ["FileTransfer:limits:maxFileBytes"] = "10",
            };
            await using Rig rig = await Rig.StartAsync(app => app.MapWebDav(), settings);
            using HttpClient http = Rig.Client();
            using HttpResponseMessage small = await http.PutAsync(new Uri(rig.Https, "/small"), new ByteArrayContent(new byte[10]));
            Assert.Equal(HttpStatusCode.Created, small.StatusCode);
            using HttpResponseMessage large = await http.PutAsync(new Uri(rig.Https, "/large"), new ByteArrayContent(new byte[11]));
            Assert.Equal(HttpStatusCode.RequestEntityTooLarge, large.StatusCode);
            Assert.False(File.Exists(rig.FilePath("large")));
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }
}
