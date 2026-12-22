using System.Net;
using System.Security.Cryptography.X509Certificates;
using OneFileTransfer.Tests.As2;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.As2;
using RecursiveAI.OneFileTransfer.Ftp;
using RecursiveAI.OneFileTransfer.S3;
using RecursiveAI.OneFileTransfer.Stores;
using RecursiveAI.OneFileTransfer.Users;

namespace OneFileTransfer.Tests;

/// <summary>What the one-line servers and clients do for a program that uses nothing else.</summary>
public sealed class HappyPathTests
{
    private static MemoryStream Bytes(string text) => new(Encoding.UTF8.GetBytes(text));

    private static CallbackAuthenticator Users(Storage storage) =>
        CallbackAuthenticator.Passwords((name, _) => new User(name, storage));

    private static FtpClientSettings Client(FtpServer server) => new()
    {
        Host = "127.0.0.1",
        Port = server.LocalEndPoint.Port,
        UserName = "alice",
        Password = "test-password",
        AcceptAnyCertificate = true,
    };

    private static async Task<string> TextAsync(MemoryFileStore store, string path)
    {
        await using Stream content = await store.OpenReadAsync(VirtualPath.Parse(path), ByteRange.All, CancellationToken.None);
        return await new StreamReader(content).ReadToEndAsync();
    }

    [Fact]
    public async Task OnUploadIsAwaitedWithTheFileOpenAndThenClosed()
    {
        List<string> uploads = [];
        Stream? seen = null;

        // On disk, whose streams say when they have been closed.
        string directory = Directory.CreateTempSubdirectory("uploads-").FullName;
        await using FtpServer server = FtpServer.Listen(0, FtpRig.Tls, auth: Users(Storage.Local(directory)),
            onUpload: async (user, path, stream) =>
            {
                await Task.Delay(100);
                seen = stream;
                uploads.Add($"{user.Name} {path} {await new StreamReader(stream, leaveOpen: true).ReadToEndAsync()}");
            },
            address: IPAddress.Loopback);
        await using FtpClient client = await FtpClient.ConnectAsync(Client(server));

        await client.UploadAsync(Bytes("hello"), "greeting");

        // Both hold only if the server waited for the callback before answering.
        Assert.Equal(["alice /greeting hello"], uploads);
        await Assert.ThrowsAnyAsync<ObjectDisposedException>(async () => await seen!.ReadExactlyAsync(new byte[1]));
        Directory.Delete(directory, recursive: true);
    }

    [Fact]
    public async Task OnUploadMayBeAPlainLambdaAndPreCommitRefuses()
    {
        var store = new MemoryFileStore();
        List<string> uploads = [];
        await using FtpServer server = FtpServer.Listen(0, FtpRig.Tls, auth: Users(Storage.Custom(store)),
            onUpload: (user, path, stream) => uploads.Add($"{path} {stream.Length}"),
            preCommit: async (user, path, stream) => !(await new StreamReader(stream).ReadToEndAsync()).StartsWith("MZ", StringComparison.Ordinal),
            address: IPAddress.Loopback);
        await using FtpClient client = await FtpClient.ConnectAsync(Client(server));

        await Assert.ThrowsAnyAsync<FileTransferException>(() => client.UploadAsync(Bytes("MZ program"), "program"));
        await client.UploadAsync(Bytes("notes"), "notes");

        Assert.Equal(["/notes 5"], uploads);
        Assert.Equal(["notes"], (await client.ListAsync()).Select(static e => e.Name));
    }

    [Fact]
    public async Task RunAsyncReturnsWhenTheTokenOrAnyoneStopsTheServer()
    {
        FtpServer server = FtpServer.Listen(0, FtpRig.Tls, Users(Storage.Memory()), address: IPAddress.Loopback);
        using var cancel = new CancellationTokenSource();
        Task running = server.RunAsync(cancel.Token);
        await Task.Delay(100);
        Assert.False(running.IsCompleted);
        await cancel.CancelAsync();
        await running.WaitAsync(TimeSpan.FromSeconds(10));
        await server.DisposeAsync();

        S3Server other = S3Server.Listen(0, tls: null, Users(Storage.Memory()), address: IPAddress.Loopback);
        running = other.RunAsync();
        await other.DisposeAsync();
        await running.WaitAsync(TimeSpan.FromSeconds(10));

        As2Server as2 = As2Server.Listen(
            0, As2TestPartners.BobIdentity, [As2TestPartners.AlicePartner], Storage.Memory(), address: IPAddress.Loopback);
        using var stop = new CancellationTokenSource();
        running = as2.RunAsync(stop.Token);
        await stop.CancelAsync();
        await running.WaitAsync(TimeSpan.FromSeconds(10));
        await as2.DisposeAsync();
    }

    [Fact]
    public async Task APullLandsWhereItWasToldTo()
    {
        await using FtpServer partner = FtpServer.Listen(0, FtpRig.Tls, Users(Storage.Memory()), address: IPAddress.Loopback);
        await using FtpClient client = await FtpClient.ConnectAsync(Client(partner));
        await client.CreateDirectoryAsync("outbox");
        await client.UploadAsync(Bytes("order"), "outbox/order");
        string directory = Directory.CreateTempSubdirectory("pull-").FullName;
        try
        {
            await client.DownloadDirectoryAsync("outbox", Storage.Local(Path.Combine(directory, "incoming")));
            await client.DownloadDirectoryAsync("outbox", Storage.Local(Path.Combine(directory, "by-name", "{user}")));
            await client.DownloadAsync("outbox/order", Storage.Local(directory));

            Assert.Equal("order", await File.ReadAllTextAsync(Path.Combine(directory, "incoming", "order")));
            Assert.Equal("order", await File.ReadAllTextAsync(Path.Combine(directory, "by-name", "alice", "order")));
            Assert.Equal("order", await File.ReadAllTextAsync(Path.Combine(directory, "order")));

            // Uploads read from the same place.
            await client.UploadAsync(Storage.Local(Path.Combine(directory, "incoming")), "order", "again");
            Assert.NotNull(await client.GetEntryAsync("again"));
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }

        // The same into a bucket, named by nothing but its endpoint and credentials.
        var objects = new MemoryFileStore();
        await objects.CreateDirectoryAsync(VirtualPath.Parse("s3"));
        await objects.CreateDirectoryAsync(VirtualPath.Parse("s3/inbound"));
        var keys = new CallbackAuthenticator(
            static (_, _, _) => new ValueTask<User?>((User?)null),
            (id, _) => new ValueTask<AccessKey?>(new AccessKey(id, "test-secret", new User("s3", Storage.Custom(objects)))));
        await using S3Server bucket = S3Server.Listen(0, tls: null, keys, address: IPAddress.Loopback);
        var settings = new S3ClientSettings { Credentials = AwsCredentialProviders.Static("TESTKEY", "test-secret") };
        string endpoint = $"http://127.0.0.1:{bucket.LocalEndPoint.Port}";

        await client.DownloadDirectoryAsync("outbox", Storage.S3("inbound", settings: settings, endpoint: endpoint));
        await client.DownloadDirectoryAsync("outbox", Storage.S3("inbound", "from-acme", settings, endpoint));

        Assert.Equal("order", await TextAsync(objects, "/s3/inbound/order"));
        Assert.Equal("order", await TextAsync(objects, "/s3/inbound/from-acme/order"));
    }

    [Fact]
    public void AServersUsersStillGetADirectoryEach()
    {
        Assert.Equal("/alice", Storage.Memory().Resolve("alice").Root.Value);
        Assert.Equal("/alice", Storage.Local("files").Resolve("alice").Root.Value);
        Assert.Equal("/alice/inbox", Storage.Local("files/{user}/inbox").Resolve("alice").Root.Value);
        Assert.Equal("/alice", Storage.Custom(new MemoryFileStore()).Resolve("alice").Root.Value);
    }

    [Fact]
    public async Task As2PartnersFromPemFilesGetAFolderEach()
    {
        string directory = Directory.CreateTempSubdirectory("as2-pem-").FullName;
        try
        {
            string Write(string name, X509Certificate2 certificate)
            {
                string path = Path.Combine(directory, name + ".pem");
                File.WriteAllText(path, certificate.ExportCertificatePem());
                File.WriteAllText(Path.Combine(directory, name + ".key"), certificate.GetRSAPrivateKey()!.ExportPkcs8PrivateKeyPem());
                return path;
            }

            string acme = Write("acme", As2TestPartners.AliceCertificate);
            string globex = Write("globex", As2TestPartners.BobCertificate);

            // A chain must not make the second certificate a signer.
            File.AppendAllText(acme, "\n" + As2TestPartners.StrangerCertificate.ExportCertificatePem());
            Assert.Single(As2Partner.FromPemFile("Acme", acme).SigningCertificates);

            As2Identity sender = As2Identity.FromPemFiles("Acme", acme, Path.Combine(directory, "acme.key"));
            As2Identity receiver = As2Identity.FromPemFiles("Globex", globex, Path.Combine(directory, "globex.key"));
            var store = new MemoryFileStore();
            await using As2Server server = As2Server.Listen(
                0, receiver, [As2Partner.FromPemFile("Acme", acme)], Storage.Custom(store), address: IPAddress.Loopback);
            string order = Path.Combine(directory, "order.edi");
            await File.WriteAllTextAsync(order, "order");

            As2SendResult result = await As2Client.SendFileAsync(
                sender, As2Partner.FromPemFile("Globex", globex, url: $"http://127.0.0.1:{server.LocalEndPoint.Port}/"), order);

            Assert.True(result.IsDelivered);
            Assert.Equal("order", await TextAsync(store, "/Acme/order.edi"));

            As2Partner unusable = As2Partner.FromPemFile("a/b", acme);
            Assert.Throws<PermissionDeniedException>(() => As2Server.Listen(0, receiver, [unusable], Storage.Memory()));
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    [Theory]
    [InlineData("http://env-s3", "AWS_ENDPOINT_URL_S3=http://env-s3", "AWS_ENDPOINT_URL=http://env-all")]
    [InlineData("http://env-all", "AWS_ENDPOINT_URL=http://env-all")]
    [InlineData("http://in-services")]
    [InlineData("http://in-other-services", "AWS_PROFILE=other")]
    [InlineData("http://in-profile", "AWS_PROFILE=plain")]
    [InlineData(null, "AWS_PROFILE=ignoring", "AWS_ENDPOINT_URL_S3=http://env-s3")]
    [InlineData(null, "AWS_IGNORE_CONFIGURED_ENDPOINT_URLS=TRUE", "AWS_ENDPOINT_URL_S3=http://env-s3")]
    [InlineData("http://in-profile", "AWS_PROFILE=ignoring", "AWS_IGNORE_CONFIGURED_ENDPOINT_URLS=false")]
    [InlineData(null, "AWS_PROFILE=absent")]
    public void ConfiguredEndpointsFollowTheDocumentedOrder(string? expected, params string[] variables)
    {
        const string Config = """
            [default]
            endpoint_url = http://in-default
            services = local

            [profile other]
            services = local-other

            [profile plain]
            endpoint_url = http://in-profile
            services = no-s3

            [profile ignoring]
            ignore_configured_endpoint_urls = true
            endpoint_url = http://in-profile

            [services local]
            dynamodb =
              endpoint_url = http://wrong-service
            s3 =
              endpoint_url = http://in-services

            [services local-other]
            s3 =
              endpoint_url = http://in-other-services

            [services no-s3]
            sts =
              endpoint_url = http://wrong-service
            """;
        string home = Directory.CreateTempSubdirectory("aws-home-").FullName;
        try
        {
            Directory.CreateDirectory(Path.Combine(home, ".aws"));
            File.WriteAllText(Path.Combine(home, ".aws", "config"), Config);
            var environment = variables.Select(static v => v.Split('=', 2)).ToDictionary(static v => v[0], static v => v[1]);
            var configuration = new AwsCredentialChainSettings { HomeDirectory = home, EnvironmentVariables = environment.GetValueOrDefault };

            Assert.Equal(expected is null ? null : new Uri(expected), AwsEndpoints.Configured(configuration, "s3"));
        }
        finally
        {
            Directory.Delete(home, recursive: true);
        }
    }

    [Fact]
    public void TheClientTakesAConfiguredEndpointUnlessGivenOne()
    {
        static S3ClientSettings Settings(string url) => new()
        {
            SharedConfiguration = new AwsCredentialChainSettings
            {
                HomeDirectory = "",
                EnvironmentVariables = name => name == "AWS_ENDPOINT_URL_S3" ? url : null,
            },
        };

        // Seen through the refusals, which come from whichever endpoint is used.
        Assert.Throws<ArgumentException>(() => new S3Client(Settings("http://storage.example.com")));
        Assert.Throws<ArgumentException>(() => new S3Client(Settings("not a url")));
        _ = new S3Client(Settings("not a url") with { Endpoint = new Uri("http://127.0.0.1:9000") });
        _ = Storage.S3("uploads", settings: Settings("not a url"), endpoint: "http://127.0.0.1:9000");
        Assert.Throws<ArgumentException>(() => Storage.S3("uploads", endpoint: "127.0.0.1:9000"));
    }
}
