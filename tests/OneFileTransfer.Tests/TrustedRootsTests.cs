using System.Net;
using System.Net.Http;
using System.Security.Cryptography.X509Certificates;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.S3;
using RecursiveAI.OneFileTransfer.Stores;
using RecursiveAI.OneFileTransfer.Tls;
using RecursiveAI.OneFileTransfer.Users;

namespace OneFileTransfer.Tests;

/// <summary>The cloud clients against a service with a certificate of its own.</summary>
public sealed class TrustedRootsTests : IDisposable
{
    private const string Secret = "test-secret-not-a-real-key";

    private readonly string _directory = Directory.CreateTempSubdirectory("roots-").FullName;

    public void Dispose() => Directory.Delete(_directory, recursive: true);

    private X509Certificate2 Certificate(string name, params string[] hostNames) =>
        SelfSignedCertificate.LoadOrCreate(Path.Join(_directory, name + ".pem"), Path.Join(_directory, name + ".key"), hostNames);

    private static S3Server Serve(TlsSettings tls)
    {
        var store = new MemoryFileStore();
        var users = new StaticUserProvider(
        [
            new StaticUser("alice", Storage.Custom(store))
            {
                AccessKeys = [new AccessKeyConfiguration { AccessKeyId = "TEST-alice", SecretAccessKey = Secret }],
            },
        ]);
        return S3Server.Listen(0, tls, users, address: IPAddress.Loopback);
    }

    private static S3Client Client(S3Server server, X509Certificate2 trusted) => new(new S3ClientSettings
    {
        Endpoint = new Uri($"https://127.0.0.1:{server.LocalEndPoint.Port}"),
        Region = "us-east-1",
        Credentials = AwsCredentialProviders.Static("TEST-alice", Secret),
        SharedConfiguration = new() { EnvironmentVariables = _ => null, HomeDirectory = "" },
        Retry = new CloudRetrySettings { MaxAttempts = 1 },
        TrustedRoots = [trusted],
    });

    private static bool IsTlsFailure(Exception? error) =>
        error is RemoteStorageException && error.Message.Contains("certificate was not accepted", StringComparison.Ordinal);

    [Fact]
    public async Task APrivateCertificateIsAcceptedOnlyWhenNamedAndForThisHost()
    {
        using X509Certificate2 certificate = Certificate("server");
        using var tls = new TlsSettings(certificate);
        await using S3Server server = Serve(tls);
        await Client(server, certificate).HeadObjectAsync("bkt", "f");

        using X509Certificate2 other = Certificate("other");
        Exception refused = await Assert.ThrowsAnyAsync<FileTransferException>(async () => await Client(server, other).HeadObjectAsync("bkt", "f"));
        Assert.True(IsTlsFailure(refused), refused.ToString());

        using X509Certificate2 elsewhere = Certificate("elsewhere", "files.example.test");
        using var elsewhereTls = new TlsSettings(elsewhere);
        await using S3Server misnamed = Serve(elsewhereTls);
        refused = await Assert.ThrowsAnyAsync<FileTransferException>(async () => await Client(misnamed, elsewhere).HeadObjectAsync("bkt", "f"));
        Assert.True(IsTlsFailure(refused), refused.ToString());
    }

    [Fact]
    public async Task TheAzureAndGcsClientsTrustTheSameWay()
    {
        using X509Certificate2 certificate = Certificate("server");
        using X509Certificate2 other = Certificate("other");
        using var tls = new TlsSettings(certificate);
        await using S3Server server = Serve(tls);
        var endpoint = new Uri($"https://127.0.0.1:{server.LocalEndPoint.Port}");
        var retry = new CloudRetrySettings { MaxAttempts = 1 };

        // The server is not Azure or GCS: what matters is whether its answer was reached.
        foreach ((X509Certificate2 trusted, bool reached) in new[] { (certificate, true), (other, false) })
        {
            var azure = new AzureBlobClient(new AzureBlobClientSettings
            {
                Endpoint = new Uri(endpoint, "account"),
                Credentials = AzureCredentialProviders.Static(AzureCredential.SharedKey("account", Convert.ToBase64String(new byte[32]))),
                Retry = retry,
                TrustedRoots = [trusted],
            });
            var gcs = new GcsClient(new GcsClientSettings
            {
                Endpoint = endpoint,
                Credentials = GoogleCredentialProviders.Anonymous(),
                Retry = retry,
                TrustedRoots = [trusted],
            });
            foreach (Func<Task> call in new Func<Task>[]
            {
                async () => await azure.GetPropertiesAsync("bkt", "f"),
                async () => await gcs.GetMetadataAsync("bkt", "f"),
            })
            {
                Exception? error = await Record.ExceptionAsync(call);
                Assert.Equal(!reached, IsTlsFailure(error));
            }
        }

        Assert.Throws<ArgumentException>(() => new S3Client(new S3ClientSettings
        {
            Endpoint = endpoint,
            TrustedRoots = [certificate],
            HttpHandler = new SocketsHttpHandler(),
        }));
    }
}
