using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using RecursiveAI.OneFileTransfer.AspNetCore;
using RecursiveAI.OneFileTransfer.Stores;
using RecursiveAI.OneFileTransfer.Tls;
using RecursiveAI.OneFileTransfer.Users;

// S3 and WebDAV mapped on Kestrel from configuration, under NativeAOT: a file written by one is read by the other.
internal static class AspNetCoreSmoke
{
    public static async Task<bool> RunAsync()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=localhost", key, HashAlgorithmName.SHA256);
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName("localhost");
        request.CertificateExtensions.Add(names.Build());
        // TlsSettings gives a certificate that Windows can serve with: its key has to be more than in memory there.
        using var tls = new TlsSettings(request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddHours(1)));
        X509Certificate2 certificate = tls.Certificate;

        WebApplicationBuilder builder = WebApplication.CreateSlimBuilder();
        builder.Configuration.Sources.Clear();
        builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["FileTransfer:storage:default:type"] = "memory",
            ["FileTransfer:users:0:name"] = "alice",
            ["FileTransfer:users:0:passwordHash"] = PasswordHash.Create("smoke-test", iterations: 1000),
            ["FileTransfer:users:0:accessKeys:0:accessKeyId"] = "SMOKEKEY",
            ["FileTransfer:users:0:accessKeys:0:secretAccessKey"] = "smoke-test-secret",
        });
        builder.Logging.ClearProviders();
        builder.WebHost.UseKestrelHttpsConfiguration();
        builder.WebHost.ConfigureKestrel(kestrel => kestrel.Listen(IPAddress.Loopback, 0, listen => listen.UseHttps(certificate)));
        builder.Services.AddOneFileTransfer(builder.Configuration.GetSection("FileTransfer"));
        await using WebApplication app = builder.Build();
        app.MapS3("/s3");
        app.MapWebDav("/dav");
        await app.StartAsync();
        var url = new Uri(app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.Single());

        SocketsHttpHandler Handler() => new()
        {
            SslOptions = new SslClientAuthenticationOptions
            {
                RemoteCertificateValidationCallback = (_, presented, _, _) =>
                    presented!.GetRawCertData().AsSpan().SequenceEqual(certificate.RawData),
            },
        };

        var s3 = new S3Client(new S3ClientSettings
        {
            Endpoint = new Uri(url, "/s3"),
            Addressing = S3AddressingStyle.Path,
            Credentials = AwsCredentialProviders.Static("SMOKEKEY", "smoke-test-secret"),
            HttpHandler = Handler(),
        });
        using var http = new HttpClient(Handler());
        http.DefaultRequestHeaders.Authorization = new("Basic", Convert.ToBase64String("alice:smoke-test"u8));
        using (var make = new HttpRequestMessage(new HttpMethod("MKCOL"), new Uri(url, "/dav/bucket")))
        using (HttpResponseMessage made = await http.SendAsync(make))
        {
            if (made.StatusCode != HttpStatusCode.Created)
            {
                return false;
            }
        }

        await s3.PutObjectAsync("bucket", "file", "from s3"u8.ToArray());
        bool read = await http.GetStringAsync(new Uri(url, "/dav/bucket/file")) == "from s3";
        await app.StopAsync();
        return read;
    }
}
