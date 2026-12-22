using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using AspNetCoreHost;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.Extensions.DependencyInjection;
using RecursiveAI.OneFileTransfer.As2;
using RecursiveAI.OneFileTransfer.AspNetCore;
using RecursiveAI.OneFileTransfer.Ftp;
using RecursiveAI.OneFileTransfer.Stores;

namespace OneFileTransfer.AspNetCore.Tests;

public partial class SampleTests
{
    private const string Password = "sample-password-change-me";

    [Fact]
    public async Task WhatOneProtocolUploadsAnotherReads()
    {
        string root = Directory.CreateTempSubdirectory("sample").FullName;
        try
        {
            await using WebApplication app = Build(root);
            await app.StartAsync();
            var url = new Uri(app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.Single());
            int ftpPort = app.Services.GetRequiredService<FtpServerService>().LocalEndPoint!.Port;
            string certificates = System.IO.Path.Combine(root, "data", "certificates");
            using X509Certificate2 server = X509CertificateLoader.LoadCertificateFromFile(System.IO.Path.Combine(certificates, "server.pem"));
            SocketsHttpHandler Handler() => new()
            {
                SslOptions = new SslClientAuthenticationOptions
                {
                    RemoteCertificateValidationCallback = (_, certificate, _, _) =>
                        certificate!.GetRawCertData().AsSpan().SequenceEqual(server.RawData),
                },
            };

            using var http = new HttpClient(Handler());
            http.DefaultRequestHeaders.Authorization = Rig.Basic(password: Password);
            var s3 = new S3Client(new S3ClientSettings
            {
                Endpoint = new Uri(url, "/s3"),
                Addressing = S3AddressingStyle.Path,
                Credentials = AwsCredentialProviders.Static("SAMPLEACCESSKEY", "sample-secret-key-change-me"),
                HttpHandler = Handler(),
            });
            await using FtpClient ftp = await FtpClient.ConnectAsync(new FtpClientSettings
            {
                Host = "127.0.0.1",
                Port = ftpPort,
                UserName = "alice",
                Password = Password,
                CertificateHostName = "localhost",
                TrustedRoots = [server],
            });

            // A first level directory is a bucket to S3.
            await ftp.CreateDirectoryAsync("/shared");

            // FTPS to S3.
            byte[] first = RandomNumberGenerator.GetBytes(100_000);
            await ftp.UploadAsync(new MemoryStream(first), "/shared/from-ftp");
            await using (Stream read = await s3.GetObjectAsync("shared", "from-ftp"))
            {
                var copy = new MemoryStream();
                await read.CopyToAsync(copy);
                Assert.Equal(first, copy.ToArray());
            }

            // S3 to WebDAV.
            byte[] second = RandomNumberGenerator.GetBytes(100_000);
            await s3.PutObjectAsync("shared", "from-s3", second);
            Assert.Equal(second, await http.GetByteArrayAsync(new Uri(url, "/dav/shared/from-s3")));

            // WebDAV to FTPS.
            byte[] third = RandomNumberGenerator.GetBytes(100_000);
            using HttpResponseMessage put = await http.PutAsync(new Uri(url, "/dav/shared/from-webdav"), new ByteArrayContent(third));
            Assert.Equal(HttpStatusCode.Created, put.StatusCode);
            var downloaded = new MemoryStream();
            await ftp.DownloadAsync("/shared/from-webdav", downloaded);
            Assert.Equal(third, downloaded.ToArray());

            // AS2 to S3, the sample's partner sending a signed and encrypted message.
            using X509Certificate2 partner = X509Certificate2.CreateFromPemFile(
                System.IO.Path.Combine(certificates, "partner.pem"), System.IO.Path.Combine(certificates, "partner.key"));
            using X509Certificate2 station = X509CertificateLoader.LoadCertificateFromFile(System.IO.Path.Combine(certificates, "as2.pem"));
            var as2 = new As2Client(new As2ClientSettings
            {
                Identity = new As2Identity { Name = "SamplePartner", Keys = [new As2KeyPair(partner)] },
                Partner = new As2Partner
                {
                    Name = "SampleStation",
                    SigningCertificates = [station],
                    EncryptionCertificates = [station],
                    Url = new Uri(url, "/as2"),
                },
                HttpHandler = Handler(),
            });
            As2SendResult sent = await as2.SendAsync(new MemoryStream("an order"u8.ToArray()), "order.txt");
            Assert.NotNull(sent.Receipt);
            await using (Stream read = await s3.GetObjectAsync("as2", "order.txt"))
            {
                Assert.Equal("an order", await new StreamReader(read).ReadToEndAsync());
            }

            await app.StopAsync();
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    private static WebApplication Build(string root)
    {
        File.Copy(SourceFile("samples/AspNetCoreHost/appsettings.json"), System.IO.Path.Combine(root, "appsettings.json"));
        List<string> arguments = ["--contentRoot", root, "--Kestrel:Endpoints:Https:Url=https://127.0.0.1:0", "--FileTransfer:ftp:port=0"];
        PrepareSftp(SourceFile("samples/AspNetCoreHost"), root, arguments);
        return SampleHost.Build([.. arguments]);
    }

    static partial void PrepareSftp(string sample, string root, List<string> arguments);

    private static string SourceFile(string relative, [System.Runtime.CompilerServices.CallerFilePath] string here = "") =>
        System.IO.Path.GetFullPath(System.IO.Path.Combine(System.IO.Path.GetDirectoryName(here)!, "..", "..", relative));
}
