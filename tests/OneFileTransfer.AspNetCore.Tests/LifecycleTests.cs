using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using RecursiveAI.OneFileTransfer.As2;
using RecursiveAI.OneFileTransfer.AspNetCore;
using RecursiveAI.OneFileTransfer.Ftp;
using RecursiveAI.OneFileTransfer.Tls;

namespace OneFileTransfer.AspNetCore.Tests;

public partial class LifecycleTests
{
    private static void Ftp(IServiceCollection services, OneFileTransferBuilder transfer) =>
        transfer.ConfigureFtpServer((_, ftp) => ftp with
        {
            EndPoint = new IPEndPoint(IPAddress.Loopback, 0),
            Tls = new TlsSettings(Rig.Certificate),
        });

    private static Task<FtpClient> ConnectAsync(int port) => FtpClient.ConnectAsync(new FtpClientSettings
    {
        Host = "127.0.0.1",
        Port = port,
        UserName = "alice",
        Password = Rig.Password,
        CertificateHostName = "localhost",
        TrustedRoots = [Rig.Certificate],
    });

    [Fact]
    public async Task TheFtpServerStopsWithTheApplicationAndLetsATransferFinish()
    {
        Rig rig = await Rig.StartAsync(services: Ftp);
        try
        {
            int port = rig.App.Services.GetRequiredService<FtpServerService>().LocalEndPoint!.Port;
            await using FtpClient client = await ConnectAsync(port);
            var source = new PausedStream();
            Task upload = client.UploadAsync(source, "/slow");
            await source.Started.Task;

            Task stop = rig.App.StopAsync();
            await Task.Delay(500);
            Assert.False(stop.IsCompleted);
            await Assert.ThrowsAnyAsync<Exception>(() => ConnectAsync(port));
            source.Resume.SetResult();
            // The client goes on to ask for the stored size, which a stopping server still answers.
            await upload;
            await stop.WaitAsync(TimeSpan.FromSeconds(20));
            Assert.Contains("/slow", rig.Uploaded);
            Assert.Equal(2, new FileInfo(rig.FilePath("slow")).Length);
            Assert.Contains(rig.Logs.Entries, e => e.Id.Id == 1201);
        }
        finally
        {
            await rig.DisposeAsync();
        }
    }

    // Longer than the ten seconds a receipt gets outside a host, and a shutdown timeout shorter than the delivery.
    [Theory]
    [InlineData(1500, 30, true)]
    [InlineData(11_000, 30, true)]
    [InlineData(60_000, 2, false)]
    public async Task AnAs2ReceiptStillBeingDeliveredIsWaitedForUpToTheShutdownTimeout(int delayMilliseconds, int timeoutSeconds, bool waited)
    {
        string keys = Directory.CreateTempSubdirectory("as2").FullName;
        try
        {
            (X509Certificate2 station, string stationPem, string stationKey) = KeyPair(keys, "station");
            (X509Certificate2 partner, string partnerPem, _) = KeyPair(keys, "partner");

            bool delivered = false;
            var arrived = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            WebApplicationBuilder receiverBuilder = WebApplication.CreateSlimBuilder();
            // The sample's appsettings.json lands next to the tests, and this receiver must not read it.
            receiverBuilder.Configuration.Sources.Clear();
            receiverBuilder.Logging.ClearProviders();
            receiverBuilder.WebHost.ConfigureKestrel(k => k.Listen(IPAddress.Loopback, 0));
            await using WebApplication receiver = receiverBuilder.Build();
            receiver.MapPost("/receipts", (RequestDelegate)(async context =>
            {
                await context.Request.Body.CopyToAsync(Stream.Null);
                arrived.TrySetResult();
                await Task.Delay(delayMilliseconds, context.RequestAborted);
                delivered = true;
            }));
            await receiver.StartAsync();
            var receipts = new Uri(receiver.Urls.Single() + "/receipts");

            var settings = Rig.Users();
            settings["FileTransfer:as2:identity:name"] = "Station";
            settings["FileTransfer:as2:identity:certificates:0:path"] = stationPem;
            settings["FileTransfer:as2:identity:certificates:0:keyPath"] = stationKey;
            settings["FileTransfer:as2:partners:0:name"] = "Partner";
            settings["FileTransfer:as2:partners:0:signingCertificates:0"] = partnerPem;
            settings["FileTransfer:as2:partners:0:userName"] = "alice";
            settings["FileTransfer:as2:partners:0:receiptDeliveryUrls:0"] = receipts.AbsoluteUri;
            settings["FileTransfer:as2:stateDirectory"] = "as2-state";
            Rig rig = await Rig.StartAsync(
                app => app.MapAs2("/as2"),
                settings,
                (services, _) => services.Configure<HostOptions>(o => o.ShutdownTimeout = TimeSpan.FromSeconds(timeoutSeconds)));
            try
            {
                var client = new As2Client(new As2ClientSettings
                {
                    Identity = new As2Identity { Name = "Partner", Keys = [new As2KeyPair(partner)] },
                    Partner = new As2Partner
                    {
                        Name = "Station",
                        SigningCertificates = [station],
                        EncryptionCertificates = [station],
                        Url = new Uri(rig.Https, "/as2"),
                        AsynchronousReceiptUrl = receipts,
                    },
                    HttpHandler = Rig.TrustAll(),
                });
                As2SendResult result = await client.SendAsync(new MemoryStream("order"u8.ToArray()), "order.txt");
                Assert.True(result.IsReceiptPending);

                // A relative stateDirectory is under the content root, and the message is remembered there.
                Assert.NotEmpty(Directory.GetFiles(Path.Combine(rig.Root, "as2-state"), "*.as2log"));
                await arrived.Task.WaitAsync(TimeSpan.FromSeconds(10));
                var clock = System.Diagnostics.Stopwatch.StartNew();
                await rig.App.StopAsync();
                Assert.Equal(waited, delivered);
                Assert.Equal(!waited, rig.Logs.Entries.Any(e => e.Id.Id == 1202));
                Assert.True(clock.Elapsed < TimeSpan.FromSeconds(timeoutSeconds + 5), $"Stopping took {clock.Elapsed}.");
                Assert.Equal("order", File.ReadAllText(rig.FilePath("order.txt")));
            }
            finally
            {
                await rig.DisposeAsync();
            }
        }
        finally
        {
            Directory.Delete(keys, recursive: true);
        }
    }

    [Fact]
    public async Task AuditEventsAreLoggedWithStableIdsAndFieldsAndNoSecrets()
    {
        await using Rig rig = await Rig.StartAsync(
            app =>
            {
                app.MapWebDav("/dav");
                app.MapS3("/s3");
            },
            services: Ftp);
        using HttpClient http = Rig.Client();
        using HttpResponseMessage put = await http.PutAsync(new Uri(rig.Https, "/dav/f"), new ByteArrayContent([1, 2]));
        using var wrong = new HttpRequestMessage(HttpMethod.Get, new Uri(rig.Https, "/dav/f"));
        wrong.Headers.Authorization = Rig.Basic(password: "a-wrong-password");
        using HttpResponseMessage refused = await Rig.Client().SendAsync(wrong);
        Directory.CreateDirectory(rig.FilePath("bucket"));
        var s3 = rig.S3();
        await s3.PutObjectAsync("bucket", "k", new byte[] { 1 });
        Uri presigned = await s3.PresignAsync(HttpMethod.Get, "bucket", "k", TimeSpan.FromMinutes(1));
        using var anonymous = new HttpClient(Rig.TrustAll());
        await anonymous.GetByteArrayAsync(presigned);

        LogEntry upload = rig.Logs.Entries.First(e => e.Id.Id == 1001 && Equals(e.Fields["Outcome"]!.ToString(), "Succeeded"));
        Assert.Equal("RecursiveAI.OneFileTransfer.Audit", upload.Category);
        Assert.Equal(("Upload", "webdav", "alice", "/f", 2L),
            (upload.Id.Name, upload.Fields["Protocol"], upload.Fields["UserName"], upload.Fields["Path"], upload.Fields["Bytes"]));
        Assert.Contains(rig.Logs.Entries, e => e.Id.Id == 1000 && e.Level == LogLevel.Warning);

        string signature = presigned.Query[(presigned.Query.IndexOf("X-Amz-Signature=", StringComparison.Ordinal) + 16)..];
        string text = rig.Logs.Text;
        foreach (string secret in new[] { Rig.Password, "a-wrong-password", Rig.Secret, signature, "pbkdf2", Rig.Basic().Parameter! })
        {
            Assert.DoesNotContain(secret, text, StringComparison.Ordinal);
        }
    }

    private static (X509Certificate2 Certificate, string Pem, string Key) KeyPair(string directory, string name)
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=" + name, key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using X509Certificate2 created = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        string pem = System.IO.Path.Combine(directory, name + ".pem");
        string keyFile = System.IO.Path.Combine(directory, name + ".key");
        File.WriteAllText(pem, created.ExportCertificatePem());
        File.WriteAllText(keyFile, key.ExportPkcs8PrivateKeyPem());
        return (X509Certificate2.CreateFromPemFile(pem, keyFile), pem, keyFile);
    }

    // One byte, then another when told to.
    private sealed class PausedStream : Stream
    {
        private int _sent;

        public TaskCompletionSource Started { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public TaskCompletionSource Resume { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => false;

        public override long Length => throw new NotSupportedException();

        public override long Position { get => _sent; set => throw new NotSupportedException(); }

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (_sent == 2)
            {
                return 0;
            }

            if (_sent == 1)
            {
                Started.TrySetResult();
                await Resume.Task.WaitAsync(cancellationToken);
            }

            buffer.Span[0] = 7;
            _sent++;
            return 1;
        }

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override void Flush()
        {
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
