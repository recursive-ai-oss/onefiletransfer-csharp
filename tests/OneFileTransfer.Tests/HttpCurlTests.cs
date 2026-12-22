using System.Diagnostics;
using System.Security.Cryptography.X509Certificates;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Http;
using RecursiveAI.OneFileTransfer.Tls;
using RecursiveAI.OneFileTransfer.Users;

namespace OneFileTransfer.Tests;

/// <summary>curl against the server, over HTTP and HTTPS. Set ONEFILETRANSFER_CURL to use a build other than the one found by name; skipped where it is not built on OpenSSL or LibreSSL.</summary>
public sealed class HttpCurlTests(ITestOutputHelper output) : IDisposable
{
    private readonly string _directory = Directory.CreateTempSubdirectory("curl-").FullName;

    internal static readonly string Program = Environment.GetEnvironmentVariable("ONEFILETRANSFER_CURL") ?? "curl";

    private static readonly Lazy<bool> CurlReadsPemFiles = new(() =>
    {
        try
        {
            using var curl = Process.Start(new ProcessStartInfo(Program, ["--version"]) { RedirectStandardOutput = true })!;
            string version = curl.StandardOutput.ReadLine() ?? "";
            curl.WaitForExit();
            return version.Contains("OpenSSL/", StringComparison.Ordinal) || version.Contains("LibreSSL/", StringComparison.Ordinal);
        }
        catch (System.ComponentModel.Win32Exception)
        {
            return false;
        }
    });

    public void Dispose() => Directory.Delete(_directory, recursive: true);

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ConnectionsUploadsRangesAndHead(bool secure)
    {
        await using Site site = Start(secure);
        string upload = Path.Combine(_directory, "upload");
        await File.WriteAllBytesAsync(upload, new byte[2 * 1024 * 1024]);

        (string body, string log) = await CurlAsync(site, "-sv", site.Url("/info"), site.Url("/info"));
        Assert.Matches("Re-?using existing", log);
        Assert.StartsWith("GET /info /info 127.0.0.1", body);

        (body, log) = await CurlAsync(site, "-sv", "-H", "Transfer-Encoding: chunked", "-H", "Expect:", "--data-binary", "@" + upload, site.Url("/count"));
        Assert.Contains("> Transfer-Encoding: chunked", log);
        Assert.Equal("2097152", body);

        (body, log) = await CurlAsync(site, "-sv", "--expect100-timeout", "10", "-H", "Expect: 100-continue", "-T", upload, site.Url("/count"));
        Assert.Contains("< HTTP/1.1 100 Continue", log);
        Assert.Equal("2097152", body);

        (body, log) = await CurlAsync(
            site, "-sv", "--expect100-timeout", "10", "-H", "Expect: 100-continue", "-T", upload, "-w", "%{http_code} %{size_upload}", site.Url("/refuse"));
        Assert.DoesNotContain("100 Continue\r", log.Replace("> Expect: 100-continue", string.Empty, StringComparison.Ordinal));
        Assert.Equal("403 0", body);

        // Without Expect the body is already on its way; the refusal must still arrive.
        (body, _) = await CurlAsync(site, "-s", "-H", "Expect:", "-T", upload, "-w", "%{http_code}", site.Url("/refuse"));
        Assert.Equal("403", body);

        (body, log) = await CurlAsync(site, "-sv", "-r", "10-19", site.Url("/range"));
        Assert.Contains("< HTTP/1.1 206 Partial Content", log);
        Assert.Equal("abcdefghij", body);
        (body, _) = await CurlAsync(site, "-s", "-r", "-3", site.Url("/range"));
        Assert.Equal("xyz", body);
        (body, _) = await CurlAsync(site, "-s", "-o", Path.Combine(_directory, "discard"), "-r", "100-", "-w", "%{http_code}", site.Url("/range"));
        Assert.Equal("416", body);

        (body, log) = await CurlAsync(site, "-sv", "-I", site.Url("/range"), site.Url("/range"));
        Assert.Contains("Content-Length: 36", body);
        Assert.DoesNotContain(HttpRig.Content, body);
        Assert.Matches("Re-?using existing", log);

        (body, _) = await CurlAsync(site, "-s", "-D", "-", site.Url("/chunked"));
        Assert.Contains("hello world", body);
        Assert.Contains("x-checksum: abc", body);
    }

    [Fact]
    public async Task AClientCertificateReachesLogin()
    {
        using X509Certificate2 client = HttpRig.SelfSigned("alice");
        string thumbprint = client.Thumbprint;
        HttpHandler handler = async exchange =>
        {
            if (exchange.ClientCertificate is not { } certificate)
            {
                await HttpRig.TextAsync(exchange, "anonymous");
                return;
            }

            var host = new RecursiveAI.OneFileTransfer.Sessions.TransferHost(new()
            {
                Authenticator = new CallbackAuthenticator((credential, connection, _) => new(
                    credential is ClientCertificateCredential presented && presented.Certificate.Thumbprint == thumbprint && connection.IsEncrypted
                        ? new User("alice", Storage.Memory())
                        : null)),
            });
            await using var session = await host.LoginAsync(new ClientCertificateCredential(certificate), exchange.CreateTransferConnection("test"));
            await HttpRig.TextAsync(exchange, session.User.Name);
        };
        await using Site site = Start(secure: true, handler, clientThumbprint: thumbprint);
        string pem = Path.Combine(_directory, "client.pem");
        await File.WriteAllTextAsync(pem, client.ExportCertificatePem() + "\n" + client.GetECDsaPrivateKey()!.ExportPkcs8PrivateKeyPem());

        (string body, _) = await CurlAsync(site, "-s", "--cert", pem, site.Url("/"));
        Assert.Equal("alice", body);
        (body, _) = await CurlAsync(site, "-s", site.Url("/"));
        Assert.Equal("anonymous", body);
    }

    // Run on its own: it moves gigabytes. curl holds the other end, so the figures are the server's process.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task LargeBodiesStreamInBoundedMemory(bool secure)
    {
        Assert.SkipUnless(Environment.GetEnvironmentVariable("ONEFILETRANSFER_LARGE_TESTS") == "1", "set ONEFILETRANSFER_LARGE_TESTS=1");
        const long Size = 3L * 1024 * 1024 * 1024;
        byte[] block = new byte[81920];
        await using Site site = Start(secure, async exchange =>
        {
            if (exchange.Method == "GET")
            {
                exchange.ResponseContentLength = exchange.Target.Path == "/chunked" ? null : Size;
                for (long left = Size; left > 0; left -= block.Length)
                {
                    await exchange.ResponseBody.WriteAsync(block.AsMemory(0, (int)Math.Min(left, block.Length)));
                }
            }
            else
            {
                byte[] buffer = new byte[81920];
                long total = 0;
                int read;
                while ((read = await exchange.RequestBody.ReadAsync(buffer)) > 0)
                {
                    total += read;
                }

                await HttpRig.TextAsync(exchange, total.ToString(System.Globalization.CultureInfo.InvariantCulture));
            }
        });

        // A sparse file: curl reads zeros that take no disk.
        string upload = Path.Combine(_directory, "large");
        using (var file = new FileStream(upload, FileMode.Create))
        {
            file.SetLength(Size);
        }

        long before = PeakResidentKiB();
        foreach (string path in new[] { "/sized", "/chunked" })
        {
            (string got, _) = await CurlAsync(site, "-s", "-o", Path.Combine(_directory, "discard"), "-w", "%{size_download}", site.Url(path));
            Assert.Equal("3221225472", got);
        }

        (string sent, _) = await CurlAsync(site, "-s", "-T", upload, site.Url("/up"));
        Assert.Equal("3221225472", sent);
        (sent, _) = await CurlAsync(site, "-s", "-H", "Transfer-Encoding: chunked", "-T", upload, site.Url("/up"));
        Assert.Equal("3221225472", sent);

        output.WriteLine($"tls={secure} peak RSS {PeakResidentKiB()} KiB (before {before} KiB), committed GC heap {GC.GetGCMemoryInfo().TotalCommittedBytes} bytes");
        Assert.True(PeakResidentKiB() - before < 256 * 1024);
    }

    private static long PeakResidentKiB() => long.Parse(
        File.ReadLines("/proc/self/status").First(l => l.StartsWith("VmHWM:", StringComparison.Ordinal)).Split(' ', StringSplitOptions.RemoveEmptyEntries)[1],
        System.Globalization.CultureInfo.InvariantCulture);

    private Site Start(bool secure, HttpHandler? handler = null, string? clientThumbprint = null)
    {
        Assert.SkipUnless(CurlReadsPemFiles.Value, "needs a curl built on OpenSSL or LibreSSL, to read PEM trust and key files");
        TlsSettings? tls = null;
        string? trust = null;
        if (secure)
        {
            X509Certificate2 certificate = HttpRig.SelfSigned("server");
            trust = Path.Combine(_directory, "server.pem");
            File.WriteAllText(trust, certificate.ExportCertificatePem());
            tls = clientThumbprint is null
                ? new TlsSettings(certificate)
                : new TlsSettings(certificate)
                {
                    ClientCertificates = ClientCertificateMode.Request,
                    ClientCertificateValidator = (_, presented, _, _) => presented!.GetCertHashString() == clientThumbprint,
                };
        }

        return new Site(new HttpRig(tls: tls, handler: handler), tls, trust);
    }

    private async Task<(string Output, string Log)> CurlAsync(Site site, params string[] arguments)
    {
        var start = new ProcessStartInfo(Program) { RedirectStandardOutput = true, RedirectStandardError = true };
        start.Environment["HOME"] = _directory;
        foreach (string name in new[] { "http_proxy", "https_proxy", "HTTPS_PROXY", "ALL_PROXY", "all_proxy" })
        {
            start.Environment.Remove(name);
        }

        // -q first: no user configuration.
        foreach (string argument in (string[])["-q", "--max-time", "120", .. site.Trust is null ? [] : (string[])["--cacert", site.Trust], .. arguments])
        {
            start.ArgumentList.Add(argument);
        }

        using var curl = Process.Start(start)!;
        Task<string> stdout = curl.StandardOutput.ReadToEndAsync();
        Task<string> stderr = curl.StandardError.ReadToEndAsync();
        await curl.WaitForExitAsync();
        Assert.True(curl.ExitCode == 0, $"curl exited {curl.ExitCode}: {await stderr}");
        return (await stdout, await stderr);
    }

    private sealed class Site(HttpRig rig, TlsSettings? tls, string? trust) : IAsyncDisposable
    {
        public HttpRig Rig => rig;

        public string? Trust => trust;

        public string Url(string path) => $"{(tls is null ? "http" : "https")}://127.0.0.1:{rig.Port}{path}";

        public async ValueTask DisposeAsync()
        {
            await rig.DisposeAsync();
            tls?.Dispose();
        }
    }
}
