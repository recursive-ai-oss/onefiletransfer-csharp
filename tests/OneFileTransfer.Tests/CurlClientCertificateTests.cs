using System.Diagnostics;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Tls;
using RecursiveAI.OneFileTransfer.Users;
using RecursiveAI.OneFileTransfer.WebDav;

namespace OneFileTransfer.Tests;

/// <summary>
/// curl logging in to the WebDAV server with a client certificate, given as PKCS#12, the file form curl takes on every TLS
/// stack.
/// </summary>
public sealed class CurlClientCertificateTests(ITestOutputHelper output) : IDisposable
{
    private const string Password = "test-only";

    private readonly string _directory = Directory.CreateTempSubdirectory("curl-cert-").FullName;

    public void Dispose() => Directory.Delete(_directory, recursive: true);

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AMappedCertificateLogsInAndAnotherDoesNot(bool rsa)
    {
        Assert.SkipUnless(await IsInstalledAsync(), "curl is not installed");
        using X509Certificate2 server = HttpRig.SelfSigned("server");
        using X509Certificate2 alice = rsa ? Rsa("alice") : HttpRig.SelfSigned("alice");
        using X509Certificate2 mallory = rsa ? Rsa("mallory") : HttpRig.SelfSigned("mallory");
        string thumbprint = alice.Thumbprint;
        using var tls = new TlsSettings(server)
        {
            ClientCertificates = ClientCertificateMode.Request,
            // Both reach the provider, which is what has to tell them apart.
            ClientCertificateValidator = (_, presented, _, _) =>
                presented!.GetCertHashString() == alice.Thumbprint || presented.GetCertHashString() == mallory.Thumbprint,
        };
        Storage storage = Storage.Memory();
        await using WebDavServer dav = WebDavServer.Listen(
            0,
            tls,
            new CallbackAuthenticator((credential, _, _) => new(
                credential is ClientCertificateCredential presented && presented.Certificate.Thumbprint == thumbprint ? new User("alice", storage) : null)),
            address: IPAddress.Loopback);
        string url = $"https://127.0.0.1:{dav.LocalEndPoint.Port}/";

        (int exit, string status, string error) = await RunAsync(url, alice);
        Assert.SkipWhen(
            exit == 35 && error.Contains("SEC_E_UNKNOWN_CREDENTIALS", StringComparison.Ordinal),
            "this curl cannot use a client certificate from a file: its TLS stack refuses the key before connecting");
        Assert.True(exit == 0, $"curl exited {exit}: {error}");
        Assert.Equal("207", status);
        Assert.Equal("401", await StatusAsync(url, mallory));
        Assert.Equal("401", await StatusAsync(url, null));
    }

    private static X509Certificate2 Rsa(string name)
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=" + name, key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddHours(1));
    }

    private async Task<string> StatusAsync(string url, X509Certificate2? identity)
    {
        (int exit, string status, string error) = await RunAsync(url, identity);
        Assert.True(exit == 0, $"curl exited {exit}: {error}");
        return status;
    }

    private async Task<(int Exit, string Status, string Error)> RunAsync(string url, X509Certificate2? identity)
    {
        // -k: the server's certificate is not what is under test, and curl's builds differ in how they are told to trust one.
        List<string> arguments = ["-q", "-sS", "-k", "--noproxy", "*", "--max-time", "30", "-X", "PROPFIND", "-H", "Depth: 0",
            "-o", "reply", "-w", "%{http_code}"];
        if (identity is not null)
        {
            await File.WriteAllBytesAsync(Path.Combine(_directory, "identity.p12"), identity.Export(X509ContentType.Pkcs12, Password));
            arguments.AddRange(["--cert-type", "P12", "--cert", "identity.p12:" + Password]);
        }

        arguments.Add(url);
        var start = new ProcessStartInfo(HttpCurlTests.Program, arguments)
        {
            WorkingDirectory = _directory,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        start.Environment["HOME"] = _directory;
        using var curl = Process.Start(start)!;
        Task<string> stdout = curl.StandardOutput.ReadToEndAsync();
        Task<string> stderr = curl.StandardError.ReadToEndAsync();
        await curl.WaitForExitAsync();
        return (curl.ExitCode, await stdout, await stderr);
    }

    private async Task<bool> IsInstalledAsync()
    {
        try
        {
            using var curl = Process.Start(new ProcessStartInfo(HttpCurlTests.Program, ["--version"]) { RedirectStandardOutput = true })!;
            output.WriteLine(await curl.StandardOutput.ReadToEndAsync());
            await curl.WaitForExitAsync();
            return curl.ExitCode == 0;
        }
        catch (System.ComponentModel.Win32Exception)
        {
            return false;
        }
    }
}
