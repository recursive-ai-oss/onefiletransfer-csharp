using System;
using System.IO;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace AspNetCoreHost;

/// <summary>
/// Makes self-signed certificates for trying the sample on one machine, on the first run. A real deployment has its server
/// certificate, its own AS2 key, and each partner's certificate, but never a partner's private key.
/// </summary>
internal static class DevelopmentCertificates
{
    public static void CreateMissing(string directory)
    {
        Directory.CreateDirectory(directory);
        using (var key = ECDsa.Create(ECCurve.NamedCurves.nistP256))
        {
            var request = new CertificateRequest("CN=localhost", key, HashAlgorithmName.SHA256);
            var names = new SubjectAlternativeNameBuilder();
            names.AddDnsName("localhost");
            names.AddIpAddress(IPAddress.Loopback);
            request.CertificateExtensions.Add(names.Build());
            Write(directory, "server", request, key.ExportPkcs8PrivateKeyPem);
        }

        foreach (string name in (string[])["as2", "partner"])
        {
            using var key = RSA.Create(2048);
            var request = new CertificateRequest("CN=sample " + name, key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            request.CertificateExtensions.Add(
                new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, critical: true));
            Write(directory, name, request, key.ExportPkcs8PrivateKeyPem);
        }
    }

    private static void Write(string directory, string name, CertificateRequest request, Func<string> privateKey)
    {
        string certificatePath = Path.Combine(directory, name + ".pem");
        string keyPath = Path.Combine(directory, name + ".key");
        if (File.Exists(certificatePath) && File.Exists(keyPath))
        {
            return;
        }

        using X509Certificate2 certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(1));
        var options = new FileStreamOptions { Mode = FileMode.Create, Access = FileAccess.Write };
        if (!OperatingSystem.IsWindows())
        {
            options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        }

        using (var writer = new StreamWriter(keyPath, options))
        {
            writer.Write(privateKey());
        }

        File.WriteAllText(certificatePath, certificate.ExportCertificatePem());
    }
}
