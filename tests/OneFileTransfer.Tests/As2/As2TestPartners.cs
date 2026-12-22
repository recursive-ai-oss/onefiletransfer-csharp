using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using RecursiveAI.OneFileTransfer.As2;

namespace OneFileTransfer.Tests.As2;

/// <summary>Generates the test certificates and partner profiles. Nothing here is a real credential.</summary>
internal static class As2TestPartners
{
    public const string Alice = "alice-test";
    public const string Bob = "Bob Test \"EU\"";

    public static readonly X509Certificate2 AliceCertificate = Certificate("alice");
    public static readonly X509Certificate2 BobCertificate = Certificate("bob");
    public static readonly X509Certificate2 StrangerCertificate = Certificate("stranger");

    public static X509Certificate2 Certificate(string name, DateTimeOffset? notAfter = null, bool elliptic = false)
    {
        var subject = "CN=" + name + " test certificate";
        DateTimeOffset from = DateTimeOffset.UtcNow.AddDays(-30);
        DateTimeOffset to = notAfter ?? DateTimeOffset.UtcNow.AddYears(2);
        if (elliptic)
        {
            var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var request = new CertificateRequest(subject, ec, HashAlgorithmName.SHA256);
            request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyAgreement, true));
            return request.CreateSelfSigned(from, to);
        }

        var rsa = RSA.Create(2048);
        var rsaRequest = new CertificateRequest(subject, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        rsaRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, true));
        return rsaRequest.CreateSelfSigned(from, to);
    }

    public static As2Identity Identity(string name, X509Certificate2 certificate) => new() { Name = name, Keys = [new As2KeyPair(certificate)] };

    public static As2Identity AliceIdentity => Identity(Alice, AliceCertificate);

    public static As2Identity BobIdentity => Identity(Bob, BobCertificate);

    /// <summary>Alice's profile of Bob.</summary>
    public static As2Partner BobPartner => new() { Name = Bob, SigningCertificates = [BobCertificate] };

    /// <summary>Bob's profile of Alice.</summary>
    public static As2Partner AlicePartner => new() { Name = Alice, SigningCertificates = [AliceCertificate] };
}
