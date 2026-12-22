using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.As2;
using RecursiveAI.OneFileTransfer.Users;

// An AS2 exchange between the client and the server over loopback HTTP, under NativeAOT.
internal static class As2Smoke
{
    public static async Task<bool> RunAsync()
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=smoke AS2 transport", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using X509Certificate2 certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        var identity = new As2Identity { Name = "smoke", Keys = [new As2KeyPair(certificate)] };
        var partner = new As2Partner { Name = "smoke", SigningCertificates = [certificate] };
        var uploaded = new List<string>();
        var storage = Storage.Memory();
        await using As2Server server = As2Server.Listen(
            0,
            identity,
            [partner],
            new CallbackAuthenticator((credential, _, _) => new(credential is PartnerCredential ? new User("smoke", storage) : null)),
            (upload, _) =>
            {
                uploaded.Add(upload.Path.Value);
                return default;
            },
            address: IPAddress.Loopback);
        using var client = new As2Client(new As2ClientSettings
        {
            Identity = identity,
            Partner = partner with { Url = new Uri($"http://127.0.0.1:{server.LocalEndPoint.Port}/") },
        });
        As2SendResult result = await client.SendAsync(new MemoryStream([1, 2, 3]), "file");
        return result.IsDelivered && uploaded is ["/file"];
    }
}
