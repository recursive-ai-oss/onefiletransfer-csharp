using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Users;

namespace OneFileTransfer.Fuzz;

// The files and strings that say who may log in.
internal static class UserTargets
{
    private const string Hash = "$pbkdf2-sha256$i=1000$c2FsdHNhbHRzYWx0c2FsdA$qbXoCVpnbqDlyKjGoKC1pzOJF3Me1K0yrS6lhFTpYfs";
    private const string PublicKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";

    private static (ClientCertificateAuthority Authority, ECDsa Key)? _authority;

    public static IEnumerable<FuzzTarget> All =>
    [
        new("password-file", PasswordLines, () => Seeds(
            "# users\nalice:" + Hash + "\nbob:" + Hash + ":storage=default;permissions=read,list;quota=100\n",
            Hash)),
        new("users-json", Json, () => Seeds(
            "{\"users\":[{\"name\":\"alice\",\"passwordHash\":\"" + Hash + "\",\"permissions\":[\"read\"],\"quotaBytes\":5,\"storage\":\"default\",\"publicKeys\":[\"" + PublicKey + "\"],\"accessKeys\":[{\"accessKeyId\":\"K\",\"secretKey\":\"S\"}]}]}")),
        new("authorized-keys", AuthorizedKeys, () => Seeds(
            PublicKey + " me@host",
            "from=\"10.0.0.0/8,!192.168.?.*,::1\",expiry-time=\"20991231Z\",restrict,command=\"a \\\"b\\\"\" " + PublicKey)),
        new("certificate-names", CertificateNames, () =>
        [
            // SubjectAlternativeName: dNSName a.test, rfc822Name a@b, URI urn:x.
            [0x30, 0x12, 0x82, 6, (byte)'a', (byte)'.', (byte)'t', (byte)'e', (byte)'s', (byte)'t', 0x81, 3, (byte)'a', (byte)'@', (byte)'b', 0x86, 3, (byte)'u', (byte)':', (byte)'x'],
            Fuzzing.Bytes("SHA256:" + new string('a', 64)),
        ]),
    ];

    private static IEnumerable<byte[]> Seeds(params string[] seeds) => seeds.Select(Fuzzing.Bytes);

    private static Dictionary<string, Storage> Targets() => new(StringComparer.Ordinal) { ["default"] = Storage.Memory() };

    private static void PasswordLines(byte[] data)
    {
        Configured(() => PasswordFile.Parse(data, Targets()));

        // The hash string alone. Verifying one is not done here: its iteration count is the work it asks for.
        if (ParsedPasswordHash.TryParse(Fuzzing.Text(data), out _, out string? reason))
        {
            Fuzzing.Require(reason is null, "an accepted hash with a reason to refuse it");
        }
    }

    private static void Json(byte[] data) => Configured(() => StaticUserProvider.FromJson(data, Targets()));

    private static void Configured(Action load)
    {
        try
        {
            load();
        }
        catch (UserConfigurationException)
        {
        }
    }

    private static void AuthorizedKeys(byte[] data)
    {
        var connection = new TransferConnection("fuzz", new IPEndPoint(IPAddress.Parse("10.1.2.3"), 50000), isEncrypted: true);
        foreach (string line in Fuzzing.Text(data).Split('\n', 16))
        {
            if (AuthorizedKey.TryParse(line, out AuthorizedKey? key, out string? reason))
            {
                key.Allows(connection, new DateTimeOffset(2030, 1, 1, 0, 0, 0, TimeSpan.Zero), TimeZoneInfo.Utc);
            }
            else
            {
                Fuzzing.Require(reason is not null, "a line refused without a reason");
            }
        }
    }

    // The names in a certificate a client presents, and the fingerprint an operator writes down.
    private static void CertificateNames(byte[] data)
    {
        try
        {
            ClientCertificates.ParseFingerprint(Fuzzing.Text(data));
        }
        catch (Exception e) when (e is ArgumentException or FormatException)
        {
        }

        (ClientCertificateAuthority authority, ECDsa key) = _authority ??= Authority();
        var request = new CertificateRequest("CN=client", key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509Extension("2.5.29.17", data, critical: false));
        DateTimeOffset now = DateTimeOffset.UtcNow;
        X509Certificate2 certificate;
        try
        {
            certificate = request.CreateSelfSigned(now.AddDays(-1), now.AddDays(1));
        }
        catch (CryptographicException)
        {
            return;
        }

        using (certificate)
        {
            foreach (CertificateMatch match in ((CertificateMatch[])[
                CertificateMatch.DnsName(authority, "a.test"), CertificateMatch.EmailAddress(authority, "a@b"),
                CertificateMatch.UniformResourceIdentifier(authority, "urn:x"),
            ]))
            {
                // Nobody here signed it, whatever it calls itself.
                Fuzzing.Require(!match.Matches(certificate, now), "a certificate of no authority matches");
            }
        }
    }

    private static (ClientCertificateAuthority, ECDsa) Authority()
    {
        ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=authority", key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        DateTimeOffset now = DateTimeOffset.UtcNow;
        return (new ClientCertificateAuthority([request.CreateSelfSigned(now.AddDays(-1), now.AddDays(1))]), ECDsa.Create(ECCurve.NamedCurves.nistP256));
    }
}
