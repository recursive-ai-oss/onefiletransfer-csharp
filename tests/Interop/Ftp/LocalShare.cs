using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Ftp;
using RecursiveAI.OneFileTransfer.Sessions;
using RecursiveAI.OneFileTransfer.Stores;
using RecursiveAI.OneFileTransfer.Tls;
using RecursiveAI.OneFileTransfer.Users;

namespace RecursiveAI.OneFileTransfer.Interop.Ftp;

/// <summary>
/// Serves FTPS, explicit and implicit, from local disk for a client a script drives:
/// <c>--share DIR [--cert FILE --key FILE] [--memory] [--passive FIRST] [--also-relay PORT]</c>, the password of the user
/// <c>alice</c> in PEER_PASSWORD. Without --cert a certificate is made for the run and <c>server.env</c> gives its SHA-256
/// fingerprint (FINGERPRINT); --memory keeps the files in memory. Her files are in <c>DIR/files/alice</c>; <c>DIR/server.env</c> says where the servers listen. With
/// --passive, ten passive ports from there are announced through <see cref="CuttingRelay"/>, which also stands in front of
/// the explicit server on 127.0.0.2 (RELAY_PORT), for a client that opens data connections to the address of the control
/// connection, and, with --also-relay, of another loopback port on 127.0.0.1 (OTHER_RELAY_PORT). <c>DIR/cut</c> is
/// the relays' cut file.
/// </summary>
internal static class LocalShare
{
    public static async Task<int> RunAsync(string[] args)
    {
        string Option(string name) =>
            Array.IndexOf(args, name) is var i and >= 0 && i + 1 < args.Length ? args[i + 1] : throw new ArgumentException($"{name} is missing.");

        string work = Path.GetFullPath(Option("--share"));
        string password = Environment.GetEnvironmentVariable("PEER_PASSWORD") ?? throw new ArgumentException("PEER_PASSWORD is not set.");
        string files = Directory.CreateDirectory(Path.Combine(work, "files", "alice")).Parent!.FullName;
        (string certificate, string key) = args.Contains("--cert")
            ? (File.ReadAllText(Option("--cert")), File.ReadAllText(Option("--key")))
            : MakeCertificate();
        using TlsSettings tls = TlsSettings.FromPem(certificate, key);
        using X509Certificate2 served = X509Certificate2.CreateFromPem(certificate);
        string fingerprint = string.Join(':', served.GetCertHash(HashAlgorithmName.SHA256).Select(b => b.ToString("x2", System.Globalization.CultureInfo.InvariantCulture)));
        // The user's files are in DIR/files/alice, or on the target the environment names.
        Storage storage = args.Contains("--memory") ? Storage.Memory() : InteropTarget.Create(Storage.Local(Path.Combine(files, "{user}")));
        var host = new TransferHost(new TransferHostSettings
        {
            Authenticator = CallbackAuthenticator.Passwords((name, offered) =>
                name == "alice" && SecretComparer.FixedTimeEquals(offered, password) ? new User(name, storage) : null),
            Audit = record => Console.WriteLine($"audit {record.Action} {record.Outcome} {record.Path} {record.Bytes} {record.Detail}"),
        });

        int Number(string name) => Array.IndexOf(args, name) is var i and >= 0 ? int.Parse(args[i + 1], System.Globalization.CultureInfo.InvariantCulture) : 0;
        int passive = Number("--passive");
        int other = Number("--also-relay");
        var settings = new FtpServerSettings { Host = host, Tls = tls, EndPoint = new IPEndPoint(IPAddress.Loopback, 0) };
        if (passive != 0)
        {
            settings = settings with { PassivePorts = new PassivePortRange(passive, passive + 9), PublicAddress = CuttingRelay.Address };
        }

        await using FtpServer explicitServer = FtpServer.Start(settings);
        await using FtpServer implicitServer = FtpServer.Start(new FtpServerSettings { Host = host, Tls = tls, ImplicitTls = true, EndPoint = new IPEndPoint(IPAddress.Loopback, 0) });
        string cut = Path.Combine(work, "cut");
        using var relay = passive == 0 ? null : new CuttingRelay(explicitServer.LocalEndPoint.Port, passive, 10, cut, CuttingRelay.Address);
        using var otherRelay = other == 0 ? null : new CuttingRelay(other, 0, 0, cut);
        string ready = Path.Combine(work, "server.env");
        File.WriteAllText(ready + ".tmp", $"PORT={explicitServer.LocalEndPoint.Port}\nIMPLICIT_PORT={implicitServer.LocalEndPoint.Port}\nRELAY_PORT={relay?.ControlPort}\nOTHER_RELAY_PORT={otherRelay?.ControlPort}\nFINGERPRINT={fingerprint}\n");
        File.Move(ready + ".tmp", ready, overwrite: true);
        await Task.Delay(Timeout.Infinite);
        return 0;
    }

    // A self-signed certificate for loopback, as PEM.
    private static (string Certificate, string Key) MakeCertificate()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=localhost", key, HashAlgorithmName.SHA256);
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName("localhost");
        names.AddIpAddress(IPAddress.Loopback);
        request.CertificateExtensions.Add(names.Build());
        using X509Certificate2 certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(1));
        return (certificate.ExportCertificatePem(), key.ExportPkcs8PrivateKeyPem());
    }
}
