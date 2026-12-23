// The five servers on loopback, set up the same way for both kinds of attack.

using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using RecursiveAI.OneFileTransfer.As2;
using RecursiveAI.OneFileTransfer.Ftp;
using RecursiveAI.OneFileTransfer.S3;
using RecursiveAI.OneFileTransfer.Sessions;
using RecursiveAI.OneFileTransfer.Tls;
using RecursiveAI.OneFileTransfer.Users;
using RecursiveAI.OneFileTransfer.WebDav;
#if SFTP_SSH
using RecursiveAI.OneFileTransfer.Sftp;
using RecursiveAI.OneSsh.Client;
using RecursiveAI.OneSsh.Server;
#endif

namespace RecursiveAI.OneFileTransfer.Interop.Attack;

internal static class Accounts
{
    public const string Password = "test-password-not-a-secret";
    public const string Secret = "test-secret-key-not-a-real-one";

    public static string KeyId(string user) => "TEST-" + user;

    public static StaticUserProvider Provider(Storage storage, params string[] users)
    {
        string hash = PasswordHash.Create(Password);
        return new StaticUserProvider(
        [
            .. users.Select(name => new StaticUser(name, storage)
            {
                PasswordHash = hash,
                AccessKeys = [new AccessKeyConfiguration { AccessKeyId = KeyId(name), SecretAccessKey = Secret }],
                QuotaBytes = 1L << 30,
            }),
        ]);
    }
}

internal sealed class RunningServer : IAsyncDisposable
{
    private readonly List<IDisposable> _owned = [];
    private IAsyncDisposable _server = null!;

    public int Port { get; private set; }

#if SFTP_SSH
    public ISshHostKeyVerifier? HostKey { get; private set; }
#endif

    /// <summary>The public half of the SFTP host key, for a client in another process.</summary>
    public string HostKeyBlob { get; private set; } = "-";

    public static readonly string[] Protocols = ["ftp", "ftps", "sftp", "webdav", "s3", "as2"];

    public static RunningServer Start(string protocol, TransferHost host, string work, Action<Exception> onError)
    {
        Directory.CreateDirectory(work);
        var running = new RunningServer();
        var loopback = new IPEndPoint(IPAddress.Loopback, 0);

        TlsSettings Tls()
        {
            var tls = new TlsSettings(SelfSignedCertificate.LoadOrCreate(Path.Combine(work, "tls.crt"), Path.Combine(work, "tls.key"), "localhost"));
            running._owned.Add(tls);
            return tls;
        }

        switch (protocol)
        {
            case "ftp" or "ftps":
                var ftp = FtpServer.Start(new FtpServerSettings
                {
                    Host = host,
                    EndPoint = loopback,
                    Tls = protocol == "ftps" ? Tls() : null,
                    AllowPlaintextLogin = protocol == "ftp",
                });
                (running._server, running.Port) = (ftp, ftp.LocalEndPoint.Port);
                break;
#if SFTP_SSH
            case "sftp":
                var key = new SshHostKey(SftpHostKey.LoadOrCreate(Path.Combine(work, "host_key")));
                var sftp = SftpServer.Start(new SftpServerSettings { Host = host, EndPoint = loopback, HostKeys = [key] });
                (running._server, running.Port) = (sftp, sftp.LocalEndPoint.Port);
                running.HostKey = SshHostKeyVerifiers.PublicKey(key.PublicKey);
                running.HostKeyBlob = AuthorizedKeysUserProvider.Fingerprint(key.PublicKey.Blob.Span);
                break;
#endif
            case "webdav":
                var webdav = WebDavServer.Start(new WebDavServerSettings { Host = host, EndPoint = loopback, Tls = Tls(), OnError = onError });
                (running._server, running.Port) = (webdav, webdav.LocalEndPoint.Port);
                break;
            case "s3":
                var s3 = S3Server.Start(new S3ServerSettings { Host = host, EndPoint = loopback, BaseHostName = S3Escape.BaseHost, OnError = onError });
                (running._server, running.Port) = (s3, s3.LocalEndPoint.Port);
                break;
            case "as2":
                using (RSA rsa = RSA.Create(2048))
                {
                    var request = new CertificateRequest("CN=attack", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                    X509Certificate2 certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddHours(-1), DateTimeOffset.UtcNow.AddDays(1));
                    running._owned.Add(certificate);

                    // For a client in another process: the partner's key, and our certificate, which is the same one here.
                    File.WriteAllText(Path.Combine(work, "partner.pem"), certificate.ExportCertificatePem() + "\n" + rsa.ExportPkcs8PrivateKeyPem());
                    var store = new As2FileStore(Path.Combine(work, "state"));
                    running._owned.Add(store);
                    var as2 = As2Server.Start(new As2ServerSettings
                    {
                        Host = host,
                        EndPoint = loopback,
                        Identity = new As2Identity { Name = As2Escape.Us, Keys = [new As2KeyPair(certificate)] },
                        Partners =
                        [
                            new As2Partner
                            {
                                Name = As2Escape.Partner,
                                SigningCertificates = [certificate],
                                RequireSigned = false,
                                RequireEncrypted = false,
                            },
                        ],
                        Store = store,
                        OnError = onError,
                    });
                    (running._server, running.Port) = (as2, as2.LocalEndPoint.Port);
                }

                break;
            default:
                throw new ArgumentException("This build does not serve " + protocol + "; SFTP needs IncludeSftp=true.");
        }

        return running;
    }

    public async ValueTask DisposeAsync()
    {
        await _server.DisposeAsync();
        foreach (IDisposable owned in _owned)
        {
            owned.Dispose();
        }
    }
}
