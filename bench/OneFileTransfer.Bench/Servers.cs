using System.Globalization;
using System.Net;
using System.Security.Cryptography.X509Certificates;
using System.Threading.Tasks;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Ftp;
using RecursiveAI.OneFileTransfer.S3;
using RecursiveAI.OneFileTransfer.Sessions;
using RecursiveAI.OneFileTransfer.Tls;
using RecursiveAI.OneFileTransfer.Users;
using RecursiveAI.OneFileTransfer.WebDav;
#if SFTP_SSH
using RecursiveAI.OneFileTransfer.Sftp;
#endif

namespace OneFileTransfer.Bench;

/// <summary>
/// <c>serve PROTOCOL ours|fubar DIRECTORY</c>: one server on loopback until standard input ends. DIRECTORY holds
/// server.pem and server.key (and client_key.pub for SFTP); files are kept under DIRECTORY/files.
/// </summary>
internal static class Servers
{
    public const string User = "bench";

    public static async Task<int> RunAsync(string protocol, string side, string directory)
    {
        string password = Environment.GetEnvironmentVariable("BENCH_PASSWORD")
            ?? throw new InvalidOperationException("Set BENCH_PASSWORD.");
        string files = Directory.CreateDirectory(Path.Combine(directory, "files")).FullName;
        using var certificate = X509Certificate2.CreateFromPemFile(Path.Combine(directory, "server.pem"), Path.Combine(directory, "server.key"));
        using var tls = new TlsSettings(certificate);

        await using IAsyncDisposable server = (protocol, side) switch
        {
            ("ftp" or "ftps", "fubar") => await FubarServers.StartFtpAsync(files, password, protocol == "ftps" ? certificate : null),
            ("webdav", "fubar") => await FubarServers.StartWebDavAsync(files, password, certificate),
            _ => Ours(protocol, directory, files, password, tls),
        };
        Console.WriteLine($"ready {((IListening)server).Port}");
        while (Console.ReadLine() is not null)
        {
            Usage usage = Usage.OfThisProcess();
            Console.WriteLine(string.Create(CultureInfo.InvariantCulture, $"usage {usage.CpuMilliseconds} {usage.AllocatedBytes}"));
        }

        return 0;
    }

    private static Listening Ours(string protocol, string directory, string files, string password, TlsSettings tls)
    {
        var user = new StaticUser(User, Storage.Local(files))
        {
            PasswordHash = PasswordHash.Create(password),
            AccessKeys = [new AccessKeyConfiguration { AccessKeyId = User, SecretAccessKey = password }],
        };
        var users = new StaticUserProvider([user]);
        var loopback = new IPEndPoint(IPAddress.Loopback, 0);
        switch (protocol)
        {
            case "ftp" or "ftps":
                var ftp = FtpServer.Start(new FtpServerSettings
                {
                    Host = new TransferHost(new TransferHostSettings { Authenticator = users }),
                    EndPoint = loopback,
                    Tls = protocol == "ftps" ? tls : null,
                    AllowPlaintextLogin = protocol == "ftp",
                });
                return new Listening(ftp, ftp.LocalEndPoint.Port);
            case "webdav":
                var webdav = WebDavServer.Listen(0, tls, auth: users, address: IPAddress.Loopback);
                return new Listening(webdav, webdav.LocalEndPoint.Port);
            case "s3":
                var s3 = S3Server.Listen(0, tls: null, auth: users, address: IPAddress.Loopback);
                return new Listening(s3, s3.LocalEndPoint.Port);
#if SFTP_SSH
            case "sftp":
                string keys = Path.Combine(directory, "client_key.pub");
                var auth = new AuthorizedKeysUserProvider(keys, [user]) { StrictModes = false };
                var sftp = SftpServer.Listen(0, Path.Combine(directory, "host_key"), auth: auth, address: IPAddress.Loopback);
                return new Listening(sftp, sftp.LocalEndPoint.Port);
#endif
            default:
                throw new ArgumentException($"No {protocol} server.", nameof(protocol));
        }
    }
}

internal interface IListening : IAsyncDisposable
{
    int Port { get; }
}

internal sealed class Listening(IAsyncDisposable server, int port) : IListening
{
    public int Port => port;

    public ValueTask DisposeAsync() => server.DisposeAsync();
}
