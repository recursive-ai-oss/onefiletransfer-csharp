using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using RecursiveAI.OneFileTransfer.Ftp;

namespace OneFileTransfer.Interop.Vsftpd;

/// <summary>
/// A vsftpd of this run: unprivileged (its documented run_as_launching_user), anonymous logins only, on loopback, with a
/// generated certificate, everything under a temporary directory. vsftpd.conf(5) documents each option used here.
/// </summary>
internal sealed class Vsftpd : IDisposable
{
    private readonly Process _process;
    private readonly string _base;

    private Vsftpd(Process process, string directory, int port, int passivePort, X509Certificate2 certificate)
    {
        _process = process;
        _base = directory;
        Port = port;
        PassivePort = passivePort;
        Certificate = certificate;
    }

    public const int PassivePorts = 12;

    public int Port { get; }

    /// <summary>The first of <see cref="PassivePorts"/> data ports.</summary>
    public int PassivePort { get; }

    public X509Certificate2 Certificate { get; }

    /// <summary>The server's root directory, which clients see under its full path.</summary>
    public string Root => Path.Combine(_base, "root");

    public string Log => File.ReadAllText(Path.Combine(_base, "vsftpd.log"));

    public static Vsftpd Start(bool implicitTls = false, bool tls = true, string certificateName = "localhost")
    {
        string? binary = Environment.GetEnvironmentVariable("ONEFILETRANSFER_VSFTPD");
        Assert.SkipWhen(string.IsNullOrEmpty(binary), "ONEFILETRANSFER_VSFTPD is not set.");

        string directory = Directory.CreateTempSubdirectory("vsftpd-").FullName;
        Directory.CreateDirectory(Path.Combine(directory, "root"));
        Directory.CreateDirectory(Path.Combine(directory, "empty"));

        using var key = RSA.Create(2048);
        var request = new CertificateRequest($"CN={certificateName} test", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName(certificateName);
        request.CertificateExtensions.Add(names.Build());
        X509Certificate2 certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(1));
        File.WriteAllText(Path.Combine(directory, "cert.pem"), certificate.ExportCertificatePem() + "\n");
        File.WriteAllText(Path.Combine(directory, "key.pem"), key.ExportPkcs8PrivateKeyPem() + "\n");

        int port = FreePorts(1);
        int passive = FreePorts(PassivePorts);
        List<string> options =
        [
            "listen=YES", "listen_address=127.0.0.1", $"listen_port={port}", "background=NO", "run_as_launching_user=YES",
            "anonymous_enable=YES", "local_enable=NO", "write_enable=YES", "anon_upload_enable=YES", "anon_mkdir_write_enable=YES",
            "anon_other_write_enable=YES", "anon_world_readable_only=NO", "anon_umask=022", "force_dot_files=NO",
            $"ftp_username={Environment.UserName}", $"anon_root={directory}/root", $"secure_chroot_dir={directory}/empty",
            $"pasv_min_port={passive}", $"pasv_max_port={passive + PassivePorts - 1}",
            "xferlog_enable=YES", $"vsftpd_log_file={directory}/vsftpd.log", "log_ftp_protocol=YES", "debug_ssl=YES",
        ];
        if (tls)
        {
            options.AddRange(
            [
                "ssl_enable=YES", "allow_anon_ssl=YES", "force_anon_logins_ssl=YES", "force_anon_data_ssl=YES", "require_ssl_reuse=YES",
                $"implicit_ssl={(implicitTls ? "YES" : "NO")}", $"rsa_cert_file={directory}/cert.pem", $"rsa_private_key_file={directory}/key.pem",
                "ssl_ciphers=HIGH",
            ]);
        }

        string configuration = Path.Combine(directory, "vsftpd.conf");
        File.WriteAllLines(configuration, options);
        var start = new ProcessStartInfo(binary!, configuration) { RedirectStandardOutput = true, RedirectStandardError = true };
        var server = new Vsftpd(Process.Start(start)!, directory, port, passive, certificate);
        try
        {
            server.WaitUntilListening();
            return server;
        }
        catch
        {
            server.Dispose();
            throw;
        }
    }

    public FtpClientSettings Settings(FtpSecurity security = FtpSecurity.ExplicitTls) => new()
    {
        Host = "127.0.0.1",
        Port = Port,
        Security = security,
        CertificateHostName = "localhost",
        TrustedRoots = [Certificate],
    };

    /// <summary>A file in the server's root.</summary>
    public string FileAt(string name) => Path.Combine(Root, name);

    public void Dispose()
    {
        // The sessions are children of the listener, which this run started.
        _process.Kill(entireProcessTree: true);
        _process.WaitForExit(5000);
        _process.Dispose();
        Certificate.Dispose();
        Directory.Delete(_base, recursive: true);
    }

    private static int FreePorts(int count)
    {
        var used = IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpListeners().Select(e => e.Port).ToHashSet();
        while (true)
        {
            // Below the ephemeral range, so that connections made meanwhile do not take one.
            int first = RandomNumberGenerator.GetInt32(20000, 32000);
            if (Enumerable.Range(first, count).All(port => !used.Contains(port)))
            {
                return first;
            }
        }
    }

    private void WaitUntilListening()
    {
        var clock = Stopwatch.StartNew();
        while (clock.Elapsed < TimeSpan.FromSeconds(10))
        {
            Assert.False(_process.HasExited, "vsftpd exited: " + (_process.HasExited ? _process.StandardOutput.ReadToEnd() : ""));
            if (IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpListeners().Contains(new IPEndPoint(IPAddress.Loopback, Port)))
            {
                return;
            }

            Thread.Sleep(20);
        }

        Assert.Fail("vsftpd did not start listening.");
    }
}

/// <summary>
/// Forwards from 127.0.0.2 to the server on 127.0.0.1, on the control port and the data ports, and can cut a data connection
/// after a number of bytes from the server, as a failing network would.
/// </summary>
internal sealed class CuttingProxy : IDisposable
{
    private static readonly IPAddress Front = IPAddress.Parse("127.0.0.2");

    private readonly List<TcpListener> _listeners = [];
    private readonly CancellationTokenSource _stop = new();

    public CuttingProxy(Vsftpd server)
    {
        Listen(server.Port, isData: false);
        for (int i = 0; i < Vsftpd.PassivePorts; i++)
        {
            Listen(server.PassivePort + i, isData: true);
        }
    }

    public static string Host => Front.ToString();

    /// <summary>Cut each data connection once the server has sent this much through it.</summary>
    public long CutAfter { get; set; } = long.MaxValue;

    public int Cuts { get; private set; }

    public void Dispose()
    {
        _stop.Cancel();
        foreach (TcpListener listener in _listeners)
        {
            listener.Dispose();
        }
    }

    private void Listen(int port, bool isData)
    {
        var listener = new TcpListener(Front, port);
        listener.Start();
        _listeners.Add(listener);
        _ = Task.Run(async () =>
        {
            while (!_stop.IsCancellationRequested)
            {
                TcpClient client = await listener.AcceptTcpClientAsync(_stop.Token);
                _ = Task.Run(() => ForwardAsync(client, port, isData));
            }
        });
    }

    private async Task ForwardAsync(TcpClient client, int port, bool isData)
    {
        using (client)
        {
            using var server = new TcpClient();
            await server.ConnectAsync(IPAddress.Loopback, port, _stop.Token);
            Task up = CopyAsync(client, server, long.MaxValue);
            Task down = CopyAsync(server, client, isData ? CutAfter : long.MaxValue);
            await down;
            await Task.WhenAny(up, Task.Delay(TimeSpan.FromSeconds(2)));
        }
    }

    private async Task CopyAsync(TcpClient from, TcpClient to, long limit)
    {
        byte[] buffer = new byte[8192];
        long total = 0;
        try
        {
            int read;
            while ((read = await from.GetStream().ReadAsync(buffer, _stop.Token)) > 0)
            {
                if (total + read > limit)
                {
                    Cuts++;
                    await to.GetStream().WriteAsync(buffer.AsMemory(0, (int)(limit - total)), _stop.Token);
                    from.Client.Close(0);
                    break;
                }

                total += read;
                await to.GetStream().WriteAsync(buffer.AsMemory(0, read), _stop.Token);
            }

            to.Client.Shutdown(SocketShutdown.Send);
        }
        catch (Exception e) when (e is IOException or SocketException or ObjectDisposedException or OperationCanceledException)
        {
            // One side went away.
        }
    }
}
