using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using RecursiveAI.OneFileTransfer.Auditing;
using RecursiveAI.OneFileTransfer.Events;
using RecursiveAI.OneFileTransfer.Http;
using RecursiveAI.OneFileTransfer.Sessions;
using RecursiveAI.OneFileTransfer.Tls;
using RecursiveAI.OneFileTransfer.Users;

namespace RecursiveAI.OneFileTransfer.WebDav.Interop;

/// <summary>
/// A share for a desktop client that is driven by hand, such as Windows Explorer, which records every request it gets.
/// <code>
/// dotnet run --project tests/Interop/WebDav -- --desktop --work &lt;directory&gt; [--port &lt;n&gt;] [--open]
/// </code>
/// It listens on loopback only and serves <c>&lt;work&gt;/data</c>. By default it serves HTTPS with Basic authentication and
/// writes the throwaway certificate and password into the work directory. With <c>--open</c> it serves plain HTTP and logs
/// every request in as the test user by itself, so that a client can be tried without trusting a certificate or being
/// given a password: any program on the machine can then use the share, so it is for throwaway files only.
/// <c>requests.log</c> has one line per request: method, target, status and header fields, without credentials.
/// </summary>
internal static class DesktopShare
{
    public static async Task<int> RunAsync(string[] args)
    {
        string Option(string name, string fallback) =>
            Array.IndexOf(args, name) is var i and >= 0 && i + 1 < args.Length ? args[i + 1] : fallback;

        bool open = args.Contains("--open");
        string work = Path.GetFullPath(Option("--work", Path.Combine(Path.GetTempPath(), "webdav-desktop")));
        string data = Directory.CreateDirectory(Path.Combine(work, "data")).FullName;
        string password = RandomNumberGenerator.GetHexString(32);
        var log = TextWriter.Synchronized(new StreamWriter(Path.Combine(work, "requests.log")) { AutoFlush = true });

        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=localhost", key, HashAlgorithmName.SHA256);
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName("localhost");
        names.AddIpAddress(IPAddress.Loopback);
        request.CertificateExtensions.Add(names.Build());
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.1")], critical: false));
        using X509Certificate2 certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(1));
        await File.WriteAllBytesAsync(Path.Combine(work, "test-certificate.cer"), certificate.Export(X509ContentType.Cert));
        using TlsSettings? tls = open ? null : TlsSettings.FromPem(certificate.ExportCertificatePem(), key.ExportPkcs8PrivateKeyPem());

        var host = new TransferHost(new TransferHostSettings
        {
            Authenticator = CallbackAuthenticator.Passwords((name, offered) =>
                name == "alice" && SecretComparer.FixedTimeEquals(offered, password) ? new User(name, Storage.Local(data)) : null),
            Events = new TransferEvents
            {
                OnUpload = (e, _) =>
                {
                    log.WriteLine($"  onUpload {e.Path}");
                    return default;
                },
            },
            Audit = record =>
            {
                if (record.Outcome != AuditOutcome.Succeeded)
                {
                    log.WriteLine($"  audit {record.Action} {record.Outcome} {record.Path} {record.Detail}");
                }
            },
        });
        var handler = new WebDavHandler(new WebDavSettings { Host = host, AllowBasicOverPlaintext = open });
        string injected = "Basic " + Convert.ToBase64String(Encoding.UTF8.GetBytes("alice:" + password));

        await using HttpServer server = HttpServer.Listen(new HttpServerSettings
        {
            Host = host,
            EndPoint = new IPEndPoint(IPAddress.Loopback, int.Parse(Option("--port", "0"), System.Globalization.CultureInfo.InvariantCulture)),
            Tls = tls,
            Protocol = "webdav",
            OnError = e => log.WriteLine("  server error: " + e),
            Handler = async exchange =>
            {
                string fields = string.Join("; ", exchange.RequestHeaders.Select(field =>
                    field.Key.Equals("Authorization", StringComparison.OrdinalIgnoreCase)
                        ? $"{field.Key}: {field.Value.Split(' ')[0]} (not recorded)"
                        : $"{field.Key}: {field.Value}"));
                string line = $"{DateTime.UtcNow:HH:mm:ss.fff} #{exchange.RemoteEndPoint?.Port} {exchange.Method} {exchange.Target.Raw}";
                try
                {
                    await handler.HandleAsync(open ? new LoggedIn(exchange, injected) : exchange);
                }
                finally
                {
                    log.WriteLine($"{line} -> {exchange.StatusCode} | {fields}");
                }
            },
        });

        await File.WriteAllTextAsync(
            Path.Combine(work, "share.txt"),
            $"port {server.LocalEndPoint.Port}\nuser alice\npassword {password}\n");
        Console.WriteLine($"serving {data} on port {server.LocalEndPoint.Port}{(open ? ", open" : "")}");
        await Task.Delay(Timeout.Infinite);
        return 0;
    }

    // The request as it arrived, plus the test user's credentials: what a client that was never asked for any looks like
    // once logged in. The received fields are read-only, hence the copy.
    private sealed class LoggedIn : HttpExchange
    {
        private readonly HttpExchange _inner;
        private readonly HttpFields _fields = [];

        public LoggedIn(HttpExchange inner, string authorization)
        {
            _inner = inner;
            foreach ((string name, string value) in inner.RequestHeaders)
            {
                if (!name.Equals("Authorization", StringComparison.OrdinalIgnoreCase))
                {
                    _fields.Add(name, value);
                }
            }

            _fields.Add("Authorization", authorization);
        }

        public override HttpFields RequestHeaders => _fields;

        public override string Method => _inner.Method;

        public override HttpRequestTarget Target => _inner.Target;

        public override long? RequestContentLength => _inner.RequestContentLength;

        public override Stream RequestBody => _inner.RequestBody;

        public override HttpFields RequestTrailers => _inner.RequestTrailers;

        public override int StatusCode { get => _inner.StatusCode; set => _inner.StatusCode = value; }

        public override HttpFields ResponseHeaders => _inner.ResponseHeaders;

        public override long? ResponseContentLength { get => _inner.ResponseContentLength; set => _inner.ResponseContentLength = value; }

        public override Stream ResponseBody => _inner.ResponseBody;

        public override bool ResponseStarted => _inner.ResponseStarted;

        public override bool SupportsResponseTrailers => _inner.SupportsResponseTrailers;

        public override HttpFields ResponseTrailers => _inner.ResponseTrailers;

        public override IPEndPoint? RemoteEndPoint => _inner.RemoteEndPoint;

        public override IPEndPoint? LocalEndPoint => _inner.LocalEndPoint;

        public override bool IsEncrypted => _inner.IsEncrypted;

        public override X509Certificate2? ClientCertificate => _inner.ClientCertificate;

        public override CancellationToken Aborted => _inner.Aborted;
    }
}
