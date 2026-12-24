using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using RecursiveAI.OneFileTransfer.Interop;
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
/// dotnet run --project tests/Interop/WebDav -- --desktop --work &lt;directory&gt; [--port &lt;n&gt;] [--open] [--http] [--minutes &lt;n&gt;] [--lock-seconds &lt;n&gt;] [--listeners &lt;n&gt;]
/// </code>
/// It listens on loopback only. By default it serves HTTPS with Basic authentication, with a certificate for
/// <c>localhost</c> that is not an authority, lasts a day and has a key that never leaves the process. It writes the public
/// certificate, its SHA-1 thumbprint and the test users' passwords into the work directory. The users <c>alice</c>,
/// <c>bob</c>, <c>carol</c> and <c>dave</c> share <c>&lt;work&gt;/data/alice</c>; the passwords of the last two are not ASCII,
/// dave's within Latin-1 and carol's not. It exits after
/// <c>--minutes</c> (30) in case it is left running, or as soon as a file
/// <c>&lt;work&gt;/stop</c> appears; ending it either way, rather than killing it, also removes the key that Windows keeps in the
/// user's key storage while it serves. <c>--listeners</c> serves the same share on that many ports, so that a client which
/// remembers a sign-in by server can be tried with several users. <c>--lock-seconds</c> shortens the longest lock, to see a client
/// refresh one. With <c>--open</c> it serves plain HTTP and logs
/// every request that brings no credentials in as <c>alice</c> by itself, so that a client can be tried without trusting a certificate or being
/// given a password: any program on the machine can then use the share, so it is for throwaway files only.
/// <c>--http</c> serves plain HTTP that still asks for the password, for a client that cannot be told to trust the
/// certificate.
/// <c>requests.log</c> has one line per request: method, target, status and header fields. Of the credentials it records
/// only the user name and whether they were sent as UTF-8. The XML documents clients send follow their request's line.
/// </summary>
internal static class DesktopShare
{
    public static async Task<int> RunAsync(string[] args)
    {
        string Option(string name, string fallback) =>
            Array.IndexOf(args, name) is var i and >= 0 && i + 1 < args.Length ? args[i + 1] : fallback;

        bool open = args.Contains("--open");
        bool plaintext = open || args.Contains("--http");
        string work = Path.GetFullPath(Option("--work", Path.Combine(Path.GetTempPath(), "webdav-desktop")));
        string data = Directory.CreateDirectory(Path.Combine(work, "data")).FullName;
        string password = RandomNumberGenerator.GetHexString(32);
        var passwords = new Dictionary<string, string>
        {
            ["alice"] = password,
            ["bob"] = RandomNumberGenerator.GetHexString(32),
            // Letters in Latin-1 and one that is not (the euro sign), to see which encoding a client uses.
            ["carol"] = "p\u00E4ssw\u00F6rd \u20AC " + RandomNumberGenerator.GetHexString(16),
            ["dave"] = "p\u00E4ssw\u00F6rd " + RandomNumberGenerator.GetHexString(16),
        };
        Storage shared = InteropTarget.Create(Storage.Local(Path.Combine(data, "alice"), ""), "alice");
        Directory.CreateDirectory(Path.Combine(data, "alice"));
        var log = TextWriter.Synchronized(new StreamWriter(Path.Combine(work, "requests.log")) { AutoFlush = true });

        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=localhost", key, HashAlgorithmName.SHA256);
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName("localhost");
        request.CertificateExtensions.Add(names.Build());
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, critical: true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.1")], critical: false));
        DateTimeOffset from = DateTimeOffset.UtcNow.AddMinutes(-5);
        using X509Certificate2 certificate = request.CreateSelfSigned(from, from.AddDays(1));
        await File.WriteAllBytesAsync(Path.Combine(work, "test-certificate.cer"), certificate.Export(X509ContentType.Cert));
        await File.WriteAllTextAsync(Path.Combine(work, "test-certificate.pem"), certificate.ExportCertificatePem());
        using TlsSettings? tls = plaintext ? null : TlsSettings.FromPem(certificate.ExportCertificatePem(), key.ExportPkcs8PrivateKeyPem());

        var host = new TransferHost(new TransferHostSettings
        {
            Authenticator = CallbackAuthenticator.Passwords((name, offered) =>
                passwords.TryGetValue(name, out string? expected) && SecretComparer.FixedTimeEquals(offered, expected)
                    ? new User(name, shared)
                    : null),
            Events = new TransferEvents
            {
                OnUpload = (e, _) =>
                {
                    log.WriteLine($"  onUpload {e.User.Name} {e.Path}");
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
        var handler = new WebDavHandler(new WebDavSettings
        {
            Host = host,
            AllowBasicOverPlaintext = plaintext,
            MaxLockTimeout = TimeSpan.FromSeconds(int.Parse(Option("--lock-seconds", "3600"), System.Globalization.CultureInfo.InvariantCulture)),
        });
        string injected = "Basic " + Convert.ToBase64String(Encoding.UTF8.GetBytes("alice:" + password));

        var settings = new HttpServerSettings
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
                        ? $"{field.Key}: {Describe(field.Value)}"
                        : $"{field.Key}: {field.Value}"));
                string line = $"{DateTime.UtcNow:HH:mm:ss.fff} #{exchange.RemoteEndPoint?.Port} {exchange.Method} {exchange.Target.Raw}";
                string? document = null;
                Stream body = exchange.RequestBody;
                if (exchange.Method is "LOCK" or "PROPFIND" or "PROPPATCH" && exchange.RequestContentLength is > 0 and < 4096)
                {
                    var copy = new MemoryStream();
                    await body.CopyToAsync(copy, exchange.Aborted);
                    document = Encoding.UTF8.GetString(copy.ToArray()).ReplaceLineEndings(" ");
                    copy.Position = 0;
                    body = copy;
                }

                try
                {
                    await handler.HandleAsync(new Replayed(exchange, body, open && exchange.RequestHeaders["Authorization"] is null ? injected : null));
                }
                finally
                {
                    log.WriteLine($"{line} -> {exchange.StatusCode} | {fields}" + (document is null ? "" : Environment.NewLine + "  body " + document));
                }
            },
        };

        await using HttpServer server = HttpServer.Listen(settings);
        var others = new List<HttpServer>();
        for (int i = 1; i < int.Parse(Option("--listeners", "1"), System.Globalization.CultureInfo.InvariantCulture); i++)
        {
            settings = new HttpServerSettings
            {
                Host = host,
                EndPoint = new IPEndPoint(IPAddress.Loopback, 0),
                Tls = tls,
                Protocol = "webdav",
                OnError = settings.OnError,
                Handler = settings.Handler,
            };
            others.Add(HttpServer.Listen(settings));
        }

        await File.WriteAllTextAsync(
            Path.Combine(work, "share.txt"),
            $"port {server.LocalEndPoint.Port}\nuser alice\npassword {password}\nthumbprint {certificate.Thumbprint}\n"
                + $"bob {passwords["bob"]}\ncarol {passwords["carol"]}\ndave {passwords["dave"]}\n"
                + $"ports {string.Join(' ', others.Prepend(server).Select(listener => listener.LocalEndPoint.Port))}\n");
        Console.WriteLine($"serving {data} on port {server.LocalEndPoint.Port}{(open ? ", open" : "")}");
        string stop = Path.Combine(work, "stop");
        TimeSpan longest = TimeSpan.FromMinutes(int.Parse(Option("--minutes", "30"), System.Globalization.CultureInfo.InvariantCulture));
        for (var running = System.Diagnostics.Stopwatch.StartNew(); running.Elapsed < longest && !File.Exists(stop);)
        {
            await Task.Delay(500);
        }

        foreach (HttpServer other in others)
        {
            await other.DisposeAsync();
        }

        return 0;
    }

    // The scheme, and for Basic the user name and the encoding: never the password.
    private static string Describe(string authorization)
    {
        string[] parts = authorization.Split(' ', 2);
        if (!parts[0].Equals("Basic", StringComparison.OrdinalIgnoreCase) || parts.Length < 2)
        {
            return parts[0] + " (not recorded)";
        }

        byte[] decoded = new byte[parts[1].Length];
        if (!Convert.TryFromBase64String(parts[1], decoded, out int length))
        {
            return "Basic (not base64)";
        }

        ReadOnlySpan<byte> bytes = decoded.AsSpan(0, length);
        int colon = bytes.IndexOf((byte)':');
        string user = colon < 0 ? "?" : Encoding.UTF8.GetString(bytes[..colon]);
        string encoding = System.Text.Ascii.IsValid(bytes) ? "ASCII" : System.Text.Unicode.Utf8.IsValid(bytes) ? "UTF-8" : "not UTF-8";
        if (encoding != "ASCII")
        {
            // Only the bytes outside ASCII, which are those of the letters spelled out above: they show the client's encoding.
            encoding += ", non-ASCII bytes " + Convert.ToHexString(bytes.ToArray().Where(b => b >= 0x80).ToArray());
        }
        return $"Basic (user {user}, {encoding})";
    }

    // The request as it arrived, with its body already read for the log, and with the test user's credentials for a client
    // that was never asked for any. The received fields are read-only, hence the copy.
    private sealed class Replayed : HttpExchange
    {
        private readonly HttpExchange _inner;
        private readonly HttpFields _fields = [];

        public Replayed(HttpExchange inner, Stream body, string? authorization)
        {
            _inner = inner;
            RequestBody = body;
            foreach ((string name, string value) in inner.RequestHeaders)
            {
                if (authorization is null || !name.Equals("Authorization", StringComparison.OrdinalIgnoreCase))
                {
                    _fields.Add(name, value);
                }
            }

            if (authorization is not null)
            {
                _fields.Add("Authorization", authorization);
            }
        }

        public override Stream RequestBody { get; }

        public override HttpFields RequestHeaders => _fields;

        public override string Method => _inner.Method;

        public override HttpRequestTarget Target => _inner.Target;

        public override long? RequestContentLength => _inner.RequestContentLength;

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
