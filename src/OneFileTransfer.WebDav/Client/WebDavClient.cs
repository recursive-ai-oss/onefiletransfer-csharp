using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Xml.Linq;
using RecursiveAI.OneFileTransfer.Tls;
using RecursiveAI.OneFileTransfer.Clients;
using RecursiveAI.OneFileTransfer.WebDav.Client;

namespace RecursiveAI.OneFileTransfer.WebDav;

/// <summary>
/// A WebDAV client (RFC 4918) for one collection and everything below it. Remote paths are strings of names separated by
/// slashes, unescaped, taken from that collection whether or not they start with a slash.
/// </summary>
/// <remarks>
/// <para>
/// Calls may run concurrently. A failed call does not end the client: there is no session to lose.
/// </para>
/// <para>
/// Failures are <see cref="FileTransferException"/> types carrying the HTTP status where there is one. A locked resource (423)
/// is a <see cref="PathConflictException"/> with <see cref="FileTransferException.ReplyCode"/> 423; a lost or silent
/// connection is a <see cref="TransferProtocolException"/>. A path holding a control character or a <c>.</c> or <c>..</c>
/// name is refused with <see cref="PermissionDeniedException"/> before anything is sent.
/// </para>
/// </remarks>
public sealed partial class WebDavClient : IAsyncDisposable
{
    private const string Properties =
        "<?xml version=\"1.0\" encoding=\"utf-8\"?><D:propfind xmlns:D=\"DAV:\"><D:prop><D:resourcetype/><D:getcontentlength/>"
        + "<D:getlastmodified/></D:prop></D:propfind>";

    private const string QuotaProperties =
        "<?xml version=\"1.0\" encoding=\"utf-8\"?><D:propfind xmlns:D=\"DAV:\"><D:prop><D:quota-available-bytes/>"
        + "<D:quota-used-bytes/></D:prop></D:propfind>";

    private readonly WebDavClientSettings _settings;
    private readonly HttpClient _http;
    private readonly string _base;
    private readonly IReadOnlyList<string> _baseNames;
    private readonly AuthenticationHeaderValue? _authorization;
    private volatile bool _disposed;

    private WebDavClient(WebDavClientSettings settings)
    {
        _settings = settings;
        Uri url = settings.Url;
        _base = url.GetLeftPart(UriPartial.Path).TrimEnd('/');
        _baseNames = DavReplies.Segments(url.AbsolutePath);
        if (settings.UserName.Length > 0)
        {
            _authorization = new AuthenticationHeaderValue(
                "Basic",
                Convert.ToBase64String(Encoding.UTF8.GetBytes($"{settings.UserName}:{settings.Password}")));
        }

        _http = new HttpClient(settings.HttpHandler ?? CreateHandler(settings), settings.HttpHandler is null)
        {
            Timeout = System.Threading.Timeout.InfiniteTimeSpan,
        };
    }

    /// <summary>False once the client is disposed. HTTP keeps no session, so a failed call changes nothing.</summary>
    public bool IsConnected => !_disposed;

    /// <summary>Connects to a collection over TLS, checking the server's certificate, and logs in.</summary>
    /// <exception cref="ArgumentException">The URL is unusable, or is <c>http</c> and there is a user name.</exception>
    /// <exception cref="AuthenticationFailedException">The certificate was not accepted, or the login was refused.</exception>
    /// <exception cref="TransferProtocolException">The server cannot be reached or does not speak WebDAV there.</exception>
    /// <exception cref="PathNotFoundException">There is no collection at the URL.</exception>
    public static Task<WebDavClient> ConnectAsync(string url, string userName, string password, CancellationToken cancellationToken = default) =>
        ConnectAsync(new WebDavClientSettings { Url = new Uri(url), UserName = userName, Password = password }, cancellationToken);

    /// <summary>Checks that the URL names a collection the user may see.</summary>
    /// <exception cref="ArgumentException">The settings are unusable, or would send a password without TLS.</exception>
    /// <exception cref="AuthenticationFailedException">The certificate was not accepted, or the login was refused.</exception>
    /// <exception cref="TransferProtocolException">The server cannot be reached or does not speak WebDAV there.</exception>
    /// <exception cref="PathNotFoundException">There is no collection at the URL.</exception>
    public static async Task<WebDavClient> ConnectAsync(WebDavClientSettings settings, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(settings);
        Uri url = settings.Url ?? throw new ArgumentException("A URL is required.", nameof(settings));
        if (!url.IsAbsoluteUri || (url.Scheme != Uri.UriSchemeHttps && url.Scheme != Uri.UriSchemeHttp)
            || url.UserInfo.Length > 0 || url.Query.Length > 0 || url.Fragment.Length > 0)
        {
            throw new ArgumentException("The URL must be http or https, without user name, query or fragment.", nameof(settings));
        }

        if (url.Scheme == Uri.UriSchemeHttp && settings.UserName.Length > 0 && !settings.AllowBasicOverPlaintext)
        {
            throw new ArgumentException("Without TLS, set AllowBasicOverPlaintext to send the password in the clear.", nameof(settings));
        }

        if (settings.UserName.Contains(':', StringComparison.Ordinal))
        {
            throw new ArgumentException("Basic authentication cannot carry a user name with a colon.", nameof(settings));
        }

        ArgumentOutOfRangeException.ThrowIfLessThan(settings.MaxConnections, 1, nameof(settings));
        ArgumentOutOfRangeException.ThrowIfLessThan(settings.MaxListingEntries, 0, nameof(settings));
        ArgumentOutOfRangeException.ThrowIfLessThan(settings.MaxListingBytes, 1, nameof(settings));
        ArgumentOutOfRangeException.ThrowIfLessThan(settings.MaxDirectoryDepth, 0, nameof(settings));
        var client = new WebDavClient(settings);
        try
        {
            RemoteEntry top = await client.GetEntryAsync("", cancellationToken).ConfigureAwait(false)
                ?? throw new PathNotFoundException("There is no collection at the URL.");
            return top.IsDirectory ? client : throw new PathConflictException("The URL names a file, not a collection.");
        }
        catch
        {
            await client.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    /// <summary>The entries of a collection, the client's own by default, in the server's order.</summary>
    /// <exception cref="PathNotFoundException">There is no such directory.</exception>
    /// <exception cref="PermissionDeniedException">The server listed something that is not a single name directly inside the directory.</exception>
    /// <exception cref="LimitExceededException">The listing is larger than the settings allow.</exception>
    /// <exception cref="TransferProtocolException">The listing is malformed, or lists a name twice.</exception>
    public async Task<IReadOnlyList<RemoteEntry>> ListAsync(string directory = "", CancellationToken cancellationToken = default)
    {
        string[] names = Names(directory);
        List<DavResource> resources = await PropFindAsync(names, collection: true, depth: "1", Properties, cancellationToken).ConfigureAwait(false)
            ?? throw new PathNotFoundException("The server has no such directory.") { ReplyCode = 404 };
        List<RemoteEntry> entries = [];
        HashSet<string> seen = new(StringComparer.Ordinal);
        bool self = false;
        foreach (DavResource resource in resources)
        {
            IReadOnlyList<string> found = resource.Segments;
            int deeper = found.Count - _baseNames.Count - names.Length;
            if (deeper is not (0 or 1) || !Below(found, names))
            {
                throw new PermissionDeniedException("The server listed something outside the directory that was asked for.");
            }

            if (resource.Status is >= 300)
            {
                throw Error(resource.Status.Value, "PROPFIND");
            }

            if (deeper == 0)
            {
                if (self)
                {
                    throw new TransferProtocolException("The server listed a resource twice.");
                }

                self = true;
                if (resource.Kind != RemoteEntryKind.Directory)
                {
                    throw new PathNotFoundException("That is a file, not a directory.");
                }

                continue;
            }

            string name = found[^1];
            if (!seen.Add(name))
            {
                throw new TransferProtocolException("The server listed a name twice.");
            }

            if (entries.Count >= _settings.MaxListingEntries)
            {
                throw new LimitExceededException("The listing has too many entries.");
            }

            entries.Add(new RemoteEntry(name, ClientPaths.Join(directory, name), resource.Kind, resource.Length, resource.Modified));
        }

        return self ? entries : throw new TransferProtocolException("The server's listing does not describe the directory.");
    }

    /// <summary>One file or directory, or null if the server shows none at the path.</summary>
    public async Task<RemoteEntry?> GetEntryAsync(string path, CancellationToken cancellationToken = default)
    {
        string[] names = Names(path);
        DavResource? resource = await OneAsync(names, Properties, cancellationToken).ConfigureAwait(false);
        return resource is null
            ? null
            : new RemoteEntry(names.Length == 0 ? "" : names[^1], path, resource.Kind, resource.Length, resource.Modified);
    }

    /// <summary>The room at a path, from the quota properties of RFC 4331.</summary>
    /// <exception cref="OperationNotSupportedException">The server does not report it.</exception>
    public async Task<WebDavSpace> GetSpaceAsync(string path = "", CancellationToken cancellationToken = default)
    {
        DavResource resource = await OneAsync(Names(path), QuotaProperties, cancellationToken).ConfigureAwait(false)
            ?? throw new PathNotFoundException { ReplyCode = 404 };
        if (resource.QuotaAvailable is not { } free)
        {
            throw new OperationNotSupportedException("The server does not report free space.");
        }

        long? total = resource.QuotaUsed is { } used ? used > long.MaxValue - free ? long.MaxValue : used + free : null;
        return new WebDavSpace(total, free);
    }

    /// <summary>
    /// Creates a directory. Its parent must exist. The path is looked at first, because some servers report success for a
    /// directory that is already there.
    /// </summary>
    /// <exception cref="PathConflictException">Something is already there.</exception>
    /// <exception cref="PathNotFoundException">The parent is missing.</exception>
    public async Task CreateDirectoryAsync(string path, CancellationToken cancellationToken = default)
    {
        string[] names = Below(path);
        if (await OneAsync(names, Properties, cancellationToken).ConfigureAwait(false) is not null)
        {
            throw new PathConflictException("Something is already there.");
        }

        using HttpResponseMessage response = await SendAsync(
            "MKCOL", UrlOf(names, collection: true), r => AddLockTokens(r, names), null, cancellationToken).ConfigureAwait(false);
        Expect(response, "MKCOL", HttpStatusCode.Created, HttpStatusCode.OK);
    }

    /// <summary>Deletes a file.</summary>
    /// <exception cref="PathNotFoundException">There is no such file.</exception>
    /// <exception cref="PathConflictException">It is a directory.</exception>
    public async Task DeleteFileAsync(string path, CancellationToken cancellationToken = default)
    {
        string[] names = Below(path);

        // DELETE takes a whole tree with it (RFC 4918 section 9.6.1), so what is there is looked at first.
        DavResource resource = await OneAsync(names, Properties, cancellationToken).ConfigureAwait(false)
            ?? throw new PathNotFoundException { ReplyCode = 404 };
        if (resource.Kind == RemoteEntryKind.Directory)
        {
            throw new PathConflictException("That is a directory.");
        }

        await DeleteAsync(names, collection: false, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Deletes an empty directory. WebDAV would delete everything below it, so it is listed first; something added between the
    /// two requests is deleted with it, unless the directory is locked.
    /// </summary>
    /// <exception cref="PathNotFoundException">There is no such directory.</exception>
    /// <exception cref="PathConflictException">It is not empty.</exception>
    public async Task DeleteDirectoryAsync(string path, CancellationToken cancellationToken = default)
    {
        string[] names = Below(path);
        if ((await ListAsync(path, cancellationToken).ConfigureAwait(false)).Count > 0)
        {
            throw new PathConflictException("The directory is not empty.");
        }

        await DeleteAsync(names, collection: true, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Renames or moves a file or directory with <c>MOVE</c>. An existing target is not replaced.</summary>
    /// <exception cref="PathConflictException">Something is already at the new path.</exception>
    public Task RenameAsync(string path, string newPath, CancellationToken cancellationToken = default) =>
        RenameAsync(path, newPath, overwrite: false, cancellationToken);

    /// <summary>Renames or moves a file or directory with <c>MOVE</c>.</summary>
    /// <param name="path">What to rename.</param>
    /// <param name="newPath">The new path.</param>
    /// <param name="overwrite">Replace a file at the new path. A directory there is never replaced.</param>
    /// <param name="cancellationToken">Cancels.</param>
    /// <exception cref="PathConflictException">Something is at the new path and was not to be replaced.</exception>
    public Task RenameAsync(string path, string newPath, bool overwrite, CancellationToken cancellationToken = default) =>
        TransferOnServerAsync("MOVE", path, newPath, overwrite, cancellationToken);

    /// <summary>Copies a file or a directory with all it holds on the server, with <c>COPY</c>. An existing target is not replaced.</summary>
    /// <exception cref="PathConflictException">Something is already at the new path.</exception>
    public Task CopyAsync(string path, string newPath, CancellationToken cancellationToken = default) =>
        CopyAsync(path, newPath, overwrite: false, cancellationToken);

    /// <summary>Copies on the server. See <see cref="RenameAsync(string, string, bool, CancellationToken)"/> for the parameters.</summary>
    public Task CopyAsync(string path, string newPath, bool overwrite, CancellationToken cancellationToken = default) =>
        TransferOnServerAsync("COPY", path, newPath, overwrite, cancellationToken);

    /// <summary>Closes the client's connections. Locks still held are left for the server to expire.</summary>
    public ValueTask DisposeAsync()
    {
        _disposed = true;
        _http.Dispose();
        return default;
    }

    private static SocketsHttpHandler CreateHandler(WebDavClientSettings settings)
    {
        var tls = new SslClientAuthenticationOptions
        {
            EnabledSslProtocols = settings.TlsProtocols,
            ClientCertificates = TlsCertificates.ForClient(settings.ClientCertificates),
            CertificateRevocationCheckMode = settings.CertificateRevocationCheck, // A custom chain policy carries its own.
        };
        if (settings.TrustedRoots is { } roots)
        {
            var policy = new X509ChainPolicy
            {
                TrustMode = X509ChainTrustMode.CustomRootTrust,
                RevocationMode = settings.CertificateRevocationCheck,
            };
            policy.CustomTrustStore.AddRange(roots);
            tls.CertificateChainPolicy = policy;
        }

        // The handler checks the certificate against the host of each request, so another expected name is checked here.
        bool acceptAny = settings.AcceptAnyCertificate;
        if (acceptAny || settings.CertificateHostName is not null)
        {
            string? expected = settings.CertificateHostName;
            tls.RemoteCertificateValidationCallback = (_, certificate, _, errors) =>
                acceptAny || ((errors & ~SslPolicyErrors.RemoteCertificateNameMismatch) == SslPolicyErrors.None
                    && certificate is X509Certificate2 offered && offered.MatchesHostname(expected!));
        }

        return new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            AutomaticDecompression = DecompressionMethods.None,
            UseCookies = false,
            UseProxy = settings.Proxy is not null,
            Proxy = settings.Proxy,
            ConnectTimeout = settings.ConnectTimeout,
            SslOptions = tls,
        };
    }

    // The names of a path. None may mean another place than it says once it is part of a URL.
    private static string[] Names(string path)
    {
        ArgumentNullException.ThrowIfNull(path);
        if (path.Any(char.IsControl))
        {
            throw new PermissionDeniedException("The path holds a control character.");
        }

        string[] names = path.Split('/', StringSplitOptions.RemoveEmptyEntries);
        return names.Any(n => n is "." or "..")
            ? throw new PermissionDeniedException("The path holds a relative name.")
            : names;
    }

    // As above, for an operation the client's own collection is not the object of.
    private static string[] Below(string path)
    {
        string[] names = Names(path);
        return names.Length > 0 ? names : throw new PermissionDeniedException("A name is required.");
    }

    private Uri UrlOf(string[] names, bool collection)
    {
        var url = new StringBuilder(_base);
        foreach (string name in names)
        {
            url.Append('/').Append(Uri.EscapeDataString(name));
        }

        if (collection || names.Length == 0)
        {
            url.Append('/');
        }

        return new Uri(url.ToString());
    }

    // Whether what the server named lies at or below the given path of this client's collection.
    private bool Below(IReadOnlyList<string> found, string[] names)
    {
        if (found.Count < _baseNames.Count + names.Length)
        {
            return false;
        }

        for (int i = 0; i < _baseNames.Count + names.Length; i++)
        {
            if (!string.Equals(found[i], i < _baseNames.Count ? _baseNames[i] : names[i - _baseNames.Count], StringComparison.Ordinal))
            {
                return false;
            }
        }

        return true;
    }

    private async Task<DavResource?> OneAsync(string[] names, string body, CancellationToken cancellationToken)
    {
        List<DavResource>? resources = await PropFindAsync(names, collection: false, depth: "0", body, cancellationToken).ConfigureAwait(false);
        if (resources is null)
        {
            return null;
        }

        if (resources.Count != 1 || resources[0].Segments.Count != _baseNames.Count + names.Length || !Below(resources[0].Segments, names))
        {
            throw new PermissionDeniedException("The server answered about something other than what was asked.");
        }

        return resources[0].Status switch
        {
            404 => null,
            >= 300 => throw Error(resources[0].Status!.Value, "PROPFIND"),
            _ => resources[0],
        };
    }

    // Null when there is nothing at the path.
    private async Task<List<DavResource>?> PropFindAsync(string[] names, bool collection, string depth, string body, CancellationToken cancellationToken)
    {
        using HttpResponseMessage response = await SendAsync(
            "PROPFIND",
            UrlOf(names, collection),
            r => r.Headers.Add("Depth", depth),
            () => Xml(body),
            cancellationToken).ConfigureAwait(false);
        if (response.StatusCode == HttpStatusCode.NotFound)
        {
            return null;
        }

        Expect(response, "PROPFIND", HttpStatusCode.MultiStatus);
        XElement root = await ReadXmlAsync(response, cancellationToken).ConfigureAwait(false);
        return DavReplies.Multistatus(root, _settings.Url, _settings.MaxListingEntries);
    }

    private static ByteArrayContent Xml(string body)
    {
        var content = new ByteArrayContent(Encoding.UTF8.GetBytes(body));
        content.Headers.ContentType = new MediaTypeHeaderValue("application/xml") { CharSet = "utf-8" };
        return content;
    }

    private async Task DeleteAsync(string[] names, bool collection, CancellationToken cancellationToken)
    {
        using HttpResponseMessage response = await SendAsync(
            "DELETE", UrlOf(names, collection), r => AddLockTokens(r, names), null, cancellationToken).ConfigureAwait(false);
        await ExpectWholeAsync(response, "DELETE", cancellationToken).ConfigureAwait(false);
        ForgetLocks(names);
    }

    private async Task TransferOnServerAsync(string method, string path, string newPath, bool overwrite, CancellationToken cancellationToken)
    {
        string[] from = Below(path);
        string[] to = Below(newPath);

        // Overwrite would replace a whole directory tree (RFC 4918 section 9.8.4).
        if (overwrite && await OneAsync(to, Properties, cancellationToken).ConfigureAwait(false) is { Kind: RemoteEntryKind.Directory })
        {
            throw new PathConflictException("A directory is at the new path.");
        }

        using HttpResponseMessage response = await SendAsync(
            method,
            UrlOf(from, collection: false),
            r =>
            {
                r.Headers.Add("Destination", UrlOf(to, collection: false).AbsoluteUri);
                r.Headers.Add("Overwrite", overwrite ? "T" : "F");
                if (method == "COPY")
                {
                    r.Headers.Add("Depth", "infinity");
                    AddLockTokens(r, to);
                }
                else
                {
                    r.Headers.Add("Depth", "infinity");
                    AddLockTokens(r, from, to);
                }
            },
            null,
            cancellationToken).ConfigureAwait(false);
        await ExpectWholeAsync(response, method, cancellationToken).ConfigureAwait(false);
        if (method == "MOVE")
        {
            // A lock does not move with the resource (RFC 4918 section 9.9).
            ForgetLocks(from);
        }
    }

    // Sends a request to this client's own collection, and follows nothing but a redirect to the same resource with or
    // without its trailing slash. Anything else would take the credentials and the data somewhere the caller did not name.
    private async Task<HttpResponseMessage> SendAsync(
        string method,
        Uri url,
        Action<HttpRequestMessage>? prepare,
        Func<HttpContent>? content,
        CancellationToken cancellationToken)
    {
        for (int attempt = 0; ; attempt++)
        {
            using var request = new HttpRequestMessage(new HttpMethod(method), url);
            request.Headers.Authorization = _authorization;
            prepare?.Invoke(request);
            request.Content = content?.Invoke();
            using var limit = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            limit.CancelAfter(_settings.ReplyTimeout);
            HttpResponseMessage response = await ExchangeAsync(request, limit.Token, cancellationToken).ConfigureAwait(false);
            if ((int)response.StatusCode is not (301 or 302 or 303 or 307 or 308))
            {
                return response;
            }

            Uri? location = response.Headers.Location;
            int status = (int)response.StatusCode;
            response.Dispose();
            if (attempt > 0 || status == 303 || location is null || SameResource(url, location) is not { } next)
            {
                throw new TransferProtocolException("The server redirected to another place, which is not followed.") { ReplyCode = status };
            }

            url = next;
        }
    }

    private static Uri? SameResource(Uri url, Uri location)
    {
        try
        {
            Uri next = location.IsAbsoluteUri ? location : new Uri(url, location);
            return DavReplies.SameOrigin(url, next) && next.Query.Length == 0 && next.UserInfo.Length == 0
                && string.Equals(url.AbsolutePath.TrimEnd('/'), next.AbsolutePath.TrimEnd('/'), StringComparison.Ordinal)
                    ? next
                    : null;
        }
        catch (UriFormatException)
        {
            // The header is the server's: it need not be anything a URI can be made of.
            return null;
        }
    }

    private async Task<HttpResponseMessage> ExchangeAsync(HttpRequestMessage request, CancellationToken limit, CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        HttpResponseMessage response;
        try
        {
            response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, limit).ConfigureAwait(false);
        }
        catch (Exception e)
        {
            throw Lost(e, cancellationToken);
        }

        // A handler of the caller's might have followed a redirect on its own.
        if (response.RequestMessage?.RequestUri is { } answered && answered != request.RequestUri)
        {
            response.Dispose();
            throw new TransferProtocolException("The request was redirected on the way.");
        }

        return response;
    }

    private static Exception Lost(Exception e, CancellationToken cancellationToken)
    {
        if (cancellationToken.IsCancellationRequested)
        {
            return new OperationCanceledException(cancellationToken);
        }

        for (Exception? inner = e; inner is not null; inner = inner.InnerException)
        {
            if (inner is AuthenticationException)
            {
                return new AuthenticationFailedException($"The TLS handshake failed or the server's certificate was not accepted. {inner.Message}", e);
            }
        }

        return e switch
        {
            OperationCanceledException => new TransferProtocolException("The server did not answer in time.", e),
            HttpRequestException or IOException => new TransferProtocolException("The connection to the server failed.", e),
            _ => e,
        };
    }

    // Reads the next part of a reply body, giving up when nothing moves.
    private async ValueTask<int> ReadBodyAsync(Stream body, Memory<byte> buffer, CancellationTokenSource stall, CancellationToken cancellationToken)
    {
        stall.CancelAfter(_settings.DataTimeout);
        try
        {
            return await body.ReadAsync(buffer, stall.Token).ConfigureAwait(false);
        }
        catch (Exception e)
        {
            throw Lost(e, cancellationToken);
        }
    }

    private async Task<XElement> ReadXmlAsync(HttpResponseMessage response, CancellationToken cancellationToken)
    {
        using var stall = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        Stream body = await response.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
        using var document = new MemoryStream();
        byte[] buffer = new byte[16 * 1024];
        int read;
        while ((read = await ReadBodyAsync(body, buffer, stall, cancellationToken).ConfigureAwait(false)) > 0)
        {
            if (document.Length + read > _settings.MaxListingBytes)
            {
                throw new LimitExceededException("The server's reply is too large.");
            }

            document.Write(buffer, 0, read);
        }

        return DavReplies.Parse(document);
    }

    private static void Expect(HttpResponseMessage response, string method, params ReadOnlySpan<HttpStatusCode> accepted)
    {
        if (!accepted.Contains(response.StatusCode))
        {
            throw Error((int)response.StatusCode, method, response.Headers.RetryAfter?.Delta);
        }
    }

    // For methods that act on a tree: 207 reports the members that failed (RFC 4918 section 9.6.2).
    private async Task ExpectWholeAsync(HttpResponseMessage response, string method, CancellationToken cancellationToken)
    {
        if (response.StatusCode == HttpStatusCode.MultiStatus)
        {
            XElement root = await ReadXmlAsync(response, cancellationToken).ConfigureAwait(false);
            int? failed = root.Descendants(DavReplies.D + "status").Select(DavReplies.StatusOf).FirstOrDefault(s => s >= 300);
            throw failed is { } status ? Error(status, method) : new TransferProtocolException($"The server did part of {method}.");
        }

        Expect(response, method, HttpStatusCode.OK, HttpStatusCode.Created, HttpStatusCode.NoContent);
    }

    private static FileTransferException Error(int status, string method, TimeSpan? retryAfter = null)
    {
        string message = $"The server answered {status} to {method}.";
        return status switch
        {
            401 or 407 => new AuthenticationFailedException(message) { ReplyCode = status, RetryAfter = retryAfter },
            403 => new PermissionDeniedException(message) { ReplyCode = status },
            404 or 410 => new PathNotFoundException(message) { ReplyCode = status },
            405 when method is "MKCOL" or "PUT" => new PathConflictException(message) { ReplyCode = status },
            405 or 501 => new OperationNotSupportedException(message) { ReplyCode = status },

            // RFC 4918 sections 9.3.1, 9.7.1 and 9.8.5: a parent collection is missing.
            409 when method is "MKCOL" or "PUT" or "COPY" or "MOVE" or "LOCK" => new PathNotFoundException(message) { ReplyCode = status },
            409 => new PathConflictException(message) { ReplyCode = status },
            412 => new PathConflictException(message + " A condition did not hold: the target exists, or a lock is gone.") { ReplyCode = status },
            423 => new PathConflictException(message + " The resource is locked.") { ReplyCode = status },
            413 or 429 => new LimitExceededException(message) { ReplyCode = status },
            507 => new QuotaExceededException(message) { ReplyCode = status },
            >= 500 => new RemoteStorageException(message) { ReplyCode = status },
            _ => new TransferProtocolException(message) { ReplyCode = status },
        };
    }
}
