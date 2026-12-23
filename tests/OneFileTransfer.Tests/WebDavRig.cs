using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Xml.Linq;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Auditing;
using RecursiveAI.OneFileTransfer.Events;
using RecursiveAI.OneFileTransfer.Limits;
using RecursiveAI.OneFileTransfer.Sessions;
using RecursiveAI.OneFileTransfer.Stores;
using RecursiveAI.OneFileTransfer.Users;
using RecursiveAI.OneFileTransfer.WebDav;

namespace OneFileTransfer.Tests;

/// <summary>
/// A server over one memory store. alice and bob share the directory <c>shared</c>; the others are alice's files with less
/// permission.
/// </summary>
internal sealed class WebDavRig : IAsyncDisposable
{
    public static readonly XNamespace D = "DAV:";
    public const string Password = "test-password-not-a-secret";

    private readonly HttpClient _client = new(new SocketsHttpHandler { UseProxy = false });

    public WebDavRig(
        Func<PreCommitEvent, ValueTask<bool>>? preCommit = null,
        Func<WebDavServerSettings, WebDavServerSettings>? configure = null,
        IFileStore? store = null,
        long? quota = null,
        TransferLimits? limits = null,
        IReadOnlyList<string>? temporaryUploadSuffixes = null)
    {
        Store = store ?? new MemoryFileStore();
        Storage shared = Storage.Custom(Store, "shared");
        var hostSettings = new TransferHostSettings
        {
            Authenticator = CallbackAuthenticator.Passwords((name, password) =>
            {
                if (!SecretComparer.FixedTimeEquals(password, Password))
                {
                    return null;
                }

                return new User(name, shared)
                {
                    QuotaBytes = quota,
                    Permissions = name switch
                    {
                        "reader" => Permissions.ReadOnly,
                        "keeper" => Permissions.All & ~Permissions.Delete,
                        "blind" => Permissions.All & ~Permissions.List,
                        "writer" => Permissions.All & ~(Permissions.Read | Permissions.List),
                        "dropbox" => Permissions.All & ~Permissions.Overwrite,
                        _ => Permissions.All,
                    },
                };
            }),
            Limits = limits ?? new TransferLimits(),
            Audit = e =>
            {
                lock (Audit)
                {
                    Audit.Add(e);
                }
            },
            Events = new TransferEvents
            {
                PreCommit = preCommit is null ? null : (e, _) => preCommit(e),
                OnUpload = (e, _) =>
                {
                    lock (Uploads)
                    {
                        Uploads.Add(e.Path.Value);
                    }

                    return default;
                },
            },
        };
        var host = new TransferHost(temporaryUploadSuffixes is null ? hostSettings : hostSettings with { TemporaryUploadSuffixes = temporaryUploadSuffixes });
        var settings = new WebDavServerSettings
        {
            Host = host,
            EndPoint = new IPEndPoint(IPAddress.Loopback, 0),
            AllowBasicOverPlaintext = true,
            TimeProvider = Time,
            OnError = Errors.Add,
        };
        Server = WebDavServer.Start(configure?.Invoke(settings) ?? settings);
    }

    public IFileStore Store { get; }

    public WebDavServer Server { get; }

    public ManualTime Time { get; } = new();

    public AuditLog Audit { get; } = new();

    public List<string> Uploads { get; } = [];

    public List<Exception> Errors { get; } = [];

    public string Url(string path) => $"http://127.0.0.1:{Server.LocalEndPoint.Port}{path}";

    public static string Basic(string user) => Convert.ToBase64String(Encoding.UTF8.GetBytes(user + ":" + Password));

    /// <summary>Sends one request as a user. Headers are name, value pairs; a body is text or bytes.</summary>
    public async Task<Reply> Send(
        string method, string path, object? body = null, string user = "alice", bool chunked = false, params (string, string)[] headers)
    {
        using var request = new HttpRequestMessage(new HttpMethod(method), Url(path));
        request.Headers.Authorization = new AuthenticationHeaderValue("Basic", Basic(user));
        if (body is not null)
        {
            request.Content = new ByteArrayContent(body as byte[] ?? Encoding.UTF8.GetBytes((string)body));
            if (chunked)
            {
                request.Headers.TransferEncodingChunked = true;
            }
        }

        foreach ((string name, string value) in headers)
        {
            if (!request.Headers.TryAddWithoutValidation(name, value))
            {
                request.Content!.Headers.TryAddWithoutValidation(name, value);
            }
        }

        using HttpResponseMessage response = await _client.SendAsync(request);
        var fields = response.Headers.Concat(response.Content.Headers)
            .ToDictionary(h => h.Key, h => string.Join(", ", h.Value), StringComparer.OrdinalIgnoreCase);
        return new Reply((int)response.StatusCode, await response.Content.ReadAsStringAsync(), fields);
    }

    public async Task<int> Status(string method, string path, object? body = null, string user = "alice", params (string, string)[] headers) =>
        (await Send(method, path, body, user, false, headers)).Status;

    public async Task<string> Lock(
        string path, string user = "alice", string scope = "exclusive", string depth = "infinity", string timeout = "Second-600")
    {
        Reply reply = await Send("LOCK", path, LockInfo(scope), user, false, ("Depth", depth), ("Timeout", timeout));
        Assert.True(reply.Status is 200 or 201, $"LOCK {path}: {reply.Status} {reply.Body}");
        return reply.Headers["Lock-Token"];
    }

    public static string LockInfo(string scope = "exclusive") =>
        $"<?xml version=\"1.0\" encoding=\"utf-8\"?><D:lockinfo xmlns:D=\"DAV:\"><D:lockscope><D:{scope}/></D:lockscope><D:locktype><D:write/></D:locktype><D:owner><D:href>test owner</D:href></D:owner></D:lockinfo>";

    /// <summary>The hrefs of a multistatus, in order.</summary>
    public static List<string> Hrefs(Reply reply) =>
        [.. XDocument.Parse(reply.Body).Root!.Elements(D + "response").Select(r => r.Element(D + "href")!.Value)];

    public async Task<string> Read(string path) => (await Send("GET", path)).Body;

    /// <summary>Every name in the shared directory, to show nothing is left over.</summary>
    public async Task<List<string>> Files()
    {
        if (await Store.StatAsync(VirtualPath.Parse("shared")) is null)
        {
            return [];
        }

        ListPage page = await Store.ListAsync(VirtualPath.Parse("shared"), new ListRequest { Recursive = true });
        return [.. page.Entries.Select(e => e.Path.Value["/shared/".Length..]).Order(StringComparer.Ordinal)];
    }

    public async Task<bool> IsLocked(string path) =>
        (await Send("PROPFIND", path, headers: ("Depth", "0"))).Body.Contains("activelock", StringComparison.Ordinal);

    public async ValueTask DisposeAsync()
    {
        _client.Dispose();
        await Server.DisposeAsync();
    }

    internal sealed record Reply(int Status, string Body, Dictionary<string, string> Headers);
}
