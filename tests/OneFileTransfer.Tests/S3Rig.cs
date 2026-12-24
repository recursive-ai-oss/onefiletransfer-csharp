using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Auditing;
using RecursiveAI.OneFileTransfer.Events;
using RecursiveAI.OneFileTransfer.Limits;
using RecursiveAI.OneFileTransfer.S3;
using RecursiveAI.OneFileTransfer.Sessions;
using RecursiveAI.OneFileTransfer.Stores;
using RecursiveAI.OneFileTransfer.Users;

namespace OneFileTransfer.Tests;

internal sealed record S3Reply(int Status, Dictionary<string, string> Headers, byte[] Body)
{
    public string Text => Encoding.UTF8.GetString(Body);

    public string? Code => Text.Contains("<Code>", StringComparison.Ordinal) ? Text.Split("<Code>")[1].Split('<')[0] : null;
}

/// <summary>An S3 server on loopback over a memory store, and a client that signs requests and writes them byte for byte.</summary>
internal sealed class S3Rig : IAsyncDisposable
{
    public static readonly (string Name, Permissions Permissions)[] Users =
    [
        ("alice", Permissions.All), ("bob", Permissions.All), ("reader", Permissions.ReadOnly),
        ("nodelete", Permissions.All & ~Permissions.Delete), ("nolist", Permissions.All & ~Permissions.List),
        ("dropbox", Permissions.All & ~Permissions.Overwrite),
    ];

    public S3Rig(TransferLimits? limits = null, TimeProvider? time = null, string? baseHostName = null, Func<string, Storage>? storage = null,
        Func<StaticUserProvider, IUserAuthenticator>? authenticator = null)
    {
        Storage shared = Storage.Custom(Store);
        var provider = new StaticUserProvider(
        [
            .. Users.Select(u => new StaticUser(u.Name, storage?.Invoke(u.Name) ?? shared)
            {
                Permissions = u.Permissions,
                AccessKeys = [new AccessKeyConfiguration { AccessKeyId = "TEST-" + u.Name, SecretAccessKey = Secret(u.Name) }],
            }),
            new StaticUser("example", Storage.Custom(Store, "example"))
            {
                AccessKeys = [new AccessKeyConfiguration { AccessKeyId = "AKIAIOSFODNN7EXAMPLE", SecretAccessKey = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY" }],
            },
        ]);
        Time = time ?? TimeProvider.System;
        Host = new TransferHost(new TransferHostSettings
        {
            Authenticator = authenticator?.Invoke(provider) ?? provider,
            Limits = limits ?? new TransferLimits { MaxLoginFailuresPerAddress = 1000, MaxLoginFailuresPerUser = 1000 },
            Events = new TransferEvents
            {
                OnUpload = (e, _) => { lock (Uploads) { Uploads.Add(e.User.Name + e.Path.Value); } return default; },
                PreCommit = (e, _) => new(!e.Path.Value.Contains("reject", StringComparison.Ordinal)),
                OnDownload = (e, _) => { lock (Downloads) { Downloads.Add(e); } return default; },
            },
            Audit = e => { lock (Audit) { Audit.Add(e); } },
        });
        Server = S3Server.Start(new S3ServerSettings
        {
            Host = Host,
            EndPoint = new IPEndPoint(IPAddress.Loopback, 0),
            BaseHostName = baseHostName,
            TimeProvider = Time,
            OnError = e => { lock (Errors) { Errors.Add(e); } },
        });
    }

    public MemoryFileStore Store { get; } = new();

    public TimeProvider Time { get; }

    public TransferHost Host { get; }

    public S3Server Server { get; }

    public List<string> Uploads { get; } = [];

    public List<DownloadEvent> Downloads { get; } = [];

    public AuditLog Audit { get; } = new();

    public List<Exception> Errors { get; } = [];

    public string Authority => "127.0.0.1:" + Server.LocalEndPoint.Port.ToString(CultureInfo.InvariantCulture);

    public static string Secret(string user) => "test-secret-of-" + user;

    public ValueTask DisposeAsync() => Server.DisposeAsync();

    /// <summary>Makes each user's bucket called <c>bkt</c>.</summary>
    public async Task<S3Rig> WithBucketsAsync()
    {
        foreach ((string name, _) in Users)
        {
            await Store.CreateDirectoryAsync(VirtualPath.Parse(name));
            await Store.CreateDirectoryAsync(VirtualPath.Parse(name + "/bkt"));
        }

        return this;
    }

    public async Task<bool> ExistsAsync(string path) => await Store.StatAsync(VirtualPath.Parse(path)) is not null;

    /// <summary>The request a user's client would sign: the header block and the signature, for the caller to attach a body to.</summary>
    public (string Head, SignedAs Signed) Sign(
        string user,
        string method,
        string target,
        IEnumerable<(string, string)>? headers = null,
        string? payloadHash = null,
        DateTimeOffset? at = null,
        string? secret = null,
        string? host = null)
    {
        int question = target.IndexOf('?', StringComparison.Ordinal);
        string path = question < 0 ? target : target[..question];
        List<KeyValuePair<string, string>> query = [];
        if (question >= 0)
        {
            foreach (string pair in target[(question + 1)..].Split('&'))
            {
                string[] parts = pair.Split('=', 2);
                query.Add(new(Uri.UnescapeDataString(parts[0]), parts.Length > 1 ? Uri.UnescapeDataString(parts[1]) : ""));
            }
        }

        var scope = new CredentialScope(at ?? Time.GetUtcNow(), "us-east-1");
        payloadHash ??= CanonicalRequest.UnsignedPayload;
        List<KeyValuePair<string, string>> all =
        [
            new("host", host ?? Authority), new("x-amz-content-sha256", payloadHash), new("x-amz-date", scope.AmzDate),
            .. (headers ?? []).Select(h => new KeyValuePair<string, string>(h.Item1, h.Item2)),
        ];
        var canonical = new CanonicalRequest(method, Uri.UnescapeDataString(path), query, all, payloadHash);
        var credentials = new AwsCredentials("TEST-" + user, secret ?? Secret(user));
        var head = new StringBuilder($"{method} {target} HTTP/1.1\r\n");
        foreach ((string name, string value) in all)
        {
            head.Append(name).Append(": ").Append(value).Append("\r\n");
        }

        head.Append("Authorization: ").Append(AwsSignatureV4.AuthorizationHeader(credentials, scope, canonical)).Append("\r\n");
        return (head.ToString(), new SignedAs(scope, AwsSignatureV4.Signature(credentials.SecretAccessKey, scope, canonical), credentials.SecretAccessKey));
    }

    public Task<S3Reply> SendAsync(string user, string method, string target, byte[]? body = null, params (string, string)[] headers) =>
        RawAsync(Sign(user, method, target, headers).Head, body ?? [], method == "PUT" || method == "POST" || body is not null);

    public Task<S3Reply> SendAsync(string user, string method, string target, string body, params (string, string)[] headers) =>
        SendAsync(user, method, target, Encoding.UTF8.GetBytes(body), headers);

    /// <summary>Writes a request head and body as given and reads the whole reply.</summary>
    public async Task<S3Reply> RawAsync(string head, byte[] body, bool declareLength = true, bool closeEarly = false)
    {
        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, Server.LocalEndPoint.Port);
        NetworkStream stream = client.GetStream();
        if (declareLength && !head.Contains("\r\nContent-Length:", StringComparison.OrdinalIgnoreCase))
        {
            head += $"Content-Length: {body.Length}\r\n";
        }

        await stream.WriteAsync(Encoding.UTF8.GetBytes(head + "Connection: close\r\n\r\n"));
        try
        {
            await stream.WriteAsync(body);
            if (closeEarly)
            {
                client.Client.Shutdown(SocketShutdown.Send);
            }
        }
        catch (IOException)
        {
            // Refused before the body was wanted.
        }

        var reply = new MemoryStream();
        try
        {
            await stream.CopyToAsync(reply);
        }
        catch (IOException)
        {
        }

        byte[] bytes = reply.ToArray();
        int end = bytes.AsSpan().IndexOf("\r\n\r\n"u8);
        Assert.True(end > 0, "no reply");
        string[] lines = Encoding.Latin1.GetString(bytes, 0, end).Split("\r\n");
        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (string line in lines.Skip(1))
        {
            int colon = line.IndexOf(':', StringComparison.Ordinal);
            headers[line[..colon]] = line[(colon + 1)..].Trim();
        }

        return new S3Reply(int.Parse(lines[0].Split(' ')[1], CultureInfo.InvariantCulture), headers, bytes[(end + 4)..]);
    }

    internal sealed record SignedAs(CredentialScope Scope, string Signature, string Secret)
    {
        private string Sign(string text) =>
            Convert.ToHexStringLower(HMACSHA256.HashData(AwsSignatureV4.SigningKey(Secret, Scope), Encoding.UTF8.GetBytes(text)));

        /// <summary>Signed chunks, the empty one included, and each one's signature.</summary>
        public List<byte[]> Chunks(params byte[][] data)
        {
            List<byte[]> framed = [];
            string previous = Signature;
            foreach (byte[] chunk in data.Append([]))
            {
                previous = Sign($"AWS4-HMAC-SHA256-PAYLOAD\n{Scope.AmzDate}\n{Scope}\n{previous}\n{CanonicalRequest.EmptyPayloadHash}\n"
                    + Convert.ToHexStringLower(SHA256.HashData(chunk)));
                byte[] line = Encoding.ASCII.GetBytes($"{chunk.Length:x};chunk-signature={previous}\r\n");
                framed.Add(chunk.Length == 0 ? line : [.. line, .. chunk, .. "\r\n"u8]);
            }

            Last = previous;
            return framed;
        }

        public string Last { get; private set; } = "";

        public string TrailerSignature(string name, string value) => Sign(
            $"AWS4-HMAC-SHA256-TRAILER\n{Scope.AmzDate}\n{Scope}\n{Last}\n"
            + Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes($"{name}:{value}\n"))));
    }
}
