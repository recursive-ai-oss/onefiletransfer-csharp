using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Http;
using RecursiveAI.OneFileTransfer.Limits;
using RecursiveAI.OneFileTransfer.Sessions;
using RecursiveAI.OneFileTransfer.Users;

namespace OneFileTransfer.Tests;

public sealed class HttpBasicTests : IDisposable
{
    private readonly string _file = Path.Combine(Path.GetTempPath(), "basic-" + Guid.NewGuid().ToString("N"));
    private readonly Clock _clock = new();

    public void Dispose() => File.Delete(_file);

    [Fact]
    public async Task ManyRequestsOnOneLoginCostOneHash()
    {
        await using var site = new Site(this);
        Assert.Equal(HttpStatusCode.OK, await site.GetAsync("alice", "first"));
        long one = site.Work;
        Assert.True(one >= 600_000);
        site.Basic.ForgetCredentials();

        // All at once, so that none of them finds an answer remembered.
        HttpStatusCode[] together = await Task.WhenAll(Enumerable.Range(0, 12).Select(_ => site.GetAsync("alice", "first")));
        for (int i = 0; i < 100; i++)
        {
            Assert.Equal(HttpStatusCode.OK, await site.GetAsync("alice", "first"));
        }

        Assert.All(together, status => Assert.Equal(HttpStatusCode.OK, status));
        Assert.Equal(2 * one, site.Work);
    }

    [Fact]
    public async Task AChangedPasswordOrRemovedUserIsRefusedAfterTheCacheLifetime()
    {
        await using var site = new Site(this);
        Assert.Equal(HttpStatusCode.OK, await site.GetAsync("alice", "first"));
        site.Write(("alice", "second-password"));

        _clock.Advance(TimeSpan.FromSeconds(29));
        Assert.Equal(HttpStatusCode.OK, await site.GetAsync("alice", "first"));
        _clock.Advance(TimeSpan.FromSeconds(1));
        Assert.Equal(HttpStatusCode.Unauthorized, await site.GetAsync("alice", "first"));
        Assert.Equal(HttpStatusCode.OK, await site.GetAsync("alice", "second-password"));

        site.Write(("bob", "other"));
        _clock.Advance(TimeSpan.FromSeconds(30));
        Assert.Equal(HttpStatusCode.Unauthorized, await site.GetAsync("alice", "second-password"));
    }

    [Fact]
    public async Task RefusalsAreNotRememberedAndBackingOffCoversRememberedLogins()
    {
        await using var site = new Site(this, new TransferLimits { MaxLoginFailuresPerAddress = 3, LoginBackoff = TimeSpan.FromSeconds(60) });
        Assert.Equal(HttpStatusCode.OK, await site.GetAsync("alice", "first"));
        long one = site.Work;
        Assert.Equal(HttpStatusCode.Unauthorized, await site.GetAsync("alice", "wrong"));
        Assert.Equal(HttpStatusCode.Unauthorized, await site.GetAsync("alice", "wrong"));
        Assert.Equal(3 * one, site.Work);
        Assert.Equal(HttpStatusCode.OK, await site.GetAsync("alice", "first"));
        Assert.Equal(HttpStatusCode.Unauthorized, await site.GetAsync("alice", "wrong"));

        // Now blocked: the right password, though remembered, is answered like any other guess.
        using HttpResponseMessage blocked = await site.SendAsync("alice", "first");
        Assert.Equal(HttpStatusCode.TooManyRequests, blocked.StatusCode);
        Assert.NotNull(blocked.Headers.RetryAfter);
        Assert.Equal(HttpStatusCode.TooManyRequests, await site.GetAsync("alice", "wrong"));
        Assert.Equal(4 * one, site.Work);
    }

    [Fact]
    public async Task BasicOverPlaintextIsRefusedUnlessEnabled()
    {
        await using var site = new Site(this, allowPlaintext: false);
        using HttpResponseMessage reply = await site.SendAsync("alice", "first");

        Assert.Equal(HttpStatusCode.Forbidden, reply.StatusCode);
        Assert.Empty(reply.Headers.WwwAuthenticate);
        Assert.Equal(0, site.Work);
    }

    [Fact]
    public async Task MissingOrUnreadableCredentialsAreChallenged()
    {
        await using var site = new Site(this);
        using var client = new HttpClient();
        foreach (string? header in new[] { null, "Bearer x", "Basic ***", "Basic /w==", "Basic " + Convert.ToBase64String("nocolon"u8), "Basic " + Convert.ToBase64String("a:\nb"u8) })
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, site.Url);
            if (header is not null)
            {
                request.Headers.TryAddWithoutValidation("Authorization", header);
            }

            using HttpResponseMessage reply = await client.SendAsync(request);
            Assert.Equal(HttpStatusCode.Unauthorized, reply.StatusCode);
            Assert.Equal("Basic realm=\"files\", charset=\"UTF-8\"", reply.Headers.WwwAuthenticate.ToString());
        }

        Assert.Equal(0, site.Work);
    }

    // Some clients send Latin-1 whatever the challenge says.
    [Fact]
    public async Task PasswordsSentAsUtf8OrLatin1AreBothRead()
    {
        await using var site = new Site(this);
        site.Write(("ren\u00e9", "caf\u00e9"));
        using var client = new HttpClient();
        foreach (Encoding encoding in new[] { Encoding.UTF8, Encoding.Latin1 })
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, site.Url);
            request.Headers.Authorization = new AuthenticationHeaderValue("Basic", Convert.ToBase64String(encoding.GetBytes("ren\u00e9:caf\u00e9")));
            using HttpResponseMessage reply = await client.SendAsync(request);
            Assert.Equal(HttpStatusCode.OK, reply.StatusCode);
        }
    }

    // The bytes the Windows WebDAV client sent for a password of \u00E4, \u00F6 and the euro sign, on a system whose ANSI code
    // page is 1252.
    [Fact]
    public async Task APasswordSentInTheWindowsCodePageIsRead()
    {
        await using var site = new Site(this);
        site.Write(("carol", "p\u00E4ssw\u00F6rd \u20AC"));
        using var client = new HttpClient();
        byte[] sent = [.. "carol:p"u8, 0xE4, .. "ssw"u8, 0xF6, .. "rd "u8, 0x80];
        using var request = new HttpRequestMessage(HttpMethod.Get, site.Url);
        request.Headers.Authorization = new AuthenticationHeaderValue("Basic", Convert.ToBase64String(sent));
        using HttpResponseMessage reply = await client.SendAsync(request);
        Assert.Equal(HttpStatusCode.OK, reply.StatusCode);
    }

    private sealed class Clock : TimeProvider
    {
        private long _ticks;

        public override long TimestampFrequency => TimeSpan.TicksPerSecond;

        public override long GetTimestamp() => Volatile.Read(ref _ticks);

        public override DateTimeOffset GetUtcNow() => new DateTimeOffset(2030, 1, 1, 0, 0, 0, TimeSpan.Zero).AddTicks(GetTimestamp());

        public void Advance(TimeSpan by) => Interlocked.Add(ref _ticks, by.Ticks);
    }

    private sealed class Site : IAsyncDisposable
    {
        private readonly HttpBasicTests _test;
        private readonly HttpClient _client = new();
        private readonly HttpServer _server;
        private long _work;

        public Site(HttpBasicTests test, TransferLimits? limits = null, bool allowPlaintext = true)
        {
            _test = test;
            Write(("alice", "first"));
            var users = new PasswordFileUserProvider(test._file, Storage.Memory())
            {
                SettleTime = TimeSpan.Zero,
                WorkDone = (_, iterations) => Interlocked.Add(ref _work, iterations),
            };
            var host = new TransferHost(new TransferHostSettings { Authenticator = users, Limits = limits ?? new(), TimeProvider = test._clock });
            Basic = new HttpBasicAuthentication(host) { AllowBasicOverPlaintext = allowPlaintext };
            _server = HttpServer.Listen(new HttpServerSettings
            {
                Host = host,
                EndPoint = new IPEndPoint(IPAddress.Loopback, 0),
                Handler = async exchange =>
                {
                    if (await Basic.AuthenticateAsync(exchange, "test") is { } session)
                    {
                        await using (session)
                        {
                            await HttpRig.TextAsync(exchange, session.User.Name);
                        }
                    }
                },
            });
        }

        public HttpBasicAuthentication Basic { get; }

        public long Work => Interlocked.Read(ref _work);

        public string Url => $"http://127.0.0.1:{_server.LocalEndPoint.Port}/";

        public void Write(params (string Name, string Password)[] users) =>
            File.WriteAllText(_test._file, string.Concat(users.Select(u => $"{u.Name}:{PasswordHash.Create(u.Password)}\n")));

        public async Task<HttpResponseMessage> SendAsync(string name, string password)
        {
            var request = new HttpRequestMessage(HttpMethod.Get, Url);
            request.Headers.Authorization = new AuthenticationHeaderValue("Basic", Convert.ToBase64String(Encoding.UTF8.GetBytes(name + ":" + password)));
            return await _client.SendAsync(request);
        }

        public async Task<HttpStatusCode> GetAsync(string name, string password)
        {
            using HttpResponseMessage reply = await SendAsync(name, password);
            return reply.StatusCode;
        }

        public async ValueTask DisposeAsync()
        {
            _client.Dispose();
            await _server.DisposeAsync();
        }
    }
}
