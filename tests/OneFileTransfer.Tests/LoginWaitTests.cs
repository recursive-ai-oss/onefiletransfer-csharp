using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Text;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Auditing;
using RecursiveAI.OneFileTransfer.Ftp;
using RecursiveAI.OneFileTransfer.Limits;
using RecursiveAI.OneFileTransfer.Sessions;
using RecursiveAI.OneFileTransfer.Users;
using RecursiveAI.OneFileTransfer.WebDav;

namespace OneFileTransfer.Tests;

/// <summary>A user store that answers when the test lets it, as a slow database would.</summary>
internal sealed class SlowProvider(StaticUserProvider inner) : IUserAuthenticator, IAccessKeyProvider
{
    private int _asked;

    public TaskCompletionSource Entered { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

    public TaskCompletionSource Answer { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

    public int Asked => Volatile.Read(ref _asked);

    public async ValueTask<User?> AuthenticateAsync(Credential credential, TransferConnection connection, CancellationToken cancellationToken)
    {
        await HoldAsync(cancellationToken);
        return await inner.AuthenticateAsync(credential, connection, cancellationToken);
    }

    public async ValueTask<AccessKey?> FindAccessKeyAsync(string accessKeyId, CancellationToken cancellationToken)
    {
        await HoldAsync(cancellationToken);
        return await inner.FindAccessKeyAsync(accessKeyId, cancellationToken);
    }

    private async Task HoldAsync(CancellationToken cancellationToken)
    {
        Interlocked.Increment(ref _asked);
        Entered.TrySetResult();
        await Answer.Task.WaitAsync(cancellationToken);
    }
}

/// <summary>A server of one protocol with a slow user store, and a client of it for each of several users.</summary>
internal sealed class SlowServer : IAsyncDisposable
{
    private const string Password = SshRig.Password;
    private Func<ValueTask> _dispose = null!;

    public static readonly string[] Users = ["alice", "bob", "reader"];

    public SshRig? Ssh { get; private set; }

    public SlowProvider Provider { get; private set; } = null!;

    public TransferHost Host { get; private set; } = null!;

    public AuditLog Audit { get; private set; } = null!;

    public int Port { get; private set; }

    /// <summary>Logs a user in: "ok", or what the client was told instead.</summary>
    public Func<string, Task<string>> LoginAsync { get; private set; } = null!;

    private static SlowProvider Slow() => new(new StaticUserProvider(
        Users.Select(name => new StaticUser(name, Storage.Memory()) { PasswordHash = PasswordHash.Create(Password) })));

    public static SlowServer Start(string protocol, TransferLimits limits)
    {
        var server = new SlowServer();
        switch (protocol)
        {
            case "s3":
                var s3 = new S3Rig(limits, authenticator: users => server.Provider = new SlowProvider(users));
                (server.Host, server.Audit, server.Port) = (s3.Host, s3.Audit, s3.Server.LocalEndPoint.Port);
                server._dispose = s3.DisposeAsync;
                server.LoginAsync = async user =>
                {
                    S3Reply reply = await s3.SendAsync(user, "GET", "/");
                    return reply.Status == 200 ? "ok" : $"{reply.Status} {reply.Code}";
                };
                break;

            case "sftp":
                server.Provider = Slow();
                var ssh = new SshRig(limits, authenticator: server.Provider);
                server.Ssh = ssh;
                (server.Host, server.Port) = (ssh.Host, ssh.Port);
                server.Audit = new AuditLog();
                server._dispose = ssh.DisposeAsync;
                server.AuditSource = () => ssh.Audit;
                server.LoginAsync = async user =>
                {
                    try
                    {
                        await (await ssh.ConnectAsync(user: user)).DisposeAsync();
                        return "ok";
                    }
                    catch (AuthenticationFailedException)
                    {
                        return "refused";
                    }
                };
                break;

            default:
                server.Provider = Slow();
                server.Audit = new AuditLog();
                server.Host = new TransferHost(new TransferHostSettings
                {
                    Authenticator = server.Provider,
                    Limits = limits,
                    Audit = server.Audit.Add,
                });
                if (protocol == "ftp")
                {
                    server.StartFtp();
                }
                else
                {
                    server.StartWebDav();
                }

                break;
        }

        return server;
    }

    private Func<IReadOnlyList<AuditEvent>>? AuditSource { get; set; }

    public IReadOnlyList<AuditEvent> Records => AuditSource?.Invoke() ?? [.. Audit];

    private void StartFtp()
    {
        FtpServer ftp = FtpServer.Start(new FtpServerSettings
        {
            Host = Host,
            EndPoint = new IPEndPoint(IPAddress.Loopback, 0),
            AllowPlaintextLogin = true,
        });
        Port = ftp.LocalEndPoint.Port;
        _dispose = ftp.DisposeAsync;
        LoginAsync = async user =>
        {
            using FtpProbe probe = await FtpProbe.ConnectAsync(ftp.LocalEndPoint);
            await probe.ExpectAsync("USER " + user, 331);
            await probe.SendAsync("PASS " + Password);
            string reply = await probe.ReadReplyAsync();
            return reply.StartsWith("230", StringComparison.Ordinal) ? "ok" : reply.Trim();
        };
    }

    private void StartWebDav()
    {
        WebDavServer dav = WebDavServer.Start(new WebDavServerSettings
        {
            Host = Host,
            EndPoint = new IPEndPoint(IPAddress.Loopback, 0),
            AllowBasicOverPlaintext = true,
        });
        Port = dav.LocalEndPoint.Port;
        var client = new HttpClient();
        _dispose = async () =>
        {
            client.Dispose();
            await dav.DisposeAsync();
        };
        LoginAsync = async user =>
        {
            using var request = new HttpRequestMessage(HttpMethod.Options, $"http://127.0.0.1:{Port}/");
            request.Headers.Authorization = new AuthenticationHeaderValue("Basic", Basic(user));
            using HttpResponseMessage reply = await client.SendAsync(request);
            return reply.StatusCode == HttpStatusCode.OK ? "ok"
                : $"{(int)reply.StatusCode} retry {reply.Headers.RetryAfter?.Delta?.TotalSeconds}";
        };
    }

    public static string Basic(string user) => Convert.ToBase64String(Encoding.UTF8.GetBytes(user + ":" + Password));

    /// <summary>A place among the logins in progress from the address the clients come from.</summary>
    public async Task<IDisposable> TakePlaceAsync() =>
        (await Host.WaitForAttemptAsync(new TransferConnection("test", new IPEndPoint(IPAddress.Loopback, 1), false), "other", default))!;

    /// <summary>Until this many of the logins have either been answered or are waiting for a place.</summary>
    public async Task ArrivedAsync(IReadOnlyList<Task> logins, int count)
    {
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        while (logins.Count(login => login.IsCompleted) + Host.LoginsWaiting < count)
        {
            await Task.Delay(10, limit.Token);
        }
    }

    public async Task WaitingAsync(int count)
    {
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        while (Host.LoginsWaiting != count)
        {
            await Task.Delay(10, limit.Token);
        }
    }

    public ValueTask DisposeAsync()
    {
        Provider.Answer.TrySetResult();
        return _dispose();
    }
}

public sealed class LoginWaitTests
{
    private static TransferLimits OnePlace(TimeSpan? loginTimeout = null) => new()
    {
        MaxConcurrentLoginsPerAddress = 1,
        MaxLoginFailuresPerAddress = 1,
        LoginTimeout = loginTimeout ?? TimeSpan.FromMinutes(5),
    };

    [Theory]
    [InlineData("s3")]
    [InlineData("webdav")]
    [InlineData("ftp")]
    [InlineData("sftp")]
    public async Task MoreCorrectLoginsAtOnceThanThereArePlacesAllGetIn(string protocol)
    {
        await using var server = SlowServer.Start(protocol, OnePlace());
        var logins = new List<Task<string>> { server.LoginAsync(SlowServer.Users[0]) };
        await server.Provider.Entered.Task.WaitAsync(TimeSpan.FromSeconds(60));
        logins.AddRange(SlowServer.Users.Skip(1).Select(server.LoginAsync));
        await server.ArrivedAsync([.. logins.Skip(1)], logins.Count - 1);

        server.Provider.Answer.SetResult();

        Assert.All(await Task.WhenAll(logins).WaitAsync(TimeSpan.FromSeconds(60)), told => Assert.Equal("ok", told));
        Assert.DoesNotContain(server.Records, a => a.Outcome == AuditOutcome.Denied);
    }

    [Theory]
    [InlineData("s3", "503 SlowDown")]
    [InlineData("webdav", "503 retry 1")]
    [InlineData("ftp", "421 The server is busy; try again later.")]
    [InlineData("sftp", "refused")]
    public async Task WithNoPlaceInTimeTheServerSaysItIsBusyAndCountsNothing(string protocol, string answer)
    {
        await using var server = SlowServer.Start(protocol, OnePlace(TimeSpan.FromSeconds(8)));
        server.Provider.Answer.SetResult();
        IDisposable place = await server.TakePlaceAsync();

        Assert.Equal(answer, await server.LoginAsync("alice").WaitAsync(TimeSpan.FromSeconds(60)));

        AuditEvent record = Assert.Single(server.Records, a => a.Outcome == AuditOutcome.Denied);
        Assert.StartsWith("server busy", record.Detail, StringComparison.Ordinal);
        Assert.Equal(0, server.Provider.Asked);

        // One failure would have started a back-off.
        place.Dispose();
        Assert.Equal("ok", await server.LoginAsync("alice"));
    }

    [Theory]
    [InlineData("s3")]
    [InlineData("webdav")]
    [InlineData("ftp")]
    [InlineData("sftp")]
    public async Task AWaitEndsWhenTheClientGoes(string protocol)
    {
        await using var server = SlowServer.Start(protocol, OnePlace());
        using IDisposable place = await server.TakePlaceAsync();
        using var socket = new Socket(SocketType.Stream, ProtocolType.Tcp);
        await socket.ConnectAsync(IPAddress.Loopback, server.Port);
        using var client = new NetworkStream(socket);
        Task session = Task.CompletedTask;
        using var gone = new CancellationTokenSource();
        switch (protocol)
        {
            case "ftp":
                await client.WriteAsync("USER alice\r\nPASS wrong\r\n"u8.ToArray());
                break;
            case "sftp":
                session = server.Ssh!.LogInAsync(client, gone.Token);
                break;
            case "webdav":
                await client.WriteAsync(Encoding.ASCII.GetBytes(
                    $"OPTIONS / HTTP/1.1\r\nHost: x\r\nAuthorization: Basic {SlowServer.Basic("alice")}\r\n\r\n"));
                break;
            default:
                await client.WriteAsync(Encoding.ASCII.GetBytes(
                    "GET / HTTP/1.1\r\nHost: x\r\nAuthorization: AWS4-HMAC-SHA256 Credential=TEST-alice/"
                    + $"{DateTime.UtcNow:yyyyMMdd}/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature={new string('0', 64)}\r\n"
                    + $"x-amz-date: {DateTime.UtcNow:yyyyMMddTHHmmssZ}\r\nx-amz-content-sha256: UNSIGNED-PAYLOAD\r\n\r\n"));
                break;
        }

        await server.WaitingAsync(1);
        socket.Close();

        await server.WaitingAsync(0);
        Assert.Empty(server.Records);
        await gone.CancelAsync();
        await session.ContinueWith(static _ => { }, TaskScheduler.Default);
    }

    [Theory]
    [InlineData("s3")]
    [InlineData("webdav")]
    [InlineData("ftp")]
    [InlineData("sftp")]
    public async Task AWaitDoesNotHoldUpAServerThatStops(string protocol)
    {
        var server = SlowServer.Start(protocol, OnePlace());
        using IDisposable place = await server.TakePlaceAsync();
        Task<string> login = server.LoginAsync("alice");
        await server.WaitingAsync(1);

        await server.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(60));

        await server.WaitingAsync(0);
        await login.ContinueWith(static _ => { }, TaskScheduler.Default);
    }

    [Fact]
    public async Task ALoginRememberedByTheHttpServerWaitsForRoomToo()
    {
        await using var server = SlowServer.Start("webdav", OnePlace());
        server.Provider.Answer.SetResult();
        Assert.Equal("ok", await server.LoginAsync("alice"));
        int asked = server.Provider.Asked;
        IDisposable place = await server.TakePlaceAsync();

        Task<string> again = server.LoginAsync("alice");
        await server.ArrivedAsync([again], 1);
        place.Dispose();

        Assert.Equal("ok", await again.WaitAsync(TimeSpan.FromSeconds(60)));
        Assert.Equal(asked, server.Provider.Asked);
    }

    // Twelve wrong passwords at once: only those that had a place before the first failure are looked at.
    [Theory]
    [InlineData(4, 2, 4)]
    [InlineData(16, 5, 16)]
    [InlineData(2, 5, 5)]
    public async Task GuessesSentAtOnceAreNoMoreThanBefore(int places, int freeFailures, int checkedAtMost)
    {
        var provider = new SlowProvider(new StaticUserProvider([]));
        var audit = new AuditLog();
        var host = new TransferHost(new TransferHostSettings
        {
            Authenticator = provider,
            Audit = audit.Add,
            Limits = new TransferLimits
            {
                MaxConcurrentLoginsPerAddress = places,
                MaxLoginFailuresPerAddress = freeFailures,
                LoginBackoff = TimeSpan.FromMinutes(5),
            },
        });
        var connection = new TransferConnection("test", new IPEndPoint(IPAddress.Loopback, 1), false);

        Task<TransferSession>[] guesses =
        [
            .. Enumerable.Range(0, 24).Select(i => host.LoginAsync(new PasswordCredential("alice", "guess-" + i), connection).AsTask()),
        ];
        Assert.Equal(places, provider.Asked);
        Assert.Equal(24 - places, host.LoginsWaiting);
        provider.Answer.SetResult();

        foreach (Task<TransferSession> guess in guesses)
        {
            await Assert.ThrowsAsync<AuthenticationFailedException>(() => guess.WaitAsync(TimeSpan.FromSeconds(60)));
        }

        Assert.Equal(checkedAtMost, provider.Asked);
        Assert.Equal(0, host.LoginsWaiting);
    }

    [Fact]
    public async Task WithNoLimitOnTheTimeToLogInALoginStillWaits()
    {
        var provider = new SlowProvider(new StaticUserProvider([]));
        var host = new TransferHost(new TransferHostSettings
        {
            Authenticator = provider,
            Limits = OnePlace(Timeout.InfiniteTimeSpan),
        });
        var connection = new TransferConnection("test", new IPEndPoint(IPAddress.Loopback, 1), false);
        Task<TransferSession> Login() => host.LoginAsync(new PasswordCredential("alice", "x"), connection).AsTask();

        Task<TransferSession> first = Login();
        Task<TransferSession> second = Login();

        Assert.False(second.IsCompleted);
        Assert.Equal(1, host.LoginsWaiting);
        provider.Answer.SetResult();
        await Assert.ThrowsAsync<AuthenticationFailedException>(() => first.WaitAsync(TimeSpan.FromSeconds(60)));
        await Assert.ThrowsAsync<AuthenticationFailedException>(() => second.WaitAsync(TimeSpan.FromSeconds(60)));
    }

    [Fact]
    public async Task WaitersDoNotHoldUpOtherAddressesAndAreBounded()
    {
        var provider = new SlowProvider(new StaticUserProvider([]));
        var host = new TransferHost(new TransferHostSettings
        {
            Authenticator = provider,
            Limits = new TransferLimits { MaxConcurrentLoginsPerAddress = 1, MaxConnectionsPerAddress = 2 },
        });
        var here = new TransferConnection("test", new IPEndPoint(IPAddress.Parse("192.0.2.1"), 1), false);
        var elsewhere = new TransferConnection("test", new IPEndPoint(IPAddress.Parse("192.0.2.2"), 1), false);
        using var stop = new CancellationTokenSource();
        Task Login(TransferConnection from) => host.LoginAsync(new PasswordCredential("alice", "x"), from, stop.Token).AsTask();

        Task[] ours = [Login(here), Login(here), Login(here)];
        Task theirs = Login(elsewhere);

        Assert.Equal(2, provider.Asked);
        Assert.Equal(2, host.LoginsWaiting);

        // One more than may wait is told at once.
        await Assert.ThrowsAsync<LimitExceededException>(() => Login(here));

        await stop.CancelAsync();
        foreach (Task login in ours.Append(theirs))
        {
            await login.ContinueWith(static _ => { }, TaskScheduler.Default).WaitAsync(TimeSpan.FromSeconds(60));
        }

        Assert.Equal(0, host.LoginsWaiting);
    }

    [Fact]
    public void AFailureCountsWhenTheTableIsFull()
    {
        var throttle = new LoginThrottle(new TransferLimits { MaxLoginFailuresPerAddress = 1 }, new ManualTime());
        for (int i = 0; throttle.Count < LoginThrottle.MaxEntries - 1; i++)
        {
            throttle.Fail(null, "filler" + i);
        }

        var peer = new IPEndPoint(IPAddress.Parse("192.0.2.1"), 1);
        throttle.TryBegin(peer, "victim", out _)!.Fail();

        Assert.Null(throttle.TryBegin(peer, "another", out _));
    }

    [Fact]
    public async Task AVeryLongPatienceIsWaitedOut()
    {
        var throttle = new LoginThrottle(new TransferLimits { MaxConcurrentLoginsPerAddress = 1 }, TimeProvider.System);
        var peer = new IPEndPoint(IPAddress.Parse("192.0.2.1"), 1);
        LoginThrottle.Attempt first = throttle.TryBegin(peer, "a", out _)!;
        Task<LoginThrottle.Admission> waiting = throttle
            .AdmitAsync(peer, "b", LoginThrottle.Claim.AddressAndName, TimeSpan.FromDays(60), null, default).AsTask();
        first.Release();

        LoginThrottle.Admission admission = await waiting.WaitAsync(TimeSpan.FromSeconds(60));
        Assert.NotNull(admission.Attempt);
        Assert.Equal(0, throttle.Waiting);
    }

    [Fact]
    public async Task AWaitThatThrowsLeavesNoWaiterBehind()
    {
        var throttle = new LoginThrottle(new TransferLimits { MaxConcurrentLoginsPerAddress = 1 }, TimeProvider.System);
        var peer = new IPEndPoint(IPAddress.Parse("192.0.2.1"), 1);
        using LoginThrottle.Attempt first = throttle.TryBegin(peer, "a", out _)!;

        await Assert.ThrowsAsync<InvalidOperationException>(async () => await throttle.AdmitAsync(
            peer, "b", LoginThrottle.Claim.AddressAndName, TimeSpan.FromMinutes(5), () => throw new InvalidOperationException(), default));

        Assert.Equal(0, throttle.Waiting);
    }

    [Fact]
    public void ATimeTooLongForATimerIsRefusedWhenItIsSet()
    {
        Assert.Throws<ArgumentOutOfRangeException>("LoginTimeout", () => new TransferLimits { LoginTimeout = TimeSpan.FromDays(60) });
        Assert.Throws<ArgumentOutOfRangeException>("IdleTimeout", () => new TransferLimits { IdleTimeout = TimeSpan.MaxValue });
        Assert.Throws<ArgumentOutOfRangeException>(
            "LoginFailureMemory", () => new TransferLimits { LoginFailureMemory = TimeSpan.MaxValue });
        Assert.Throws<ArgumentOutOfRangeException>(
            "DataConnectionTimeout",
            () => new FtpServerSettings { Host = null!, DataConnectionTimeout = TimeSpan.FromDays(60) });
        var longest = new TransferLimits { LoginTimeout = TimeSpan.FromDays(24), IdleTimeout = Timeout.InfiniteTimeSpan };
        Assert.Equal(TimeSpan.FromDays(24), longest.LoginTimeout);
    }

    [Fact]
    public void TheEndOfTheLongestBackOffIsNotAFreshStart()
    {
        var time = new ManualTime();
        var limits = new TransferLimits();
        var throttle = new LoginThrottle(limits, time);
        var peer = new IPEndPoint(IPAddress.Parse("192.0.2.1"), 1);
        int Burst()
        {
            var attempts = new List<LoginThrottle.Attempt>();
            while (attempts.Count < 100 && throttle.TryBegin(peer, "name" + attempts.Count, out _) is { } attempt)
            {
                attempts.Add(attempt);
            }

            attempts.ForEach(attempt => attempt.Fail());
            return attempts.Count;
        }

        Assert.Equal(16, Burst());

        time.Now += limits.MaxLoginBackoff + TimeSpan.FromSeconds(1);
        Assert.Equal(1, Burst());
        Assert.Null(throttle.TryBegin(peer, "next", out TimeSpan retryAfter));
        Assert.Equal(limits.MaxLoginBackoff, retryAfter);

        // Quiet for the whole memory time after the wait was over.
        time.Now += limits.MaxLoginBackoff + limits.LoginFailureMemory;
        Assert.Equal(1, Burst());
        time.Now += limits.MaxLoginBackoff + limits.LoginFailureMemory + TimeSpan.FromSeconds(1);
        Assert.Equal(16, Burst());
    }
}
