using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Wire.Ssh;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Auditing;
using RecursiveAI.OneFileTransfer.Limits;
using RecursiveAI.OneFileTransfer.Sftp;
using RecursiveAI.OneFileTransfer.Users;
using RecursiveAI.OneSsh;
using RecursiveAI.OneSsh.Algorithms;
using RecursiveAI.OneSsh.Client;
using RecursiveAI.OneSsh.Protocol;
using RecursiveAI.OneSsh.Server;

namespace OneFileTransfer.Tests;

/// <summary>SFTP over SSH: our server and our client on loopback.</summary>
public sealed class SftpSshTests
{
    private static readonly TransferLimits OneConnection = new() { MaxConnections = 1, MaxSessionsPerUser = 1 };

    private static async Task<string> DownloadAsync(SftpClient client, string path)
    {
        var back = new MemoryStream();
        await client.DownloadAsync(path, back);
        return Encoding.UTF8.GetString(back.ToArray());
    }

    private static MemoryStream Bytes(string text) => new(Encoding.UTF8.GetBytes(text));

    [Fact]
    public async Task AStoppingServerStillRenamesWhatWasJustUploaded()
    {
        await using var rig = new SshRig();
        await using SftpClient client = await rig.ConnectAsync();
        await client.UploadAsync(new MemoryStream([1, 2, 3]), "file.part");

        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        Task stopped = rig.Server.StopAsync(limit.Token);
        await Task.Delay(300);
        await client.RenameAsync("file.part", "file");

        await stopped;
        Assert.False(limit.IsCancellationRequested);
        Assert.NotNull(await rig.Storage.Resolve("alice").Store.StatAsync(VirtualPath.Parse("alice/file")));
    }

    [Fact]
    public async Task EndingAUsersSessionsDropsTheSshConnectionWithItsUpload()
    {
        await using var rig = new SshRig();
        await using SftpClient client = await rig.ConnectAsync();
        Assert.Same(rig.Host, rig.Server.Host);
        using var source = new PausedStream();
        Task sending = client.UploadAsync(source, "f");
        await source.Stalled.Task.WaitAsync(TimeSpan.FromSeconds(20));

        Assert.Equal(1, await rig.Host.EndSessionsAsync("alice"));
        source.Release.SetResult();

        await Assert.ThrowsAnyAsync<Exception>(() => sending.WaitAsync(TimeSpan.FromSeconds(20)));
        await Assert.ThrowsAnyAsync<Exception>(() => client.ListAsync().WaitAsync(TimeSpan.FromSeconds(20)));
        Assert.DoesNotContain("upload /f", rig.Events);
        Assert.Null(await rig.Storage.Resolve("alice").Store.StatAsync(VirtualPath.Parse("alice/f")));
    }

    // Gives some bytes and then none until released.
    private sealed class PausedStream : MemoryStream
    {
        private int _reads;

        public TaskCompletionSource Stalled { get; } = new();

        public TaskCompletionSource Release { get; } = new();

        public override bool CanSeek => false;

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (_reads++ == 0)
            {
                buffer.Span[..Math.Min(buffer.Length, 1000)].Clear();
                return Math.Min(buffer.Length, 1000);
            }

            Stalled.TrySetResult();
            await Release.Task.WaitAsync(cancellationToken);
            return 0;
        }
    }

    [Fact]
    public async Task TheSshLayersRecordsAndOursNameTheSameConnection()
    {
        await using var rig = new SshRig();
        await using (SftpClient client = await rig.ConnectAsync())
        {
            await client.UploadAsync(new MemoryStream([1]), "f");
        }

        await rig.Server.StopAsync();
        string id = Assert.Single(rig.SshAudit.OfType<SshAuthenticationAudit>().Select(a => a.ConnectionId).Distinct());
        Assert.NotEmpty(rig.Audit);
        Assert.All(rig.Audit, record => Assert.Equal(id, record.ConnectionId));
    }

    [Theory]
    [InlineData("command=\"internal-sftp\"", true)]
    [InlineData("restrict,command=\"internal-sftp\"", true)]
    [InlineData("command=\"sh\"", false)]
    public async Task AKeyLinesCommandOptionIsHonouredAsDocumented(string options, bool accepted)
    {
        using var key = (IDisposable)SshRig.NewKey();
        var signing = (ISigningKey)key;
        var user = new StaticUser("alice", Storage.Memory()) { AuthorizedKeys = [options + " " + SshRig.PublicKeyLine(signing)] };
        if (!accepted)
        {
            // A line that cannot be honoured is refused when the users are set up or when the key is offered.
            await Assert.ThrowsAnyAsync<Exception>(async () =>
            {
                await using var refusing = new SshRig(authenticator: new StaticUserProvider([user]));
                await using SftpClient none = await refusing.ConnectAsync(password: null, signing);
            });
            return;
        }

        await using var rig = new SshRig(authenticator: new StaticUserProvider([user]));
        await using SftpClient client = await rig.ConnectAsync(password: null, signing);
        await client.UploadAsync(new MemoryStream([1]), "f");
        Assert.Single(await client.ListAsync(""));
    }

    [Fact]
    public async Task ListenServesOneLineWithPasswordAndKeyAndFiresOnUploadOnce()
    {
        using var hostKey = SshRig.NewKey();
        var uploads = new List<string>();
        var users = CallbackAuthenticator.Passwords((name, password) =>
            SecretComparer.FixedTimeEquals(password, SshRig.Password) ? new User(name, Storage.Memory()) : null);
        await using SftpServer server = SftpServer.Listen(
            0, hostKey, users, onUpload: (upload, _) =>
            {
                uploads.Add($"{upload.User.Name} {upload.Path}");
                return default;
            });
        var connection = new SftpConnectionSettings
        {
            // All addresses, both families.
            Host = "127.0.0.1",
            Port = server.LocalEndPoint.Port,
            UserName = "bob",
            Password = SshRig.Password,
            HostKeyVerifier = SshHostKeyVerifiers.PublicKey(SshPublicKey.FromPublicKeyInfo(hostKey.PublicKey)),
        };
        await using (SftpClient client = await SftpClient.ConnectAsync(connection))
        {
            await client.UploadAsync(Bytes("hello"), "greeting");
        }

        await using (SftpClient client = await SftpClient.ConnectAsync(connection with { Host = "::1" }))
        {
            await client.GetEntryAsync(".");
        }

        Assert.Equal(["bob /greeting"], uploads);
        Assert.DoesNotContain(SshRig.Password, connection.ToString());
    }

    [Fact]
    public async Task ListenAnnouncesAFileUploadedUnderATemporaryNameByItsOwnName()
    {
        using var hostKey = SshRig.NewKey();
        var uploads = new List<string>();
        var users = CallbackAuthenticator.Passwords((name, password) =>
            SecretComparer.FixedTimeEquals(password, SshRig.Password) ? new User(name, Storage.Memory()) : null);
        await using SftpServer server = SftpServer.Listen(0, hostKey, users, onUpload: (user, path, stream) => uploads.Add(path.Value));
        await using SftpClient client = await SftpClient.ConnectAsync(new SftpConnectionSettings
        {
            Host = "127.0.0.1",
            Port = server.LocalEndPoint.Port,
            UserName = "bob",
            Password = SshRig.Password,
            HostKeyVerifier = SshHostKeyVerifiers.PublicKey(SshPublicKey.FromPublicKeyInfo(hostKey.PublicKey)),
        });
        await client.UploadAsync(Bytes("old"), "report.csv");
        await client.UploadAsync(Bytes("new"), "report.csv.filepart");
        await client.DeleteFileAsync("report.csv");
        await client.RenameAsync("report.csv.filepart", "report.csv");

        Assert.Equal(["/report.csv", "/report.csv"], uploads);
    }

    public static TheoryData<string> Providers => ["configuration", "password-file", "authorized-keys", "callback"];

    [Theory]
    [MemberData(nameof(Providers))]
    public async Task EveryProviderServesItsUsers(string provider)
    {
        using var key = SshRig.NewKey();
        string directory = Directory.CreateTempSubdirectory("sftp-users-").FullName;
        try
        {
            string publicKey = SshRig.PublicKeyLine(key);
            string hash = PasswordHash.Create(SshRig.Password, iterations: 100_000);
            var storage = Storage.Memory();
            IUserAuthenticator authenticator;
            switch (provider)
            {
                case "configuration":
                    authenticator = StaticUserProvider.FromJson(
                        Encoding.UTF8.GetBytes($$"""{ "users": [ { "name": "alice", "passwordHash": "{{hash}}", "authorizedKeys": ["{{publicKey}}"] } ] }"""),
                        new Dictionary<string, Storage> { ["default"] = storage });
                    break;
                case "password-file":
                    string file = Path.Join(directory, "users");
                    File.WriteAllText(file, $"alice:{hash} publickey={publicKey.Replace(' ', ':')}\n");
                    authenticator = new PasswordFileUserProvider(file, storage);
                    break;
                case "authorized-keys":
                    File.WriteAllText(Path.Join(directory, "alice"), publicKey + "\n");
                    authenticator = new AuthorizedKeysUserProvider(Path.Join(directory, "{user}"), storage) { StrictModes = false };
                    break;
                default:
                    byte[] blob = SshPublicKey.FromPublicKeyInfo(key.PublicKey).Blob.ToArray();
                    authenticator = new CallbackAuthenticator((credential, _, _) => new(
                        credential switch
                        {
                            PasswordCredential p when SecretComparer.FixedTimeEquals(p.Password, SshRig.Password) => new User("alice", storage),
                            PublicKeyCredential k when k.KeyBlob.Span.SequenceEqual(blob) => new User("alice", storage),
                            _ => null,
                        }));
                    break;
            }

            await using var rig = new SshRig(authenticator: authenticator);
            await using (SftpClient client = await rig.ConnectAsync(password: null, key: key))
            {
                await client.UploadAsync(Bytes("by key"), "f");
            }

            if (provider != "authorized-keys")
            {
                await using SftpClient client = await rig.ConnectAsync();
                Assert.Equal("by key", await DownloadAsync(client, "f"));
            }

            Assert.Equal(["upload /f"], rig.Events.Where(e => e.StartsWith("upload", StringComparison.Ordinal)));
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    [Fact]
    public async Task WrongPasswordIsAuditedAndBacksOff()
    {
        await using var rig = new SshRig(new TransferLimits { MaxLoginFailuresPerAddress = 2, LoginBackoff = TimeSpan.FromMinutes(1) });
        for (int i = 0; i < 2; i++)
        {
            await Assert.ThrowsAsync<AuthenticationFailedException>(() => rig.ConnectAsync("wrong"));
        }

        await Assert.ThrowsAsync<AuthenticationFailedException>(() => rig.ConnectAsync());

        List<AuditEvent> logins = rig.Audit.Where(a => a.Action == AuditAction.Login).ToList();
        Assert.All(logins, a => Assert.Equal((AuditOutcome.Denied, "sftp", IPAddress.Loopback), (a.Outcome, a.Protocol, a.RemoteEndPoint!.Address)));
        Assert.Contains(logins, a => a.Detail == "backing off");
        Assert.DoesNotContain("wrong", string.Join(' ', logins.Select(a => a.ToString())), StringComparison.Ordinal);
    }

    [Fact]
    public async Task ALoginIsAuditedWithWhatWasNegotiated()
    {
        await using var rig = new SshRig();
        await using SftpClient client = await rig.ConnectAsync();

        AuditEvent login = Assert.Single(rig.Audit, a => a is { Action: AuditAction.Login, Outcome: AuditOutcome.Succeeded });
        SshTransportInfo agreed = rig.SshAudit.OfType<SshKeyExchangeAudit>().First().Transport;
        Assert.StartsWith($"{agreed.Algorithms.KeyExchange} {agreed.Algorithms.HostKey} {agreed.Algorithms.CipherClientToServer}", login.Detail, StringComparison.Ordinal);
    }

    [Fact]
    public async Task UnknownKeyIsAuditedAndBacksOff()
    {
        await using var rig = new SshRig(new TransferLimits { MaxLoginFailuresPerAddress = 2, LoginBackoff = TimeSpan.FromMinutes(1) });
        using var stranger = SshRig.NewKey();
        for (int i = 1; i <= 2; i++)
        {
            await Assert.ThrowsAsync<AuthenticationFailedException>(() => rig.ConnectAsync(password: null, key: stranger));

            // Counted when the server sees the connection end.
            await SshRig.EventuallyAsync(() => Denied(rig).Count() == i, "the refused connection to be counted");
        }

        Assert.All(Denied(rig), a => Assert.Equal(("alice", "1 public key refused"), (a.UserName, a.Detail)));

        // The known key is now refused too: the address is backing off.
        await Assert.ThrowsAsync<AuthenticationFailedException>(() => rig.ConnectAsync(password: null, key: rig.ClientKey));
        Assert.Contains(rig.Audit, a => a.Detail == "backing off");
        Assert.DoesNotContain(rig.Events, e => e.StartsWith("login", StringComparison.Ordinal));
    }

    private static IEnumerable<AuditEvent> Denied(SshRig rig) =>
        rig.Audit.Where(a => a is { Action: AuditAction.Login, Outcome: AuditOutcome.Denied });

    private static Task<SshConnection> OfferAsync(SshRig rig, params SshCredential[] credentials) =>
        SshConnection.ConnectAsync(new SshClientSettings
        {
            Host = "127.0.0.1",
            Port = rig.Port,
            UserName = "alice",
            Credentials = [.. credentials],
            HostKeyVerifier = SshHostKeyVerifiers.PublicKey(SshPublicKey.FromPublicKeyInfo(rig.HostKey.PublicKey)),
        });

    [Fact]
    public async Task OnlyUnknownKeysCountOncePerConnectionUntilBackOff()
    {
        // The default five failures, with a wait long enough to be seen.
        await using var rig = new SshRig(new TransferLimits { LoginBackoff = TimeSpan.FromMinutes(1) });
        using var first = (IDisposable)SshRig.NewKey();
        using var second = (IDisposable)SshRig.NewKey();
        using var third = (IDisposable)SshRig.NewKey();
        SshCredential[] strangers =
            [SshCredential.Key((ISigningKey)first), SshCredential.Key((ISigningKey)second), SshCredential.Key((ISigningKey)third)];
        for (int i = 1; i <= 5; i++)
        {
            await Assert.ThrowsAsync<RecursiveAI.OneSsh.SshAuthenticationException>(() => OfferAsync(rig, strangers));
            await SshRig.EventuallyAsync(() => Denied(rig).Count() == i, "the refused connection to be counted");
            Assert.Equal("3 public keys refused", Denied(rig).Last().Detail);
        }

        await Assert.ThrowsAsync<AuthenticationFailedException>(() => rig.ConnectAsync(password: null, key: rig.ClientKey));
        Assert.Contains(Denied(rig), a => a.Detail == "backing off");
    }

    [Fact]
    public async Task AWrongPasswordCountsBesideRefusedKeysAndALoginForgivesThem()
    {
        await using var rig = new SshRig(new TransferLimits { MaxLoginFailuresPerAddress = 3, LoginBackoff = TimeSpan.FromMinutes(1) });
        using var stranger = (IDisposable)SshRig.NewKey();
        SshCredential unknown = SshCredential.Key((ISigningKey)stranger);

        // Two failures: the password at once, the key when the connection ends.
        await Assert.ThrowsAsync<RecursiveAI.OneSsh.SshAuthenticationException>(() => OfferAsync(rig, unknown, SshCredential.Password("wrong")));
        await SshRig.EventuallyAsync(() => Denied(rig).Count() == 2, "both failures");

        // None: the connection logs in.
        await using (await OfferAsync(rig, unknown, SshCredential.Password(SshRig.Password)))
        {
        }

        await using (await rig.ConnectAsync())
        {
        }

        // The third failure reaches the limit.
        await Assert.ThrowsAsync<AuthenticationFailedException>(() => rig.ConnectAsync("wrong"));
        await Assert.ThrowsAsync<AuthenticationFailedException>(() => rig.ConnectAsync());
        Assert.Equal([null, "1 public key refused", null, "backing off"], Denied(rig).Select(a => a.Detail));
    }

    [Fact]
    public async Task AKeyQueryAloneOpensNoSessionAndAGoodKeyLogsInOnce()
    {
        await using var rig = new SshRig(OneConnection);
        await using (SftpClient client = await rig.ConnectAsync(password: null, key: rig.ClientKey))
        {
            await client.GetEntryAsync(".");
        }

        Assert.Equal(["login alice"], rig.Events);
    }

    [Fact]
    public async Task ConnectionsPerAddressAreLimited()
    {
        await using var rig = new SshRig(new TransferLimits { MaxConnectionsPerAddress = 1 });
        await using SftpClient first = await rig.ConnectAsync();
        await Assert.ThrowsAnyAsync<Exception>(() => rig.ConnectAsync());
        Assert.Contains(rig.Audit, a => a is { Action: AuditAction.Connect, Outcome: AuditOutcome.Denied });
        await first.GetEntryAsync(".");
    }

    [Fact]
    public async Task ConnectionsThatNeverLogInDoNotTurnOthersAwayBeforeTheLimit()
    {
        await using var rig = new SshRig(new TransferLimits { MaxConnectionsPerAddress = 64 });
        var silent = new List<Socket>();
        try
        {
            for (int i = 0; i < 60; i++)
            {
                var socket = new Socket(SocketType.Stream, ProtocolType.Tcp);
                silent.Add(socket);
                await socket.ConnectAsync(IPAddress.Loopback, rig.Port);
            }

            for (int i = 0; i < 5; i++)
            {
                await using SftpClient client = await rig.ConnectAsync();
            }
        }
        finally
        {
            silent.ForEach(s => s.Dispose());
        }
    }

    [Fact]
    public async Task ExecAndOtherSubsystemsAreRefused()
    {
        await using var rig = new SshRig();
        (SshConnection connection, _) = await rig.ConnectSshAsync();
        await using (connection)
        {
            await Assert.ThrowsAsync<SshRequestRefusedException>(async () => await connection.ExecuteAsync("id"));
            await Assert.ThrowsAsync<SshRequestRefusedException>(async () => await connection.OpenSubsystemAsync("netconf"));
            await Assert.ThrowsAsync<SshRequestRefusedException>(async () => await connection.OpenSubsystemAsync("SFTP"));
            Assert.NotEmpty(rig.SshAudit);
        }
    }

    [Fact]
    public async Task TraversalIsRefused()
    {
        await using var rig = new SshRig();
        await using SftpClient client = await rig.ConnectAsync();
        foreach (string path in new[] { "../bob/secret", "/../../etc/passwd", "a/../../b", "..\\..\\x" })
        {
            await Assert.ThrowsAsync<PermissionDeniedException>(() => DownloadAsync(client, path));
            await Assert.ThrowsAsync<PermissionDeniedException>(() => client.UploadAsync(Bytes("x"), path));
        }

        Assert.Contains(rig.Audit, a => a is { Action: AuditAction.ResolvePath, Outcome: AuditOutcome.Denied });
        Assert.DoesNotContain(rig.Events, e => e.StartsWith("upload", StringComparison.Ordinal));
    }

    [Fact]
    public async Task AReadOnlyUserCannotWrite()
    {
        var storage = Storage.Memory();
        var users = CallbackAuthenticator.Passwords((name, _) => new User(name, storage) { Permissions = Permissions.Read | Permissions.List });
        await using var rig = new SshRig(authenticator: users);
        await using SftpClient client = await rig.ConnectAsync();
        await Assert.ThrowsAsync<PermissionDeniedException>(() => client.UploadAsync(Bytes("x"), "f"));
        await Assert.ThrowsAsync<PermissionDeniedException>(() => client.CreateDirectoryAsync("d"));
        Assert.Contains(rig.Audit, a => a is { Outcome: AuditOutcome.Denied, Path: "/f" });
        Assert.DoesNotContain(rig.Events, e => e.StartsWith("upload", StringComparison.Ordinal));
    }

    // Starts an upload that stays open, and returns once the server holds some of it.
    private static async Task<(SshSession Channel, SftpClient Client, Task Upload, StallingStream Source)> StallUploadAsync(SshConnection connection)
    {
        SshSession channel = await connection.OpenSubsystemAsync("sftp");
        SftpClient client = await SftpClient.ConnectAsync(channel.StandardOutput, channel.StandardInput);
        var source = new StallingStream(200_000);
        Task upload = client.UploadAsync(source, "cut");
        await source.Stalled.WaitAsync(TimeSpan.FromSeconds(10));

        // Requests are answered in order, so the writes before this one have reached the server.
        await client.GetEntryAsync(".");
        return (channel, client, upload, source);
    }

    private static async Task AssertNothingCommittedAsync(SshRig rig)
    {
        await using SftpClient check = await rig.ConnectAsync();
        Assert.DoesNotContain(await check.ListAsync("."), e => e.Name == "cut");
        Assert.DoesNotContain(rig.Events, e => e.StartsWith("upload", StringComparison.Ordinal));
        Assert.Contains(rig.Audit, a => a is { Action: AuditAction.Upload, Path: "/cut" } && a.Outcome != AuditOutcome.Succeeded);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task AnUploadCutOffIsNotCommittedAndEverythingIsReleased(bool killConnection)
    {
        await using var rig = new SshRig(OneConnection);
        (SshConnection connection, System.Net.Sockets.Socket socket) = await rig.ConnectSshAsync();
        (SshSession channel, SftpClient client, Task upload, StallingStream source) = await StallUploadAsync(connection);
        if (killConnection)
        {
            socket.Dispose();
        }
        else
        {
            // The channel closes with the handle still open; the server sees the input end.
            await channel.DisposeAsync();
        }

        await Assert.ThrowsAnyAsync<Exception>(async () =>
        {
            source.Release();
            await upload;
        });
        await client.DisposeAsync();
        await connection.DisposeAsync();

        // With one connection and one session allowed, a login works only once both have been given back.
        await SshRig.EventuallyAsync(() => rig.TryConnect(), "the connection and the session to be free");
        await Task.Delay(100);
        await AssertNothingCommittedAsync(rig);
    }

    [Fact]
    public async Task AKilledClientReleasesItsLeaseAndSessionOnce()
    {
        await using var rig = new SshRig(new TransferLimits { MaxConnections = 2, MaxSessionsPerUser = 2 });
        await using SftpClient staying = await rig.ConnectAsync();
        (SshConnection killed, System.Net.Sockets.Socket socket) = await rig.ConnectSshAsync();
        socket.Dispose();
        await killed.DisposeAsync();

        SftpClient? next = null;
        await SshRig.EventuallyAsync(() => (next = rig.TryOpen()) is not null, "the killed client's place to be free");
        await using (next!)
        {
            // Released once, not twice: there is room for one, not two.
            await Assert.ThrowsAnyAsync<Exception>(() => rig.ConnectAsync());
        }
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task TheIdleTimeoutEndsASilentConnection(bool withChannel)
    {
        await using var rig = new SshRig(OneConnection, settings => settings with { IdleTimeout = TimeSpan.FromMilliseconds(500) });
        (SshConnection connection, _) = await rig.ConnectSshAsync();
        await using (connection)
        {
            if (withChannel)
            {
                SshSession channel = await connection.OpenSubsystemAsync("sftp");
                SftpClient client = await SftpClient.ConnectAsync(channel.StandardOutput, channel.StandardInput);
                await client.GetEntryAsync(".");
                // Silent from here: the server ends the channel by itself, and says so with a failed exit status.
                SshExit exit = await channel.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(10));
                Assert.NotEqual(0, exit.Status);
                await Assert.ThrowsAnyAsync<Exception>(() => client.GetEntryAsync("."));
            }

            await Task.Delay(1500);
            await using SftpClient next = await rig.ConnectAsync();
            await next.GetEntryAsync(".");
        }
    }

    [Fact]
    public async Task StoppingEndsIdleSessions()
    {
        await using var rig = new SshRig();
        await using SftpClient client = await rig.ConnectAsync();
        (SshConnection bare, _) = await rig.ConnectSshAsync();
        await using (bare)
        {
            await client.GetEntryAsync(".");

            using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            var clock = System.Diagnostics.Stopwatch.StartNew();
            await rig.Server.StopAsync(limit.Token);

            Assert.True(clock.Elapsed < TimeSpan.FromSeconds(10), $"Stopping took {clock.Elapsed}.");
            await Assert.ThrowsAnyAsync<Exception>(() => client.GetEntryAsync("."));
            await Assert.ThrowsAnyAsync<Exception>(async () => await bare.OpenSubsystemAsync("sftp"));
            await Assert.ThrowsAnyAsync<Exception>(() => rig.ConnectAsync());
        }
    }

    [Fact]
    public async Task StoppingLetsAnUploadFinish()
    {
        await using var rig = new SshRig();
        (SshConnection connection, _) = await rig.ConnectSshAsync();
        await using (connection)
        {
            (_, SftpClient client, Task upload, StallingStream source) = await StallUploadAsync(connection);
            Task stopping = rig.Server.StopAsync();
            await Task.Delay(200);
            Assert.False(stopping.IsCompleted);

            source.Release();
            await upload;
            await stopping.WaitAsync(TimeSpan.FromSeconds(10));
            await client.DisposeAsync();
            Assert.Equal(["upload /cut"], rig.Events.Where(e => e.StartsWith("upload", StringComparison.Ordinal)));
        }
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task StoppingCutsOffAnUploadThatDoesNotFinish(bool dispose)
    {
        await using var rig = new SshRig();
        (SshConnection connection, _) = await rig.ConnectSshAsync();
        await using (connection)
        {
            (_, SftpClient client, Task upload, _) = await StallUploadAsync(connection);
            using var limit = new CancellationTokenSource(TimeSpan.FromMilliseconds(200));
            Task stopping = dispose ? rig.Server.DisposeAsync().AsTask() : rig.Server.StopAsync(limit.Token);
            await stopping.WaitAsync(TimeSpan.FromSeconds(10));
            await Assert.ThrowsAnyAsync<Exception>(() => upload.WaitAsync(TimeSpan.FromSeconds(10)));
            await client.DisposeAsync();

            Assert.DoesNotContain(rig.Events, e => e.StartsWith("upload", StringComparison.Ordinal));
            Assert.Contains(rig.Audit, a => a is { Action: AuditAction.Upload, Path: "/cut" } && a.Outcome != AuditOutcome.Succeeded);
        }
    }

    [Theory]
    [InlineData("unknown")]
    [InlineData("changed")]
    [InlineData("refused")]
    public async Task TheClientRefusesAHostKeyItWasNotToldToTrust(string how)
    {
        await using var rig = new SshRig();
        using var other = SshRig.NewKey();
        string known = Path.GetTempFileName();
        try
        {
            ISshHostKeyVerifier verifier = how switch
            {
                "unknown" => SshHostKeyVerifiers.KnownHosts(known),
                "changed" => SshHostKeyVerifiers.PublicKey(SshPublicKey.FromPublicKeyInfo(other.PublicKey)),
                _ => new Refusing(),
            };

            await Assert.ThrowsAnyAsync<SshHostKeyException>(() => SftpClient.ConnectAsync(rig.Connection() with { HostKeyVerifier = verifier }));
            Assert.DoesNotContain(rig.Audit, a => a.Action == AuditAction.Login);
        }
        finally
        {
            File.Delete(known);
        }
    }

    private sealed class Refusing : ISshHostKeyVerifier
    {
        public ValueTask<SshHostKeyDecision> VerifyAsync(SshHostKeyContext context, CancellationToken cancellationToken) =>
            new(new SshHostKeyDecision(SshHostKeyStatus.Unknown));
    }

    [Fact]
    public async Task DisposingTheClientClosesTheConnectionItOpenedEvenMidUpload()
    {
        await using var rig = new SshRig(OneConnection);
        SftpClient client = await rig.ConnectAsync();
        var source = new StallingStream(200_000);
        Task upload = client.UploadAsync(source, "cut");
        await source.Stalled.WaitAsync(TimeSpan.FromSeconds(10));

        await client.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(10));
        source.Release();
        await Assert.ThrowsAnyAsync<Exception>(() => upload.WaitAsync(TimeSpan.FromSeconds(10)));

        await SshRig.EventuallyAsync(() => rig.TryConnect(), "the connection to be free");
    }

    [Fact]
    public async Task TheClientUsesItsStorageAsGivenAndTheLoginNameOnlyWhereAsked()
    {
        await using var rig = new SshRig();
        await using SftpClient client = await rig.ConnectAsync();
        await client.UploadAsync(Bytes("mine"), "f");
        var local = Storage.Memory();
        await client.DownloadAsync("f", local, "copy");
        var named = Storage.Memory("{user}");
        await client.DownloadAsync("f", named, "copy");

        Assert.NotNull(await local.Resolve("alice").Store.StatAsync(VirtualPath.Parse("/copy")));
        Assert.NotNull(await named.Resolve("alice").Store.StatAsync(VirtualPath.Parse("/alice/copy")));
    }

    [Fact]
    public void AServerNeedsAHostAndAHostKey()
    {
        Assert.Throws<ArgumentException>(() => SftpServer.Start(new SftpServerSettings()));
    }

    [Theory]
    [InlineData(1, true)]
    [InlineData(0, false)]
    public async Task ASecurityKeyLogsInOnlyWhenItsUserTouchedIt(byte flags, bool accepted)
    {
        // A software key stands in for the authenticator and signs what PROTOCOL.u2f has one sign.
        using ECDsa device = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        ECParameters point = device.ExportParameters(includePrivateParameters: false);
        using var blob = new SshWriter();
        blob.WriteString("sk-ecdsa-sha2-nistp256@openssh.com");
        blob.WriteString("nistp256");
        blob.WriteString((byte[])[4, .. point.Q.X!, .. point.Q.Y!]);
        blob.WriteString("ssh:");
        SshPublicKey publicKey = SshPublicKey.Parse(blob.ToArray());
        var user = new StaticUser("alice", Storage.Memory())
        {
            AuthorizedKeys = ["sk-ecdsa-sha2-nistp256@openssh.com " + Convert.ToBase64String(publicKey.Blob.Span)],
        };
        await using var rig = new SshRig(authenticator: new StaticUserProvider([user]));

        Assert.Equal(accepted, await SignInWithSecurityKeyAsync(rig, device, publicKey, flags));

        if (accepted)
        {
            await SshRig.EventuallyAsync(() => rig.Events.Contains("login alice"), "the login");
        }
        else
        {
            await SshRig.EventuallyAsync(() => rig.Audit.Any(a => a.Action == AuditAction.Login), "the refusal");
            AuditEvent refused = Assert.Single(rig.Audit, a => a.Action == AuditAction.Login);
            Assert.NotEqual(AuditOutcome.Succeeded, refused.Outcome);
            Assert.DoesNotContain("login alice", rig.Events);
        }
    }

    // The SSH library's own client cannot sign with a security key, so its protocol engine is driven here.
    private static async Task<bool> SignInWithSecurityKeyAsync(SshRig rig, ECDsa device, SshPublicKey publicKey, byte flags)
    {
        using var unused = (IDisposable)SshRig.NewKey();
        using var engine = SshEngine.CreateClient(new SshClientEngineOptions
        {
            UserName = "alice",
            Algorithms = SshAlgorithms.Default(SshRole.Client),
            Credentials = [new SshPublicKeyCredential((ISigningKey)unused, publicKey)],
        });
        using var tcp = new TcpClient();
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        await tcp.ConnectAsync(IPAddress.Loopback, rig.Port, limit.Token);
        NetworkStream stream = tcp.GetStream();
        byte[] buffer = new byte[32 * 1024];
        var clock = Stopwatch.StartNew();
        engine.Start(clock.Elapsed);
        while (true)
        {
            // Input that arrived while the engine waited for an answer is taken up again, as its driver does, and what that
            // brings is handled before more is read.
            if (!engine.IsInputPaused)
            {
                engine.Receive([], clock.Elapsed);
            }

            if (engine.TryReadEvent(out SshEvent? next))
            {
                switch (next)
                {
                    case HostKeyVerificationRequired:
                        engine.AcceptHostKey();
                        break;
                    case SignatureRequired signature:
                        engine.ProvideSignature(SecurityKeySignature(device, signature.Data.Span, flags));
                        break;
                    case Authenticated:
                        return true;
                    case ConnectionClosed:
                        return false;
                }

                continue;
            }

            if (engine.Output.Length > 0)
            {
                int count = engine.Output.Length;
                await stream.WriteAsync(engine.Output.ToArray(), limit.Token);
                engine.ConsumeOutput(count);
            }

            int read = await stream.ReadAsync(buffer, limit.Token);
            if (read == 0)
            {
                return false;
            }

            engine.Receive(buffer.AsSpan(0, read), clock.Elapsed);
        }
    }

    private static byte[] SecurityKeySignature(ECDsa device, ReadOnlySpan<byte> data, byte flags)
    {
        // SHA-256 of the application, the flags, a counter of zero and SHA-256 of the data.
        byte[] signed = new byte[32 + 1 + 4 + 32];
        SHA256.HashData("ssh:"u8, signed);
        signed[32] = flags;
        SHA256.HashData(data, signed.AsSpan(37));
        byte[] raw = device.SignData(signed, HashAlgorithmName.SHA256);
        using var numbers = new SshWriter();
        numbers.WriteMpint(raw.AsSpan(0, 32));
        numbers.WriteMpint(raw.AsSpan(32));
        using var signature = new SshWriter();
        signature.WriteString("sk-ecdsa-sha2-nistp256@openssh.com");
        signature.WriteString(numbers.ToArray());
        signature.WriteByte(flags);
        signature.WriteUInt32(0);
        return signature.ToArray();
    }
}
