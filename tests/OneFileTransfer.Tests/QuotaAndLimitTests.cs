using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Auditing;
using RecursiveAI.OneFileTransfer.Limits;
using RecursiveAI.OneFileTransfer.Sessions;
using RecursiveAI.OneFileTransfer.Stores;
using RecursiveAI.OneFileTransfer.Users;
using static OneFileTransfer.Tests.Rig;

namespace OneFileTransfer.Tests;

public class QuotaAndLimitTests
{
    [Fact]
    public async Task QuotaCutsAnUploadOffMidStream()
    {
        var rig = new Rig { Quota = 100 };
        await rig.SeedAsync("alice/existing", new string('x', 60));
        await using TransferSession session = await rig.LoginAsync();
        await using FileUpload upload = await session.OpenUploadAsync(P("f"));
        await upload.WriteAsync(new byte[30]);

        await Assert.ThrowsAsync<QuotaExceededException>(async () => await upload.WriteAsync(new byte[11]));

        Assert.Equal(60, rig.Store.UsedBytes);
        Assert.False(await rig.ExistsAsync("alice/f"));
        Assert.Contains(rig.Audit, a => a is { Action: AuditAction.Upload, Outcome: AuditOutcome.Denied, Detail: "quota exceeded" });
        Assert.Equal(new SpaceUsage(60, 100), await session.GetSpaceAsync());
    }

    [Fact]
    public async Task ParallelUploadsShareTheQuotaAndReplacingFreesIt()
    {
        var rig = new Rig { Quota = 100 };
        await using TransferSession one = await rig.LoginAsync();
        await using TransferSession two = await rig.LoginAsync();
        await using (FileUpload a = await one.OpenUploadAsync(P("a")))
        await using (FileUpload b = await two.OpenUploadAsync(P("b")))
        {
            await a.WriteAsync(new byte[60]);
            await Assert.ThrowsAsync<QuotaExceededException>(async () => await b.WriteAsync(new byte[60]));
            await a.CompleteAsync();
        }

        // Replacing a file needs room only for its growth; appending counts the kept bytes once.
        await UploadAsync(one, "a", new string('y', 100));
        await Assert.ThrowsAsync<QuotaExceededException>(() => UploadAsync(one, "a", "z", new UploadOptions { Append = true }));
        await Assert.ThrowsAsync<QuotaExceededException>(async () => await one.CopyAsync(P("a"), P("c")));
        await one.DeleteFileAsync(P("a"));
        await UploadAsync(one, "c", new string('z', 100));
        await one.RenameAsync(P("c"), P("d"));
        Assert.Equal(100, (await one.GetSpaceAsync()).UsedBytes);
    }

    [Fact]
    public async Task TheCommitCheckCatchesWhatReservationsCouldNot()
    {
        var rig = new Rig { Quota = 100 };
        await rig.SeedAsync("alice/a", new string('x', 90));
        await using TransferSession session = await rig.LoginAsync();
        await using FileUpload replacement = await session.OpenUploadAsync(P("a"));
        await replacement.WriteAsync(new byte[95]);

        // The file being replaced goes away and its room is taken.
        await session.DeleteFileAsync(P("a"));
        await UploadAsync(session, "b", new string('b', 90));

        await Assert.ThrowsAsync<QuotaExceededException>(async () => await replacement.CompleteAsync());
        Assert.Equal(90, rig.Store.UsedBytes);
    }

    [Fact]
    public async Task FilesOverTheSizeLimitAreRefused()
    {
        var rig = new Rig(new TransferLimits { MaxFileBytes = 10 });
        await using TransferSession session = await rig.LoginAsync();
        await Assert.ThrowsAsync<LimitExceededException>(() => UploadAsync(session, "f", new string('x', 11)));
        string id = await session.CreateMultipartUploadAsync(P("m"));
        await session.UploadPartAsync(P("m"), id, 1, new MemoryStream(new byte[8]));
        await Assert.ThrowsAsync<LimitExceededException>(async () => await session.UploadPartAsync(P("m"), id, 2, new MemoryStream(new byte[3])));
        await session.UploadPartAsync(P("m"), id, 1, new MemoryStream(new byte[10]));
        Assert.Equal(10, rig.Store.UsedBytes);
    }

    [Fact]
    public async Task MultipartCompletionCommitsOnceUnderQuotaAndHook()
    {
        bool accept = true;
        var rig = new Rig(preCommit: e => new(accept)) { Quota = 100 };
        await using TransferSession session = await rig.LoginAsync();
        string id = await session.CreateMultipartUploadAsync(P("m"));
        UploadPart two = await session.UploadPartAsync(P("m"), id, 2, new MemoryStream("world"u8.ToArray()));
        UploadPart one = await session.UploadPartAsync(P("m"), id, 1, new MemoryStream("hello "u8.ToArray()));
        Assert.False(await rig.ExistsAsync("alice/m"));
        await Assert.ThrowsAsync<QuotaExceededException>(async () => await session.UploadPartAsync(P("m"), id, 3, new MemoryStream(new byte[90])));
        await Assert.ThrowsAsync<TransferProtocolException>(async () => await session.CompleteMultipartUploadAsync(P("m"), id, [two, one]));

        // The id is bound to its path, and to the user's root.
        await Assert.ThrowsAsync<PathNotFoundException>(async () => await session.ListPartsAsync(P("other"), id));
        await using (TransferSession bob = await rig.LoginAsync("bob"))
        {
            await Assert.ThrowsAsync<PathNotFoundException>(async () => await bob.CompleteMultipartUploadAsync(P("m"), id, [one, two]));
            await Assert.ThrowsAsync<PathNotFoundException>(async () => await bob.AbortMultipartUploadAsync(P("m"), id));
        }

        await session.CompleteMultipartUploadAsync(P("m"), id, [one, two]);
        Assert.Equal("hello world", await rig.ReadAsync("alice/m"));
        Assert.Equal(["upload /m"], rig.EventsOf("upload"));
        Assert.Equal(11, rig.Store.UsedBytes);
        await Assert.ThrowsAsync<PathNotFoundException>(async () => await session.ListPartsAsync(P("m"), id));

        // All reservations are gone: the rest of the quota is usable.
        await UploadAsync(session, "rest", new string('r', 89));
        await session.DeleteFileAsync(P("rest"));

        accept = false;
        string rejected = await session.CreateMultipartUploadAsync(P("n"));
        UploadPart part = await session.UploadPartAsync(P("n"), rejected, 1, new MemoryStream(new byte[5]));
        await Assert.ThrowsAsync<UploadRejectedException>(async () => await session.CompleteMultipartUploadAsync(P("n"), rejected, [part]));
        Assert.False(await rig.ExistsAsync("alice/n"));
        Assert.Equal(11, rig.Store.UsedBytes);
        Assert.Single(rig.EventsOf("upload"), "upload /m");
    }

    [Fact]
    public async Task PendingUploadsAreBounded()
    {
        var rig = new Rig(new TransferLimits { MaxPendingUploadsPerUser = 2, MaxOpenTransfersPerSession = 2 });
        await using TransferSession session = await rig.LoginAsync();
        await session.CreateMultipartUploadAsync(P("a"));
        FileUpload suspended = await session.OpenUploadAsync(P("b"));
        await suspended.SuspendAsync();
        await Assert.ThrowsAsync<LimitExceededException>(async () => await session.CreateMultipartUploadAsync(P("c")));
        FileUpload another = await session.OpenUploadAsync(P("d"));
        await Assert.ThrowsAsync<LimitExceededException>(async () => await another.SuspendAsync());

        await using FileUpload first = await session.OpenUploadAsync(P("e"));
        await using FileUpload second = await session.OpenUploadAsync(P("f"));
        await Assert.ThrowsAsync<LimitExceededException>(async () => await session.OpenUploadAsync(P("g")));
    }

    [Fact]
    public async Task RepeatedFailuresBackOffEvenWithTheRightPassword()
    {
        var rig = new Rig();
        for (int i = 0; i < 5; i++)
        {
            AuthenticationFailedException wrong = await FailAsync(rig, "alice", "wrong", "10.0.0.1");
            Assert.Null(wrong.RetryAfter);
        }

        AuthenticationFailedException blocked = await FailAsync(rig, "alice", Password, "10.0.0.1");
        Assert.Equal(TimeSpan.FromSeconds(1), blocked.RetryAfter);

        // Another address is not affected.
        await using (await rig.Host.LoginAsync(new PasswordCredential("alice", Password), Connection("10.0.0.2")))
        {
        }

        // After the wait, one more failure doubles it, and a success does not reset it.
        rig.Time.Now += TimeSpan.FromSeconds(1);
        await FailAsync(rig, "alice", "wrong", "10.0.0.1");
        Assert.Equal(TimeSpan.FromSeconds(2), (await FailAsync(rig, "alice", Password, "10.0.0.1")).RetryAfter);
        rig.Time.Now += TimeSpan.FromSeconds(2);
        await using (await rig.Host.LoginAsync(new PasswordCredential("alice", Password), Connection("10.0.0.1")))
        {
        }

        await FailAsync(rig, "alice", "wrong", "10.0.0.1");
        Assert.Equal(TimeSpan.FromSeconds(4), (await FailAsync(rig, "alice", Password, "10.0.0.1")).RetryAfter);

        // Forgotten after a quiet spell.
        rig.Time.Now += TimeSpan.FromMinutes(16);
        await FailAsync(rig, "alice", "wrong", "10.0.0.1");
        await using (await rig.Host.LoginAsync(new PasswordCredential("alice", Password), Connection("10.0.0.1")))
        {
        }

        Assert.DoesNotContain(rig.Audit, a => a.ToString().Contains(Password, StringComparison.Ordinal));
        Assert.Contains(rig.Audit, a => a is { Action: AuditAction.Login, Detail: "backing off" });
    }

    [Fact]
    public async Task GuessingOneNameFromManyAddressesIsSlowed()
    {
        var rig = new Rig();
        for (int i = 0; i < 50; i++)
        {
            await FailAsync(rig, "alice", "wrong", $"10.0.1.{i}");
        }

        Assert.NotNull((await FailAsync(rig, "ALICE", "wrong", "10.0.2.1")).RetryAfter);
    }

    [Fact]
    public async Task ParallelAttemptsDoNotGetExtraGuesses()
    {
        var release = new TaskCompletionSource();
        int checkedCount = 0;
        var host = new TransferHost(new TransferHostSettings
        {
            Authenticator = new CallbackAuthenticator(async (_, _, _) =>
            {
                Interlocked.Increment(ref checkedCount);
                await release.Task;
                return null;
            }),
        });
        Task<TransferSession>[] attempts = Enumerable.Range(0, 100)
            .Select(_ => host.LoginAsync(new PasswordCredential("alice", "guess"), Connection()).AsTask())
            .ToArray();
        release.SetResult();
        // Those that had to wait met the back-off, and those beyond the room for waiting were told the server is busy.
        foreach (Task<TransferSession> attempt in attempts)
        {
            await Assert.ThrowsAnyAsync<FileTransferException>(() => attempt);
        }

        Assert.Equal(16, checkedCount);
    }

    [Fact]
    public async Task AccessKeysReturnTheSecretAndCountBadSignatures()
    {
        var key = new AccessKey("TESTKEYID", "test-secret-not-real", new User("alice", Storage.Memory()));
        var audit = new List<AuditEvent>();
        var host = new TransferHost(new TransferHostSettings
        {
            Authenticator = new CallbackAuthenticator((_, _, _) => new((User?)null), (id, _) => new(id == key.AccessKeyId ? key : null)),
            Audit = audit.Add,
        });
        var connection = new TransferConnection("s3", new System.Net.IPEndPoint(System.Net.IPAddress.Loopback, 1), true) { IsRequestScoped = true };

        using (AccessKeyLogin login = await host.BeginAccessKeyLoginAsync("TESTKEYID", connection))
        {
            Assert.Equal("test-secret-not-real", login.SecretAccessKey);
            await using TransferSession session = await login.AcceptAsync();
        }

        Assert.Empty(audit);
        await Assert.ThrowsAsync<AuthenticationFailedException>(async () => await host.BeginAccessKeyLoginAsync("OTHER", connection));
        for (int i = 0; i < 4; i++)
        {
            // Disposed without a verdict: counts as a failure.
            using AccessKeyLogin login = await host.BeginAccessKeyLoginAsync("TESTKEYID", connection);
        }

        AuthenticationFailedException blocked = await Assert.ThrowsAsync<AuthenticationFailedException>(async () => await host.BeginAccessKeyLoginAsync("TESTKEYID", connection));
        Assert.NotNull(blocked.RetryAfter);
        Assert.DoesNotContain(audit, a => a.ToString().Contains("test-secret", StringComparison.Ordinal));
    }

    [Fact]
    public async Task ConnectionsAndSessionsAreBounded()
    {
        var rig = new Rig(new TransferLimits { MaxConnections = 3, MaxConnectionsPerAddress = 2, MaxSessionsPerUser = 1 });
        IDisposable first = rig.Host.OpenConnection(Connection());
        using IDisposable second = rig.Host.OpenConnection(Connection());
        Assert.Throws<LimitExceededException>(() => rig.Host.OpenConnection(Connection()));
        using IDisposable third = rig.Host.OpenConnection(Connection("10.0.0.9"));
        Assert.Throws<LimitExceededException>(() => rig.Host.OpenConnection(Connection("10.0.0.10")));
        first.Dispose();
        first.Dispose();
        using IDisposable fourth = rig.Host.OpenConnection(Connection());

        TransferSession session = await rig.LoginAsync();
        await Assert.ThrowsAsync<LimitExceededException>(() => rig.LoginAsync());
        await session.DisposeAsync();
        await (await rig.LoginAsync()).DisposeAsync();
        await Assert.ThrowsAsync<ObjectDisposedException>(async () => await session.ListAsync(VirtualPath.Root));
    }

    private static async Task<AuthenticationFailedException> FailAsync(Rig rig, string user, string password, string address) =>
        await Assert.ThrowsAsync<AuthenticationFailedException>(async () => await rig.Host.LoginAsync(new PasswordCredential(user, password), Connection(address)));
}
