using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using OneFileTransfer.Tests.As2;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.As2;
using RecursiveAI.OneFileTransfer.Auditing;
using RecursiveAI.OneFileTransfer.Ftp;
using RecursiveAI.OneFileTransfer.S3;
using RecursiveAI.OneFileTransfer.Sessions;
using RecursiveAI.OneFileTransfer.Sftp;
using RecursiveAI.OneFileTransfer.Stores;
using RecursiveAI.OneFileTransfer.Users;
using RecursiveAI.OneFileTransfer.WebDav;

namespace OneFileTransfer.Tests;

/// <summary>An application ending a user's open sessions, seen from the core and from each protocol with a transfer running.</summary>
public sealed class EndSessionsTests
{
    private static readonly TimeSpan Patience = TimeSpan.FromSeconds(20);

    [Fact]
    public async Task AnEndedSessionRefusesFurtherWorkAndPublishesNothing()
    {
        var rig = new Rig();
        await rig.SeedAsync("alice/old", "old content");
        await using TransferSession session = await rig.LoginAsync();
        await using TransferSession other = await rig.LoginAsync("bob");
        FileUpload upload = await session.OpenUploadAsync(Rig.P("new"));
        await upload.WriteAsync("half"u8.ToArray());
        FileDownload download = await session.OpenDownloadAsync(Rig.P("old"));
        await using Stream content = await download.OpenReadAsync();

        Assert.Equal(1, await rig.Host.EndSessionsAsync("alice"));

        Assert.True(session.Ended.IsCancellationRequested);
        Assert.False(other.Ended.IsCancellationRequested);
        await Assert.ThrowsAsync<PermissionDeniedException>(async () => await upload.WriteAsync("more"u8.ToArray()));
        await Assert.ThrowsAsync<PermissionDeniedException>(async () => await upload.CompleteAsync());
        await Assert.ThrowsAsync<PermissionDeniedException>(async () => await content.ReadExactlyAsync(new byte[3]));
        await Assert.ThrowsAsync<PermissionDeniedException>(async () => await session.DeleteFileAsync(Rig.P("old")));
        await Assert.ThrowsAsync<PermissionDeniedException>(async () => await session.StatAsync(Rig.P("old")));
        Assert.False(await rig.ExistsAsync("alice/new"));
        Assert.Empty(rig.EventsOf("upload"));
        AuditEvent audited = Assert.Single(rig.Audit, a => a.Action == AuditAction.EndSession);
        Assert.Equal("alice", audited.UserName);
        Assert.Equal(session.Connection.ConnectionId, audited.ConnectionId);

        // Nothing is left of it, and the user's next login is an ordinary one.
        await session.DisposeAsync();
        Assert.Equal(0, await rig.Host.EndSessionsAsync("alice"));
        Assert.Equal(2, rig.Audit.Count(a => a.Action == AuditAction.EndSession));
        await using TransferSession again = await rig.LoginAsync();
        await Rig.UploadAsync(again, "new", "whole");
    }

    [Fact]
    public async Task ALoginThatWasStillBeingCheckedOpensNothing()
    {
        var checking = new TaskCompletionSource();
        var answer = new TaskCompletionSource();
        var store = new MemoryFileStore();
        var host = new TransferHost(new TransferHostSettings
        {
            Authenticator = new CallbackAuthenticator(async (credential, _, _) =>
            {
                checking.TrySetResult();
                await answer.Task;
                return new User(credential.UserName!, Storage.Custom(store));
            }),
        });

        Task<TransferSession> login = host.LoginAsync(new PasswordCredential("alice", "x"), Rig.Connection()).AsTask();
        await checking.Task.WaitAsync(Patience);
        await host.EndSessionsAsync("alice");
        answer.SetResult();

        await Assert.ThrowsAsync<AuthenticationFailedException>(() => login);
        await using TransferSession next = await host.LoginAsync(new PasswordCredential("alice", "x"), Rig.Connection());
    }

    [Fact]
    public async Task TheCallReturnsOnlyWhenNothingMoreWillBeStored()
    {
        var store = new GatedStore();
        var rig = new Rig();
        rig.UseStorage(Storage.Custom(store));
        await using TransferSession session = await rig.LoginAsync();
        FileUpload upload = await session.OpenUploadAsync(Rig.P("f"));
        Task<FileEntry> committing = upload.CompleteAsync().AsTask();
        await store.Committing.Task.WaitAsync(Patience);

        Task<int> ending = rig.Host.EndSessionsAsync("alice").AsTask();
        await Task.Delay(100);
        Assert.False(ending.IsCompleted);
        store.Release.SetResult();

        Assert.Equal(1, await ending.WaitAsync(Patience));
        await committing;
    }

    [Fact]
    public async Task ARecursiveDeleteStopsWhereItIs()
    {
        var store = new HeldStore();
        var rig = new Rig();
        rig.UseStorage(Storage.Custom(store));
        await using TransferSession session = await rig.LoginAsync();
        await session.CreateDirectoryAsync(Rig.P("d"));
        foreach (string name in new[] { "d/a", "d/b", "d/c" })
        {
            await Rig.UploadAsync(session, name, "x");
        }

        store.Hold("delete");
        Task deleting = session.DeleteDirectoryAsync(Rig.P("d"), recursive: true).AsTask();
        await store.Held.WaitAsync(Patience);
        Task<int> ending = rig.Host.EndSessionsAsync("alice").AsTask();
        Assert.False(ending.IsCompleted);
        store.Release();

        await ending.WaitAsync(Patience);
        await Assert.ThrowsAsync<PermissionDeniedException>(() => deleting.WaitAsync(Patience));
        Assert.Equal(["delete"], store.Changes);
    }

    [Theory]
    [InlineData("delete file", "delete")]
    [InlineData("delete directory", "delete directory")]
    [InlineData("create directory", "create")]
    [InlineData("rename", "move")]
    [InlineData("copy", "copy")]
    [InlineData("copy directory", "create")]
    [InlineData("set time", "time")]
    public async Task TheCallWaitsForAChangeTheStoreIsMaking(string operation, string held)
    {
        var store = new HeldStore();
        var rig = new Rig();
        rig.UseStorage(Storage.Custom(store));
        await using TransferSession session = await rig.LoginAsync();
        await session.CreateDirectoryAsync(Rig.P("empty"));
        await session.CreateDirectoryAsync(Rig.P("full"));
        await Rig.UploadAsync(session, "full/f", "x");
        await Rig.UploadAsync(session, "f", "x");

        store.Hold(held);
        Task changing = operation switch
        {
            "delete file" => session.DeleteFileAsync(Rig.P("f")).AsTask(),
            "delete directory" => session.DeleteDirectoryAsync(Rig.P("empty")).AsTask(),
            "create directory" => session.CreateDirectoryAsync(Rig.P("new")).AsTask(),
            "rename" => session.RenameAsync(Rig.P("f"), Rig.P("g")).AsTask(),
            "copy" => session.CopyAsync(Rig.P("f"), Rig.P("g")).AsTask(),
            "copy directory" => session.CopyAsync(Rig.P("full"), Rig.P("other")).AsTask(),
            _ => session.SetLastModifiedAsync(Rig.P("f"), DateTimeOffset.UnixEpoch).AsTask(),
        };
        await store.Held.WaitAsync(Patience);

        // With nothing to wait for, the task is complete as soon as it is returned.
        Task<int> ending = rig.Host.EndSessionsAsync("alice").AsTask();
        Assert.False(ending.IsCompleted);
        store.Release();

        await ending.WaitAsync(Patience);
        await Record.ExceptionAsync(() => changing.WaitAsync(Patience));
        Assert.Equal([held], store.Changes);
    }

    [Fact]
    public async Task TheCallWaitsForTheUndoingOfAHalfPublishedSet()
    {
        var store = new HeldStore();
        var rig = new Rig();
        rig.UseStorage(Storage.Custom(store));
        await using TransferSession session = await rig.LoginAsync();
        FileUpload first = await session.OpenUploadAsync(Rig.P("a"));
        FileUpload second = await session.OpenUploadAsync(Rig.P("b"));

        store.Hold("commit");
        Task completing = session.CompleteAllAsync([first, second]).AsTask();
        await store.Held.WaitAsync(Patience);
        Task<int> ending = rig.Host.EndSessionsAsync("alice").AsTask();

        // The first file is published, the second refused, and the first is then removed again.
        store.Hold("delete", release: true);
        await store.Held.WaitAsync(Patience);
        await Task.WhenAny(ending, Task.Delay(500));
        Assert.False(ending.IsCompleted);
        store.Release();

        await ending.WaitAsync(Patience);
        await Assert.ThrowsAsync<PermissionDeniedException>(() => completing.WaitAsync(Patience));
        Assert.Null(await store.StatAsync(VirtualPath.Parse("alice/a"), default));
    }

    [Fact]
    public async Task FtpUploadIsCutAndKeptAsAfterALostConnection()
    {
        await using var server = new FtpRig();
        await server.Rig.SeedAsync("alice/f", "the old content");
        using FtpProbe ftp = await server.LoginAsync();
        (TcpClient socket, Stream stream) = await ftp.BeginTransferAsync("STOR f");
        using (socket)
        {
            await stream.WriteAsync("new"u8.ToArray());
            await stream.FlushAsync();
            await Task.Delay(200);

            Assert.Equal(1, await server.Rig.Host.EndSessionsAsync("alice"));
            await ClosedAsync(stream);
        }

        await Assert.ThrowsAnyAsync<Exception>(async () => await ftp.ExpectAsync("NOOP", 200));
        Assert.Equal("the old content", await server.Rig.ReadAsync("alice/f"));
        Assert.Empty(server.Rig.EventsOf("upload"));
        using FtpProbe again = await server.LoginAsync();
        await again.UploadAsync("STOR f", "whole");
        Assert.Equal("whole", await server.Rig.ReadAsync("alice/f"));
    }

    [Fact]
    public async Task FtpDownloadIsCutShortAndAnIdleConnectionIsTold()
    {
        await using var server = new FtpRig();
        const int Size = 32 * 1024 * 1024;
        await server.Rig.SeedAsync("alice/big", new string('x', Size));
        using FtpProbe idle = await server.LoginAsync();
        using FtpProbe ftp = await server.LoginAsync();
        (TcpClient socket, Stream stream) = await ftp.BeginTransferAsync("RETR big");
        using (socket)
        {
            await stream.ReadExactlyAsync(new byte[1024]);

            Assert.Equal(2, await server.Rig.Host.EndSessionsAsync("alice"));
            Assert.True(await ClosedAsync(stream) < Size - 1024);
        }

        await idle.ExpectAsync(null, 421);
        Assert.DoesNotContain(server.Rig.Downloads, d => d.BytesRead == Size);
    }

    [Fact]
    public async Task SftpChannelEndsWithItsUploadUnpublished()
    {
        var rig = new Rig();
        await using RawSftp raw = await RawSftp.StartAsync(rig);
        byte[] handle = await raw.OpenAsync("f", OpenFlags.Write | OpenFlags.Create | OpenFlags.Truncate);
        Assert.Equal(StatusCode.Ok, await raw.WriteAsync(handle, 0, "partial"));

        Assert.Equal(1, await rig.Host.EndSessionsAsync("alice"));
        await raw.Serving.WaitAsync(Patience);

        Assert.False(await rig.ExistsAsync("alice/f"));
        Assert.Empty(rig.EventsOf("upload"));
        await using TransferSession again = await rig.LoginAsync();
        Assert.Equal(7, await again.GetResumeLengthAsync(Rig.P("f")));
    }

    [Fact]
    public async Task WebDavUploadIsDroppedAndTheRememberedLoginIsCheckedAgain()
    {
        bool known = true;
        var audit = new AuditLog();
        var store = new MemoryFileStore();
        var host = new TransferHost(new TransferHostSettings
        {
            Authenticator = CallbackAuthenticator.Passwords((name, _) => known ? new User(name, Storage.Custom(store)) : null),
            Audit = audit.Add,
        });
        await using WebDavServer server = WebDavServer.Start(new WebDavServerSettings
        {
            Host = host,
            EndPoint = new IPEndPoint(IPAddress.Loopback, 0),
            AllowBasicOverPlaintext = true,
        });
        string authorization = "Authorization: Basic " + WebDavRig.Basic("alice") + "\r\n";
        string get = $"GET /absent HTTP/1.1\r\nHost: x\r\n{authorization}Connection: close\r\n\r\n";
        Assert.StartsWith("HTTP/1.1 404", await ExchangeAsync(server.LocalEndPoint, get), StringComparison.Ordinal);

        using (var client = new TcpClient())
        {
            await client.ConnectAsync(IPAddress.Loopback, server.LocalEndPoint.Port);
            NetworkStream stream = client.GetStream();
            await stream.WriteAsync(Encoding.ASCII.GetBytes($"PUT /f HTTP/1.1\r\nHost: x\r\n{authorization}Content-Length: 100\r\n\r\npartial"));
            await StartedAsync(audit);

            known = false;
            Assert.Equal(1, await host.EndSessionsAsync("alice"));
            await ClosedAsync(stream);
        }

        Assert.Null(await store.StatAsync(VirtualPath.Parse("alice/f")));
        Assert.StartsWith("HTTP/1.1 401", await ExchangeAsync(server.LocalEndPoint, get), StringComparison.Ordinal);
    }

    [Fact]
    public async Task S3UploadIsDroppedAndNotStored()
    {
        await using S3Rig rig = await new S3Rig().WithBucketsAsync();
        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, rig.Server.LocalEndPoint.Port);
        NetworkStream stream = client.GetStream();
        string user = S3Rig.Users[0].Name;
        string head = rig.Sign(user, "PUT", "/bkt/f").Head;
        await stream.WriteAsync(Encoding.UTF8.GetBytes(head + "Content-Length: 100\r\n\r\npartial"));
        await StartedAsync(rig.Audit);

        Assert.Equal(1, await rig.Host.EndSessionsAsync(user));
        await ClosedAsync(stream);

        Assert.False(await rig.ExistsAsync("bkt/f"));
        Assert.Empty(rig.Uploads);
    }

    [Fact]
    public async Task As2MessageBeingCheckedIsNotDelivered()
    {
        using var reached = new ManualResetEventSlim();
        using var release = new ManualResetEventSlim();
        TransferHost? host = null;
        await using As2Bob bob = As2Bob.Start(
            preCommit: _ =>
            {
                reached.Set();
                return release.Wait(Patience);
            },
            configure: s =>
            {
                host = s.Host;
                return s;
            });
        As2OutgoingMessage message = await As2Exchange.Build(
            bob.Partner, null, [new As2Attachment { Content = new MemoryStream(As2Exchange.Edi), FileName = "order.edi" }]);

        // One post: a sender that tries again logs in anew, as the user still may.
        Task<(int Status, As2Headers Headers, byte[] Body)> sending = As2Raw.PostAsync(bob.Url, message);
        Assert.True(await Task.Run(() => reached.Wait(Patience)));

        Assert.Equal(1, await host!.EndSessionsAsync(As2TestPartners.Alice));
        release.Set();

        await Assert.ThrowsAnyAsync<System.Net.Http.HttpRequestException>(() => sending);
        Assert.Empty(bob.Uploads);
        Assert.Null(await bob.Store.StatAsync(VirtualPath.Parse(As2TestPartners.Alice + "/order.edi")));
    }

    [Fact]
    public async Task AServerStartedWithListenGivesItsHost()
    {
        var users = CallbackAuthenticator.Passwords((name, _) => new User(name, Storage.Memory()));
        await using FtpServer server = FtpServer.Listen(0, FtpRig.Tls, users, address: IPAddress.Loopback);
        using FtpProbe ftp = await FtpProbe.ConnectAsync(server.LocalEndPoint);
        await ftp.ExpectAsync("AUTH TLS", 234);
        await ftp.SecureAsync();
        await ftp.ExpectAsync("USER alice", 331);
        await ftp.ExpectAsync("PASS " + Rig.Password, 230);

        Assert.Equal(1, await server.Host.EndSessionsAsync("alice"));

        await ftp.ExpectAsync(null, 421);
    }

    [Fact]
    public async Task TheHttpServersGiveTheHostTheyRunOn()
    {
        var host = new Rig().Host;
        var loopback = new IPEndPoint(IPAddress.Loopback, 0);
        await using WebDavServer dav = WebDavServer.Start(new WebDavServerSettings { Host = host, EndPoint = loopback, AllowBasicOverPlaintext = true });
        await using S3Server s3 = S3Server.Start(new S3ServerSettings { Host = host, EndPoint = loopback });
        TransferHost? as2Host = null;
        await using As2Bob as2 = As2Bob.Start(configure: s =>
        {
            as2Host = s.Host;
            return s;
        });

        Assert.Same(host, dav.Host);
        Assert.Same(host, s3.Host);
        Assert.Same(as2Host, as2.Server.Host);
    }

    private static async Task<string> ExchangeAsync(IPEndPoint server, string request)
    {
        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, server.Port);
        await client.GetStream().WriteAsync(Encoding.ASCII.GetBytes(request));
        using var reader = new StreamReader(client.GetStream());
        return await reader.ReadToEndAsync().WaitAsync(Patience);
    }

    private static async Task StartedAsync(AuditLog audit)
    {
        using var limit = new CancellationTokenSource(Patience);
        while (!audit.Any(a => a is { Action: AuditAction.Upload, Outcome: AuditOutcome.Started }))
        {
            await Task.Delay(10, limit.Token);
        }
    }

    // Reads until the peer closes or resets, and says how much came.
    private static async Task<long> ClosedAsync(Stream stream)
    {
        using var limit = new CancellationTokenSource(Patience);
        byte[] buffer = new byte[64 * 1024];
        long total = 0;
        try
        {
            int read;
            while ((read = await stream.ReadAsync(buffer, limit.Token)) > 0)
            {
                total += read;
            }
        }
        catch (IOException)
        {
        }

        return total;
    }

    // Holds the next change of one kind until released, and records the changes made from then on.
    private sealed class HeldStore : IFileStore
    {
        private readonly MemoryFileStore _inner = new();
        private string? _hold;
        private TaskCompletionSource _held = new();
        private TaskCompletionSource _release = new();

        public Task Held => _held.Task;

        public List<string> Changes { get; } = [];

        private bool Recording { get; set; }

        public void Hold(string change, bool release = false)
        {
            TaskCompletionSource previous = _release;
            _held = new(TaskCreationOptions.RunContinuationsAsynchronously);
            _release = new(TaskCreationOptions.RunContinuationsAsynchronously);
            _hold = change;
            Recording = true;
            if (release)
            {
                previous.TrySetResult();
            }
        }

        public void Release() => _release.TrySetResult();

        private async ValueTask ChangeAsync(string change)
        {
            if (Recording)
            {
                Changes.Add(change);
            }

            if (_hold == change)
            {
                _hold = null;
                Task release = _release.Task;
                _held.TrySetResult();
                await release;
            }
        }

        public ValueTask<FileEntry?> StatAsync(VirtualPath path, CancellationToken cancellationToken) => _inner.StatAsync(path, cancellationToken);

        public ValueTask<ListPage> ListAsync(VirtualPath directory, ListRequest request, CancellationToken cancellationToken) =>
            _inner.ListAsync(directory, request, cancellationToken);

        public ValueTask<Stream> OpenReadAsync(VirtualPath path, ByteRange range, CancellationToken cancellationToken) =>
            _inner.OpenReadAsync(path, range, cancellationToken);

        public async ValueTask<IFileUpload> BeginWriteAsync(VirtualPath path, FileWriteOptions options, CancellationToken cancellationToken) =>
            new Upload(this, await _inner.BeginWriteAsync(path, options, cancellationToken));

        public async ValueTask CreateDirectoryAsync(VirtualPath path, CancellationToken cancellationToken)
        {
            await ChangeAsync("create");
            await _inner.CreateDirectoryAsync(path, cancellationToken);
        }

        public async ValueTask DeleteFileAsync(VirtualPath path, CancellationToken cancellationToken)
        {
            await ChangeAsync("delete");
            await _inner.DeleteFileAsync(path, cancellationToken);
        }

        public async ValueTask DeleteDirectoryAsync(VirtualPath path, CancellationToken cancellationToken)
        {
            await ChangeAsync("delete directory");
            await _inner.DeleteDirectoryAsync(path, cancellationToken);
        }

        public async ValueTask CopyFileAsync(VirtualPath source, VirtualPath destination, bool overwrite, CancellationToken cancellationToken)
        {
            await ChangeAsync("copy");
            await _inner.CopyFileAsync(source, destination, overwrite, cancellationToken);
        }

        public async ValueTask MoveAsync(VirtualPath source, VirtualPath destination, bool overwrite, CancellationToken cancellationToken)
        {
            await ChangeAsync("move");
            await _inner.MoveAsync(source, destination, overwrite, cancellationToken);
        }

        public async ValueTask SetLastModifiedAsync(VirtualPath path, DateTimeOffset lastModified, CancellationToken cancellationToken)
        {
            await ChangeAsync("time");
            await _inner.SetLastModifiedAsync(path, lastModified, cancellationToken);
        }

        public bool CanSetLastModified => true;

        private sealed class Upload(HeldStore store, IFileUpload inner) : IFileUpload
        {
            public long Length => inner.Length;

            public ValueTask WriteAsync(ReadOnlyMemory<byte> data, CancellationToken cancellationToken) => inner.WriteAsync(data, cancellationToken);

            public ValueTask<Stream> OpenStagedAsync(CancellationToken cancellationToken) => inner.OpenStagedAsync(cancellationToken);

            public ValueTask AbortAsync(CancellationToken cancellationToken) => inner.AbortAsync(cancellationToken);

            public async ValueTask<FileEntry> CommitAsync(CancellationToken cancellationToken)
            {
                await store.ChangeAsync("commit");
                return await inner.CommitAsync(cancellationToken);
            }

            public ValueTask DisposeAsync() => inner.DisposeAsync();
        }
    }

    private sealed class GatedStore : IFileStore
    {
        private readonly MemoryFileStore _inner = new();

        public TaskCompletionSource Committing { get; } = new();

        public TaskCompletionSource Release { get; } = new();

        public ValueTask<FileEntry?> StatAsync(VirtualPath path, CancellationToken cancellationToken) => _inner.StatAsync(path, cancellationToken);

        public ValueTask<ListPage> ListAsync(VirtualPath directory, ListRequest request, CancellationToken cancellationToken) =>
            _inner.ListAsync(directory, request, cancellationToken);

        public ValueTask<Stream> OpenReadAsync(VirtualPath path, ByteRange range, CancellationToken cancellationToken) =>
            _inner.OpenReadAsync(path, range, cancellationToken);

        public async ValueTask<IFileUpload> BeginWriteAsync(VirtualPath path, FileWriteOptions options, CancellationToken cancellationToken) =>
            new Upload(this, await _inner.BeginWriteAsync(path, options, cancellationToken));

        public ValueTask CreateDirectoryAsync(VirtualPath path, CancellationToken cancellationToken) => _inner.CreateDirectoryAsync(path, cancellationToken);

        public ValueTask DeleteFileAsync(VirtualPath path, CancellationToken cancellationToken) => _inner.DeleteFileAsync(path, cancellationToken);

        public ValueTask DeleteDirectoryAsync(VirtualPath path, CancellationToken cancellationToken) => _inner.DeleteDirectoryAsync(path, cancellationToken);

        public ValueTask CopyFileAsync(VirtualPath source, VirtualPath destination, bool overwrite, CancellationToken cancellationToken) =>
            _inner.CopyFileAsync(source, destination, overwrite, cancellationToken);

        public ValueTask MoveAsync(VirtualPath source, VirtualPath destination, bool overwrite, CancellationToken cancellationToken) =>
            _inner.MoveAsync(source, destination, overwrite, cancellationToken);

        public ValueTask SetLastModifiedAsync(VirtualPath path, DateTimeOffset lastModified, CancellationToken cancellationToken) =>
            _inner.SetLastModifiedAsync(path, lastModified, cancellationToken);

        private sealed class Upload(GatedStore store, IFileUpload inner) : IFileUpload
        {
            public long Length => inner.Length;

            public ValueTask WriteAsync(ReadOnlyMemory<byte> data, CancellationToken cancellationToken) => inner.WriteAsync(data, cancellationToken);

            public ValueTask<Stream> OpenStagedAsync(CancellationToken cancellationToken) => inner.OpenStagedAsync(cancellationToken);

            public ValueTask AbortAsync(CancellationToken cancellationToken) => inner.AbortAsync(cancellationToken);

            public async ValueTask<FileEntry> CommitAsync(CancellationToken cancellationToken)
            {
                store.Committing.TrySetResult();
                await store.Release.Task;
                return await inner.CommitAsync(cancellationToken);
            }

            public ValueTask DisposeAsync() => inner.DisposeAsync();
        }
    }
}
