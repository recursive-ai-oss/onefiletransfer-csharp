using System.Net;
using System.Net.Sockets;
using System.Text;
using OneFileTransfer.Tests.As2;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.As2;
using RecursiveAI.OneFileTransfer.Auditing;
using RecursiveAI.OneFileTransfer.Ftp;
using RecursiveAI.OneFileTransfer.Sessions;
using RecursiveAI.OneFileTransfer.Stores;
using RecursiveAI.OneFileTransfer.Users;
using RecursiveAI.OneFileTransfer.WebDav;
using static OneFileTransfer.Tests.As2.As2TestPartners;

namespace OneFileTransfer.Tests;

/// <summary>Forcing a server down while a storage target hangs in a change and ignores its token.</summary>
public sealed class ForcedStopTests
{
    private static readonly TimeSpan Patience = TimeSpan.FromSeconds(60);

    private static readonly CancellationToken Force = new(canceled: true);

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Ftp(bool dispose)
    {
        var store = new HangingStore();
        var rig = new Rig { Quota = 1000 };
        rig.UseStorage(Storage.Custom(store));
        await store.SeedAsync("alice/f", "alice/g");
        var server = new FtpRig(rig);
        using FtpProbe ftp = await server.LoginAsync();
        await ftp.SendAsync("DELE f");
        await store.Hanging.WaitAsync(Patience);

        // The session's own token still ends a wait for it.
        using var patience = new CancellationTokenSource();
        Task<int> ending = rig.Host.EndSessionsAsync("alice", patience.Token).AsTask();
        Assert.False(ending.IsCompleted);
        await patience.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => ending.WaitAsync(Patience));
        Assert.False(store.Token.IsCancellationRequested);

        await (dispose ? server.Server.DisposeAsync().AsTask() : server.Server.StopAsync(Force)).WaitAsync(Patience);

        await AssertAbandonedAsync(store, () => rig.Audit);

        // The quota's lock is free again.
        await using TransferSession session = await rig.LoginAsync();
        await session.DeleteFileAsync(Rig.P("g")).AsTask().WaitAsync(Patience);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Sftp(bool dispose)
    {
        var store = new HangingStore();
        await store.SeedAsync("alice/f");
        var rig = new SshRig(authenticator: CallbackAuthenticator.Passwords((name, _) =>
            new User(name, Storage.Custom(store)) { QuotaBytes = 1000 }));
        await using var client = await rig.ConnectAsync();
        Task deleting = client.DeleteFileAsync("f");
        await store.Hanging.WaitAsync(Patience);

        await (dispose ? rig.Server.DisposeAsync().AsTask() : rig.Server.StopAsync(Force)).WaitAsync(Patience);

        await AssertAbandonedAsync(store, () => rig.Audit);
        await Assert.ThrowsAnyAsync<Exception>(() => deleting.WaitAsync(Patience));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task WebDav(bool dispose)
    {
        var store = new HangingStore();
        var rig = new Rig { Quota = 1000 };
        rig.UseStorage(Storage.Custom(store));
        await store.SeedAsync("alice/f");
        WebDavServer server = WebDavServer.Start(new WebDavServerSettings
        {
            Host = rig.Host,
            EndPoint = new IPEndPoint(IPAddress.Loopback, 0),
            AllowBasicOverPlaintext = true,
        });
        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, server.LocalEndPoint.Port);
        await client.GetStream().WriteAsync(Encoding.ASCII.GetBytes(
            $"DELETE /f HTTP/1.1\r\nHost: x\r\nAuthorization: Basic {WebDavRig.Basic("alice")}\r\n\r\n"));
        await store.Hanging.WaitAsync(Patience);

        await (dispose ? server.DisposeAsync().AsTask() : server.StopAsync(Force)).WaitAsync(Patience);

        await AssertAbandonedAsync(store, () => rig.Audit);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task S3(bool dispose)
    {
        var store = new HangingStore();
        await store.SeedAsync("alice/bkt/f");
        var rig = new S3Rig(storage: _ => Storage.Custom(store));
        Task deleting = rig.SendAsync("alice", "DELETE", "/bkt/f");
        await store.Hanging.WaitAsync(Patience);

        await (dispose ? rig.Server.DisposeAsync().AsTask() : rig.Server.StopAsync(Force)).WaitAsync(Patience);

        await AssertAbandonedAsync(store, () => rig.Audit.ToList());
        await Record.ExceptionAsync(() => deleting.WaitAsync(Patience));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task As2WhileCommitting(bool dispose)
    {
        var store = new HangingStore { Change = "commit" };
        var audit = new AuditLog();
        var host = new TransferHost(new TransferHostSettings
        {
            Authenticator = new CallbackAuthenticator((credential, _, _) =>
                new(new User(credential.UserName!, Storage.Custom(store)) { QuotaBytes = 1_000_000 })),
            Audit = audit.Add,
        });
        As2Server server = As2Server.Start(new As2ServerSettings
        {
            Host = host,
            Identity = BobIdentity,
            Partners = [AlicePartner],
            EndPoint = new IPEndPoint(IPAddress.Loopback, 0),
        });
        Uri url = new($"http://127.0.0.1:{server.LocalEndPoint.Port}/");
        using As2Client client = As2TransportTests.Client(BobPartner with { Url = url });
        using var stop = new CancellationTokenSource();
        Task sending = client.SendAsync(new MemoryStream(As2Exchange.Edi), "order.edi", cancellationToken: stop.Token);
        await store.Hanging.WaitAsync(Patience);

        await (dispose ? server.DisposeAsync().AsTask() : server.StopAsync(Force)).WaitAsync(Patience);

        await AssertAbandonedAsync(store, () => audit.ToList());
        await stop.CancelAsync();
        await Record.ExceptionAsync(() => sending.WaitAsync(Patience));
    }

    [Theory]
    [InlineData("copy")]
    [InlineData("move")]
    public async Task CopyAndRenameAreNotWaitedForEither(string change)
    {
        var store = new HangingStore { Change = change };
        var rig = new Rig { Quota = 1000 };
        rig.UseStorage(Storage.Custom(store));
        await store.SeedAsync("alice/f");
        var server = new FtpRig(rig);
        using var forced = new CancellationTokenSource();
        await using TransferSession session = await rig.Host.LoginAsync(
            new PasswordCredential("alice", Rig.Password), new TransferConnection("test", null, false) { Forced = forced.Token });
        Task changing = change == "copy"
            ? session.CopyAsync(Rig.P("f"), Rig.P("g")).AsTask()
            : session.RenameAsync(Rig.P("f"), Rig.P("g")).AsTask();
        await store.Hanging.WaitAsync(Patience);

        await forced.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => changing.WaitAsync(Patience));
        await server.DisposeAsync();

        // Until the store answers, the change may still happen: ending the sessions waits for that.
        Task<int> ending = rig.Host.EndSessionsAsync("alice").AsTask();
        Assert.False(ending.IsCompleted);
        store.Release();
        await ending.WaitAsync(Patience);
    }

    private static async Task AssertAbandonedAsync(HangingStore store, Func<IReadOnlyList<AuditEvent>> audit)
    {
        Assert.True(store.Token.IsCancellationRequested);
        var until = DateTime.UtcNow + Patience;
        while (!audit().Any(a => a.Detail?.Contains("forced to stop", StringComparison.Ordinal) == true))
        {
            Assert.True(DateTime.UtcNow < until, "the change was still being waited for");
            await Task.Delay(20);
        }
    }

    // Hangs in one kind of change until released, whatever its token says.
    private sealed class HangingStore : IFileStore
    {
        private readonly MemoryFileStore _inner = new();
        private readonly TaskCompletionSource _hanging = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly TaskCompletionSource _release = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private bool _armed;

        public string Change { get; init; } = "delete";

        public Task Hanging => _hanging.Task;

        public CancellationToken Token { get; private set; }

        public void Release() => _release.TrySetResult();

        public async Task SeedAsync(params string[] files)
        {
            foreach (string file in files)
            {
                VirtualPath path = VirtualPath.Parse(file);
                for (VirtualPath parent = path.Parent; !parent.IsRoot; parent = parent.Parent)
                {
                    if (await _inner.StatAsync(parent) is null)
                    {
                        await CreateAsync(parent);
                    }
                }

                await using IFileUpload upload = await _inner.BeginWriteAsync(path, new FileWriteOptions());
                await upload.CommitAsync();
            }

            _armed = true;
        }

        private async Task CreateAsync(VirtualPath directory)
        {
            if (!directory.Parent.IsRoot && await _inner.StatAsync(directory.Parent) is null)
            {
                await CreateAsync(directory.Parent);
            }

            await _inner.CreateDirectoryAsync(directory);
        }

        private async ValueTask HangAsync(string change, CancellationToken cancellationToken)
        {
            if (change == Change && (_armed || change == "commit") && !_hanging.Task.IsCompleted)
            {
                Token = cancellationToken;
                _hanging.SetResult();
                await _release.Task;
            }
        }

        public ValueTask<FileEntry?> StatAsync(VirtualPath path, CancellationToken cancellationToken) => _inner.StatAsync(path, cancellationToken);

        public ValueTask<ListPage> ListAsync(VirtualPath directory, ListRequest request, CancellationToken cancellationToken) =>
            _inner.ListAsync(directory, request, cancellationToken);

        public ValueTask<Stream> OpenReadAsync(VirtualPath path, ByteRange range, CancellationToken cancellationToken) =>
            _inner.OpenReadAsync(path, range, cancellationToken);

        public async ValueTask<IFileUpload> BeginWriteAsync(VirtualPath path, FileWriteOptions options, CancellationToken cancellationToken) =>
            new Upload(this, await _inner.BeginWriteAsync(path, options, cancellationToken));

        public ValueTask CreateDirectoryAsync(VirtualPath path, CancellationToken cancellationToken) =>
            _inner.CreateDirectoryAsync(path, cancellationToken);

        public async ValueTask DeleteFileAsync(VirtualPath path, CancellationToken cancellationToken)
        {
            await HangAsync("delete", cancellationToken);
            await _inner.DeleteFileAsync(path, default);
        }

        public ValueTask DeleteDirectoryAsync(VirtualPath path, CancellationToken cancellationToken) =>
            _inner.DeleteDirectoryAsync(path, cancellationToken);

        public async ValueTask CopyFileAsync(VirtualPath source, VirtualPath destination, bool overwrite, CancellationToken cancellationToken)
        {
            await HangAsync("copy", cancellationToken);
            await _inner.CopyFileAsync(source, destination, overwrite, default);
        }

        public async ValueTask MoveAsync(VirtualPath source, VirtualPath destination, bool overwrite, CancellationToken cancellationToken)
        {
            await HangAsync("move", cancellationToken);
            await _inner.MoveAsync(source, destination, overwrite, default);
        }

        public ValueTask SetLastModifiedAsync(VirtualPath path, DateTimeOffset lastModified, CancellationToken cancellationToken) =>
            _inner.SetLastModifiedAsync(path, lastModified, cancellationToken);

        private sealed class Upload(HangingStore store, IFileUpload inner) : IFileUpload
        {
            public long Length => inner.Length;

            public ValueTask WriteAsync(ReadOnlyMemory<byte> data, CancellationToken cancellationToken) => inner.WriteAsync(data, cancellationToken);

            public ValueTask<Stream> OpenStagedAsync(CancellationToken cancellationToken) => inner.OpenStagedAsync(cancellationToken);

            public ValueTask AbortAsync(CancellationToken cancellationToken) => inner.AbortAsync(cancellationToken);

            public async ValueTask<FileEntry> CommitAsync(CancellationToken cancellationToken)
            {
                await store.HangAsync("commit", cancellationToken);
                return await inner.CommitAsync(default);
            }

            public ValueTask DisposeAsync() => inner.DisposeAsync();
        }
    }
}
