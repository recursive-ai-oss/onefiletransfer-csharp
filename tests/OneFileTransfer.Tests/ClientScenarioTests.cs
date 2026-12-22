using System.Net;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Clients;
using RecursiveAI.OneFileTransfer.Ftp;
using RecursiveAI.OneFileTransfer.Sftp;
using RecursiveAI.OneFileTransfer.Stores;
using RecursiveAI.OneFileTransfer.WebDav;

namespace OneFileTransfer.Tests;

/// <summary>What the three clients have in common, so that one set of scenarios can drive any of them.</summary>
internal interface IClientUnderTest : IAsyncDisposable
{
    Task<IReadOnlyList<RemoteEntry>> ListAsync(string directory = "");

    Task<RemoteEntry?> GetEntryAsync(string path);

    Task CreateDirectoryAsync(string path);

    Task DeleteFileAsync(string path);

    Task DeleteDirectoryAsync(string path);

    Task RenameAsync(string path, string newPath);

    Task RenameAsync(string path, string newPath, bool overwrite);

    Task<TransferResult> UploadAsync(Stream source, string remotePath);

    Task<TransferResult> UploadAsync(string localPath, string remotePath);

    Task<TransferResult> UploadAsync(Storage source, string sourcePath, string remotePath);

    Task<TransferResult> ResumeUploadAsync(Stream source, string remotePath);

    Task<TransferResult> DownloadAsync(string remotePath, Stream destination);

    Task<TransferResult> DownloadAsync(string remotePath, string localPath);

    Task<TransferResult> DownloadAsync(string remotePath, Storage target, string? targetPath = null);

    Task<TransferResult> ResumeDownloadAsync(string remotePath, string localPath, CancellationToken cancellationToken = default);

    Task<DirectoryTransferResult> UploadDirectoryAsync(string localDirectory, string remoteDirectory);

    Task<DirectoryTransferResult> UploadDirectoryAsync(Storage source, string sourcePath, string remoteDirectory);

    Task<DirectoryTransferResult> DownloadDirectoryAsync(string remoteDirectory, string localDirectory);

    Task<DirectoryTransferResult> DownloadDirectoryAsync(string remoteDirectory, Storage target, string targetPath = "");
}

/// <summary>
/// One set of scenarios against this library's own server of each protocol. A user's files are under <c>/alice</c> in the
/// rig's store, and storage targets on the client's side resolve for the same name.
/// </summary>
public sealed class ClientScenarioTests : IDisposable
{
    private readonly string _directory = Directory.CreateTempSubdirectory("client-").FullName;
    private readonly Rig _rig = new();
    private readonly List<IAsyncDisposable> _servers = [];

    private FtpRig? _ftp;
    private WebDavServer? _dav;

    private T Keep<T>(T server)
        where T : IAsyncDisposable
    {
        _servers.Add(server);
        return server;
    }

    public void Dispose()
    {
        foreach (IAsyncDisposable server in _servers)
        {
            server.DisposeAsync().AsTask().GetAwaiter().GetResult();
        }

        Directory.Delete(_directory, recursive: true);
    }

    private async Task<IClientUnderTest> ConnectAsync(string protocol, IProgress<TransferProgress>? progress = null)
    {
        switch (protocol)
        {
            case "ftp":
                FtpRig ftp = _ftp ??= Keep(new FtpRig(_rig));
                return new Ftp(await FtpClient.ConnectAsync(new FtpClientSettings
                {
                    Host = "127.0.0.1",
                    Port = ftp.Server.LocalEndPoint.Port,
                    UserName = "alice",
                    Password = Rig.Password,
                    CertificateHostName = "test certificate",
                    AcceptAnyCertificate = true,
                    Progress = progress,
                }));
            case "sftp":
                SftpPair pair = await SftpPair.StartAsync(_rig, client: new SftpClientSettings { UserName = "alice", Progress = progress });
                return new Sftp(pair);
            default:
                WebDavServer dav = _dav ??= Keep(WebDavServer.Start(new WebDavServerSettings
                {
                    Host = _rig.Host,
                    EndPoint = new IPEndPoint(IPAddress.Loopback, 0),
                    AllowBasicOverPlaintext = true,
                }));
                return new Dav(await WebDavClient.ConnectAsync(new WebDavClientSettings
                {
                    Url = new Uri($"http://127.0.0.1:{dav.LocalEndPoint.Port}/"),
                    UserName = "alice",
                    Password = Rig.Password,
                    AllowBasicOverPlaintext = true,
                    Progress = progress,
                }));
        }
    }

    private static byte[] Content(int length) => [.. Enumerable.Range(0, length).Select(i => (byte)((i * 7) + (i >> 11)))];

    private string Local(string name) => Path.Join(_directory, name);

    [Theory]
    [InlineData("ftp")]
    [InlineData("sftp")]
    [InlineData("webdav")]
    public async Task FilesAndListings(string protocol)
    {
        await using IClientUnderTest client = await ConnectAsync(protocol);
        byte[] content = Content(300_000);
        await client.CreateDirectoryAsync("docs");
        Assert.Equal(content.Length, (await client.UploadAsync(new MemoryStream(content), "docs/a b")).Length);
        RemoteEntry entry = Assert.Single(await client.ListAsync("docs"));
        Assert.Equal(("a b", "docs/a b", (long?)content.Length, false), (entry.Name, entry.Path, entry.Length, entry.IsDirectory));
        Assert.Equal(content.Length, (await client.GetEntryAsync("docs/a b"))!.Length);
        Assert.True((await client.GetEntryAsync("docs"))!.IsDirectory);
        Assert.Null(await client.GetEntryAsync("docs/none"));

        var back = new MemoryStream();
        Assert.Equal(content.Length, (await client.DownloadAsync("docs/a b", back)).BytesTransferred);
        Assert.Equal(content, back.ToArray());
        await client.DownloadAsync("docs/a b", Local("got"));
        Assert.Equal(content, await File.ReadAllBytesAsync(Local("got")));
        Assert.Equal(content.Length, (await client.UploadAsync(Local("got"), "docs/c")).Length);

        // Uploads replace; a rename does so only when asked to.
        await client.UploadAsync(new MemoryStream([1, 2, 3]), "docs/c");
        await client.RenameAsync("docs/c", "docs/d");
        Assert.Null(await client.GetEntryAsync("docs/c"));
        await client.RenameAsync("docs/d", "docs/a b", overwrite: true);
        Assert.Equal(3, (await client.GetEntryAsync("docs/a b"))!.Length);
        await client.DeleteFileAsync("docs/a b");
        await client.DeleteDirectoryAsync("docs");
        Assert.Empty(await client.ListAsync());
    }

    [Theory]
    [InlineData("ftp", "memory")]
    [InlineData("sftp", "memory")]
    [InlineData("webdav", "memory")]
    [InlineData("ftp", "local")]
    [InlineData("sftp", "local")]
    [InlineData("webdav", "local")]
    public async Task StorageTargetsOnBothSides(string protocol, string kind)
    {
        if (kind == "local")
        {
            _rig.UseStorage(Storage.Local(Local("served")));
        }

        await using IClientUnderTest client = await ConnectAsync(protocol);
        Storage mine = kind == "local" ? Storage.Local(Local("mine")) : Storage.Memory();
        await client.UploadAsync(new MemoryStream([1, 2, 3]), "a");
        TransferResult pulled = await client.DownloadAsync("a", mine, "in/a");
        Assert.Equal((3L, "/alice/in/a"), (pulled.Stored!.Length, pulled.Stored.Path.Value));
        Assert.Equal("/alice/a", (await client.DownloadAsync("a", mine)).Stored!.Path.Value);
        Assert.Equal(3, (await client.UploadAsync(mine, "in/a", "b")).BytesTransferred);
        Assert.Equal(3, (await client.GetEntryAsync("b"))!.Length);
        await Assert.ThrowsAsync<PathNotFoundException>(() => client.UploadAsync(mine, "none", "b"));
        await Assert.ThrowsAsync<PathNotFoundException>(() => client.UploadAsync(Local("none"), "b"));
        Assert.Equal(3, (await client.GetEntryAsync("b"))!.Length);
    }

    [Theory]
    [InlineData("ftp")]
    [InlineData("sftp")]
    [InlineData("webdav")]
    public async Task DirectoriesBothWays(string protocol)
    {
        await using IClientUnderTest client = await ConnectAsync(protocol);
        Directory.CreateDirectory(Local("source/sub/deeper"));
        Directory.CreateDirectory(Local("source/empty"));
        await File.WriteAllTextAsync(Local("source/a"), "a");
        await File.WriteAllBytesAsync(Local("source/sub/b"), Content(200_000));
        await File.WriteAllTextAsync(Local("source/sub/deeper/c"), "");

        var all = new DirectoryTransferResult(3, 3, 200_001, 0);
        Assert.Equal(all, await client.UploadDirectoryAsync(Local("source"), "tree"));
        Assert.Equal(all, await client.UploadDirectoryAsync(Local("source"), "tree")); // over what is there
        Assert.Equal(all, await client.DownloadDirectoryAsync("tree", Local("down")));
        Assert.Equal(Content(200_000), await File.ReadAllBytesAsync(Local("down/sub/b")));
        Assert.True(Directory.Exists(Local("down/empty")));

        Storage mine = Storage.Memory();
        Assert.Equal(all, await client.DownloadDirectoryAsync("tree", mine, "kept"));
        Assert.Equal(all, await client.UploadDirectoryAsync(mine, "kept", "again"));
        Assert.Equal(200_000, (await client.GetEntryAsync("again/sub/b"))!.Length);

        await Assert.ThrowsAsync<PathNotFoundException>(() => client.DownloadDirectoryAsync("none", Local("never")));
        Assert.False(Directory.Exists(Local("never")));
        await Assert.ThrowsAsync<PathNotFoundException>(() => client.UploadDirectoryAsync(Local("none"), "x"));
        await client.UploadAsync(new MemoryStream([1]), "file");
        await Assert.ThrowsAsync<PathConflictException>(() => client.UploadDirectoryAsync(Local("source"), "file"));
    }

    [Theory]
    [InlineData("ftp")]
    [InlineData("sftp")]
    [InlineData("webdav")]
    public async Task MissingThingsAreNotFound(string protocol)
    {
        await using IClientUnderTest client = await ConnectAsync(protocol);
        await Assert.ThrowsAsync<PathNotFoundException>(() => client.ListAsync("none"));
        await Assert.ThrowsAsync<PathNotFoundException>(() => client.DownloadAsync("none", new MemoryStream()));
        await Assert.ThrowsAsync<PathNotFoundException>(() => client.DeleteFileAsync("none"));
        await Assert.ThrowsAsync<PathNotFoundException>(() => client.DeleteDirectoryAsync("none"));
        await Assert.ThrowsAsync<PathNotFoundException>(() => client.RenameAsync("none", "other"));
        await Assert.ThrowsAsync<PathNotFoundException>(() => client.CreateDirectoryAsync("no/dir"));
        await Assert.ThrowsAsync<PathNotFoundException>(() => client.UploadAsync(new MemoryStream([1]), "no/file"));
    }

    [Theory]
    [InlineData("ftp")]
    [InlineData("sftp")]
    [InlineData("webdav")]
    public async Task WhatIsAlreadyThereIsAConflict(string protocol)
    {
        await using IClientUnderTest client = await ConnectAsync(protocol);
        await client.CreateDirectoryAsync("d");
        await client.UploadAsync(new MemoryStream([1]), "d/f");
        await client.UploadAsync(new MemoryStream([2]), "g");
        await Assert.ThrowsAsync<PathConflictException>(() => client.CreateDirectoryAsync("d"));
        await Assert.ThrowsAsync<PathConflictException>(() => client.CreateDirectoryAsync("g"));
        await Assert.ThrowsAsync<PathConflictException>(() => client.RenameAsync("g", "d/f"));
        await Assert.ThrowsAsync<PathConflictException>(() => client.UploadAsync(new MemoryStream([3]), "d"));
        await Assert.ThrowsAsync<PathConflictException>(() => client.DownloadAsync("d", new MemoryStream()));
        await Assert.ThrowsAsync<PathConflictException>(() => client.DeleteFileAsync("d"));
        await Assert.ThrowsAsync<PathConflictException>(() => client.DeleteDirectoryAsync("d"));
        Assert.Equal(2, (await client.ListAsync()).Count);
    }

    [Theory]
    [InlineData("ftp")]
    [InlineData("sftp")]
    [InlineData("webdav")]
    public async Task WhatIsNotAllowedIsDenied(string protocol)
    {
        await _rig.SeedAsync("/alice/f", "content");
        _rig.Permissions = Permissions.ReadOnly;
        await using IClientUnderTest reader = await ConnectAsync(protocol);
        await Assert.ThrowsAsync<PermissionDeniedException>(() => reader.UploadAsync(new MemoryStream([1]), "new"));
        await Assert.ThrowsAsync<PermissionDeniedException>(() => reader.UploadAsync(new MemoryStream([1]), "f"));
        await Assert.ThrowsAsync<PermissionDeniedException>(() => reader.CreateDirectoryAsync("dir"));
        await Assert.ThrowsAsync<PermissionDeniedException>(() => reader.DeleteFileAsync("f"));
        await Assert.ThrowsAsync<PermissionDeniedException>(() => reader.RenameAsync("f", "moved"));
        Assert.Equal("content", await _rig.ReadAsync("/alice/f"));
    }

    // A test of its own: a server may remember a login for a while, and with it the permissions.
    [Theory]
    [InlineData("ftp")]
    [InlineData("sftp")]
    [InlineData("webdav")]
    public async Task ReadingWithoutTheRightIsDenied(string protocol)
    {
        await _rig.SeedAsync("/alice/f", "content");
        _rig.Permissions = Permissions.All & ~Permissions.Read;
        await using IClientUnderTest blind = await ConnectAsync(protocol);
        await Assert.ThrowsAsync<PermissionDeniedException>(() => blind.DownloadAsync("f", new MemoryStream()));
    }

    [Theory]
    [InlineData("ftp")]
    [InlineData("sftp")]
    [InlineData("webdav")]
    public async Task ADownloadThatWasCutResumes(string protocol)
    {
        _rig.UseStorage(Storage.Local(Local("served"))); // entity tags and ranges come from real files
        byte[] content = Content(3_000_000);
        using var cancel = new CancellationTokenSource();
        await using (IClientUnderTest first = await ConnectAsync(protocol, new Cancelling(cancel)))
        {
            await first.UploadAsync(new MemoryStream(content), "f");
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => first.ResumeDownloadAsync("f", Local("out"), cancel.Token));
        }

        Assert.False(File.Exists(Local("out")));
        await using IClientUnderTest second = await ConnectAsync(protocol);
        TransferResult resumed = await second.ResumeDownloadAsync("f", Local("out"));
        Assert.InRange(resumed.StartOffset, 1, content.Length - 1);
        Assert.Equal(content, await File.ReadAllBytesAsync(Local("out")));
        Assert.Equal([Local("out")], Directory.GetFiles(_directory));
    }

    [Theory]
    [InlineData("ftp")]
    [InlineData("sftp")]
    [InlineData("webdav")]
    public async Task AnUploadThatWasCutResumes(string protocol)
    {
        byte[] content = Content(3_000_000);
        await using (IClientUnderTest first = await ConnectAsync(protocol))
        {
            await Assert.ThrowsAsync<IOException>(() => first.UploadAsync(new Failing(content, 2_000_000), "f"));
        }

        await using IClientUnderTest second = await ConnectAsync(protocol);
        TransferResult resumed = await second.ResumeUploadAsync(new MemoryStream(content), "f");
        Assert.Equal(content.Length, resumed.Length);
        var back = new MemoryStream();
        await second.DownloadAsync("f", back);
        Assert.Equal(content, back.ToArray());

        // Nothing to add.
        Assert.Equal(0, (await second.ResumeUploadAsync(new MemoryStream(content), "f")).BytesTransferred);

        // A file longer than the source cannot be the start of it.
        Assert.Equal(3, (await second.ResumeUploadAsync(new MemoryStream([1, 2, 3]), "f")).BytesTransferred);
        Assert.Equal(3, (await second.GetEntryAsync("f"))!.Length);
    }

    private sealed class Cancelling(CancellationTokenSource cancel) : IProgress<TransferProgress>
    {
        public void Report(TransferProgress value)
        {
            if (value.RemotePath == "f" && value.TotalBytes is { } total && value.BytesTransferred < total && !cancel.IsCancellationRequested
                && Downloading)
            {
                cancel.Cancel();
            }

            // The upload that sets the scene reports too; it ends before the first report of the download.
            Downloading |= value.BytesTransferred == value.TotalBytes;
        }

        private bool Downloading { get; set; }
    }

    // Gives some of the content and then fails, as a broken disk or pipe would.
    private sealed class Failing(byte[] content, int after) : MemoryStream(content)
    {
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            Position < after
                ? base.ReadAsync(buffer[..(int)Math.Min(buffer.Length, after - Position)], cancellationToken)
                : throw new IOException("Cut.");
    }

    private sealed class Ftp(FtpClient c) : IClientUnderTest
    {
        public Task<IReadOnlyList<RemoteEntry>> ListAsync(string directory) => c.ListAsync(directory);

        public Task<RemoteEntry?> GetEntryAsync(string path) => c.GetEntryAsync(path);

        public Task CreateDirectoryAsync(string path) => c.CreateDirectoryAsync(path);

        public Task DeleteFileAsync(string path) => c.DeleteFileAsync(path);

        public Task DeleteDirectoryAsync(string path) => c.DeleteDirectoryAsync(path);

        public Task RenameAsync(string path, string newPath) => c.RenameAsync(path, newPath);

        public Task RenameAsync(string path, string newPath, bool overwrite) => c.RenameAsync(path, newPath, overwrite);

        public Task<TransferResult> UploadAsync(Stream source, string remotePath) => c.UploadAsync(source, remotePath);

        public Task<TransferResult> UploadAsync(string localPath, string remotePath) => c.UploadAsync(localPath, remotePath);

        public Task<TransferResult> UploadAsync(Storage source, string sourcePath, string remotePath) => c.UploadAsync(source, sourcePath, remotePath);

        public Task<TransferResult> ResumeUploadAsync(Stream source, string remotePath) => c.ResumeUploadAsync(source, remotePath);

        public Task<TransferResult> DownloadAsync(string remotePath, Stream destination) => c.DownloadAsync(remotePath, destination);

        public Task<TransferResult> DownloadAsync(string remotePath, string localPath) => c.DownloadAsync(remotePath, localPath);

        public Task<TransferResult> DownloadAsync(string remotePath, Storage target, string? targetPath) => c.DownloadAsync(remotePath, target, targetPath);

        public Task<TransferResult> ResumeDownloadAsync(string remotePath, string localPath, CancellationToken cancellationToken) => c.ResumeDownloadAsync(remotePath, localPath, cancellationToken);

        public Task<DirectoryTransferResult> UploadDirectoryAsync(string localDirectory, string remoteDirectory) => c.UploadDirectoryAsync(localDirectory, remoteDirectory);

        public Task<DirectoryTransferResult> UploadDirectoryAsync(Storage source, string sourcePath, string remoteDirectory) => c.UploadDirectoryAsync(source, sourcePath, remoteDirectory);

        public Task<DirectoryTransferResult> DownloadDirectoryAsync(string remoteDirectory, string localDirectory) => c.DownloadDirectoryAsync(remoteDirectory, localDirectory);

        public Task<DirectoryTransferResult> DownloadDirectoryAsync(string remoteDirectory, Storage target, string targetPath) => c.DownloadDirectoryAsync(remoteDirectory, target, targetPath);

        public ValueTask DisposeAsync() => c.DisposeAsync();
    }

    private sealed class Sftp(SftpPair pair) : IClientUnderTest
    {
        public Task<IReadOnlyList<RemoteEntry>> ListAsync(string directory) => pair.Client.ListAsync(directory);

        public Task<RemoteEntry?> GetEntryAsync(string path) => pair.Client.GetEntryAsync(path);

        public Task CreateDirectoryAsync(string path) => pair.Client.CreateDirectoryAsync(path);

        public Task DeleteFileAsync(string path) => pair.Client.DeleteFileAsync(path);

        public Task DeleteDirectoryAsync(string path) => pair.Client.DeleteDirectoryAsync(path);

        public Task RenameAsync(string path, string newPath) => pair.Client.RenameAsync(path, newPath);

        public Task RenameAsync(string path, string newPath, bool overwrite) => pair.Client.RenameAsync(path, newPath, overwrite);

        public Task<TransferResult> UploadAsync(Stream source, string remotePath) => pair.Client.UploadAsync(source, remotePath);

        public Task<TransferResult> UploadAsync(string localPath, string remotePath) => pair.Client.UploadAsync(localPath, remotePath);

        public Task<TransferResult> UploadAsync(Storage source, string sourcePath, string remotePath) => pair.Client.UploadAsync(source, sourcePath, remotePath);

        public Task<TransferResult> ResumeUploadAsync(Stream source, string remotePath) => pair.Client.ResumeUploadAsync(source, remotePath);

        public Task<TransferResult> DownloadAsync(string remotePath, Stream destination) => pair.Client.DownloadAsync(remotePath, destination);

        public Task<TransferResult> DownloadAsync(string remotePath, string localPath) => pair.Client.DownloadAsync(remotePath, localPath);

        public Task<TransferResult> DownloadAsync(string remotePath, Storage target, string? targetPath) => pair.Client.DownloadAsync(remotePath, target, targetPath);

        public Task<TransferResult> ResumeDownloadAsync(string remotePath, string localPath, CancellationToken cancellationToken) => pair.Client.ResumeDownloadAsync(remotePath, localPath, cancellationToken);

        public Task<DirectoryTransferResult> UploadDirectoryAsync(string localDirectory, string remoteDirectory) => pair.Client.UploadDirectoryAsync(localDirectory, remoteDirectory);

        public Task<DirectoryTransferResult> UploadDirectoryAsync(Storage source, string sourcePath, string remoteDirectory) => pair.Client.UploadDirectoryAsync(source, sourcePath, remoteDirectory);

        public Task<DirectoryTransferResult> DownloadDirectoryAsync(string remoteDirectory, string localDirectory) => pair.Client.DownloadDirectoryAsync(remoteDirectory, localDirectory);

        public Task<DirectoryTransferResult> DownloadDirectoryAsync(string remoteDirectory, Storage target, string targetPath) => pair.Client.DownloadDirectoryAsync(remoteDirectory, target, targetPath);

        public ValueTask DisposeAsync() => pair.DisposeAsync();
    }

    private sealed class Dav(WebDavClient c) : IClientUnderTest
    {
        public Task<IReadOnlyList<RemoteEntry>> ListAsync(string directory) => c.ListAsync(directory);

        public Task<RemoteEntry?> GetEntryAsync(string path) => c.GetEntryAsync(path);

        public Task CreateDirectoryAsync(string path) => c.CreateDirectoryAsync(path);

        public Task DeleteFileAsync(string path) => c.DeleteFileAsync(path);

        public Task DeleteDirectoryAsync(string path) => c.DeleteDirectoryAsync(path);

        public Task RenameAsync(string path, string newPath) => c.RenameAsync(path, newPath);

        public Task RenameAsync(string path, string newPath, bool overwrite) => c.RenameAsync(path, newPath, overwrite);

        public Task<TransferResult> UploadAsync(Stream source, string remotePath) => c.UploadAsync(source, remotePath);

        public Task<TransferResult> UploadAsync(string localPath, string remotePath) => c.UploadAsync(localPath, remotePath);

        public Task<TransferResult> UploadAsync(Storage source, string sourcePath, string remotePath) => c.UploadAsync(source, sourcePath, remotePath);

        public Task<TransferResult> ResumeUploadAsync(Stream source, string remotePath) => c.ResumeUploadAsync(source, remotePath);

        public Task<TransferResult> DownloadAsync(string remotePath, Stream destination) => c.DownloadAsync(remotePath, destination);

        public Task<TransferResult> DownloadAsync(string remotePath, string localPath) => c.DownloadAsync(remotePath, localPath);

        public Task<TransferResult> DownloadAsync(string remotePath, Storage target, string? targetPath) => c.DownloadAsync(remotePath, target, targetPath);

        public Task<TransferResult> ResumeDownloadAsync(string remotePath, string localPath, CancellationToken cancellationToken) => c.ResumeDownloadAsync(remotePath, localPath, cancellationToken);

        public Task<DirectoryTransferResult> UploadDirectoryAsync(string localDirectory, string remoteDirectory) => c.UploadDirectoryAsync(localDirectory, remoteDirectory);

        public Task<DirectoryTransferResult> UploadDirectoryAsync(Storage source, string sourcePath, string remoteDirectory) => c.UploadDirectoryAsync(source, sourcePath, remoteDirectory);

        public Task<DirectoryTransferResult> DownloadDirectoryAsync(string remoteDirectory, string localDirectory) => c.DownloadDirectoryAsync(remoteDirectory, localDirectory);

        public Task<DirectoryTransferResult> DownloadDirectoryAsync(string remoteDirectory, Storage target, string targetPath) => c.DownloadDirectoryAsync(remoteDirectory, target, targetPath);

        public ValueTask DisposeAsync() => c.DisposeAsync();
    }
}
