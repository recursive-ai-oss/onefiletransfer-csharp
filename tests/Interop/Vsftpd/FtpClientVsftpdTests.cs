using System.Diagnostics;
using System.Security.Authentication;
using System.Security.Cryptography;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Clients;
using RecursiveAI.OneFileTransfer.Ftp;
using RecursiveAI.OneFileTransfer.Stores;

namespace OneFileTransfer.Interop.Vsftpd;

public sealed class FtpClientVsftpdTests : IDisposable
{
    private readonly string _local = Directory.CreateTempSubdirectory("ftp-local-").FullName;

    public void Dispose() => Directory.Delete(_local, recursive: true);

    [Theory]
    [InlineData(FtpSecurity.ExplicitTls, SslProtocols.Tls13, FtpDataConnectionMode.Passive)]
    [InlineData(FtpSecurity.ExplicitTls, SslProtocols.Tls12, FtpDataConnectionMode.Passive)]
    [InlineData(FtpSecurity.ImplicitTls, SslProtocols.Tls13, FtpDataConnectionMode.Passive)]
    [InlineData(FtpSecurity.ImplicitTls, SslProtocols.Tls12, FtpDataConnectionMode.Passive)]
    [InlineData(FtpSecurity.ExplicitTls, SslProtocols.Tls13, FtpDataConnectionMode.Active)]
    public async Task FilesAndTreesRoundTrip(FtpSecurity security, SslProtocols protocol, FtpDataConnectionMode mode)
    {
        using Vsftpd server = Vsftpd.Start(implicitTls: security == FtpSecurity.ImplicitTls);
        var progress = new List<TransferProgress>();
        await using FtpClient client = await FtpClient.ConnectAsync(server.Settings(security) with
        {
            TlsProtocols = protocol,
            DataConnectionMode = mode,
            Progress = new Report(progress.Add),
        });
        byte[] content = RandomNumberGenerator.GetBytes(3 * 1024 * 1024 + 17);

        TransferResult up = await client.UploadAsync(new MemoryStream(content), "data.bin");
        Assert.Equal(content.Length, up.Length);
        Assert.Equal(content, File.ReadAllBytes(server.FileAt("data.bin")));
        Assert.Equal(content.Length, progress[^1].BytesTransferred);

        await client.UploadAsync(new MemoryStream(), "empty.bin");
        await client.UploadAsync(new MemoryStream("accent"u8.ToArray()), "hé llo ñ - x.txt");
        await client.UploadAsync(new MemoryStream("dot"u8.ToArray()), ".hidden");
        await client.CreateDirectoryAsync("sub");
        IReadOnlyList<RemoteEntry> entries = await client.ListAsync();
        Assert.Equal([".hidden", "data.bin", "empty.bin", "hé llo ñ - x.txt", "sub"], entries.Select(e => e.Name).Order(StringComparer.Ordinal));
        RemoteEntry data = entries.Single(e => e.Name == "data.bin");
        Assert.Equal((RemoteEntryKind.File, content.Length), (data.Kind, data.Length));
        Assert.InRange(data.LastModified!.Value, DateTimeOffset.UtcNow.AddMinutes(-3), DateTimeOffset.UtcNow.AddMinutes(1));
        Assert.True(entries.Single(e => e.Name == "sub").IsDirectory);
        Assert.Empty(await client.ListAsync("sub"));
        Assert.Equal(content.Length, (await client.GetEntryAsync("data.bin"))!.Length);
        Assert.True((await client.GetEntryAsync("sub"))!.IsDirectory);
        Assert.Null(await client.GetEntryAsync("missing"));
        await Assert.ThrowsAsync<PathNotFoundException>(() => client.ListAsync("missing"));

        var back = new MemoryStream();
        await client.DownloadAsync("data.bin", back);
        Assert.Equal(content, back.ToArray());
        var none = new MemoryStream();
        await client.DownloadAsync("empty.bin", none);
        Assert.Equal(0, none.Length);

        // Resume a download from a partial local file, and an upload from a partial remote one.
        string file = Path.Combine(_local, "data.bin");
        File.WriteAllBytes(file + ".partial", content[..1_000_000]);
        TransferResult resumed = await client.ResumeDownloadAsync("data.bin", file);
        Assert.Equal((1_000_000L, content.Length - 1_000_000L), (resumed.StartOffset, resumed.BytesTransferred));
        Assert.Equal(content, File.ReadAllBytes(file));
        Assert.False(File.Exists(file + ".partial"));

        File.WriteAllBytes(server.FileAt("half.bin"), content[..500_000]);
        TransferResult completed = await client.ResumeUploadAsync(file, "half.bin");
        Assert.Equal(500_000, completed.StartOffset);
        Assert.Equal(content, File.ReadAllBytes(server.FileAt("half.bin")));

        // With nothing left to send the client appends nothing, to finish a cut upload where there is one, and compares.
        TransferResult twice = await client.ResumeUploadAsync(new MemoryStream(content[..1000]), "small.bin");
        twice = await client.ResumeUploadAsync(new MemoryStream(content[..1000]), "small.bin");
        Assert.Equal((1000L, 0L, false), (twice.StartOffset, twice.BytesTransferred, twice.ContentNotCompared));
        Assert.Equal(content[..1000], File.ReadAllBytes(server.FileAt("small.bin")));
        Assert.True((await client.ResumeUploadAsync(file, "half.bin")).ContentNotCompared);
        await Assert.ThrowsAsync<PathConflictException>(() => client.ResumeUploadAsync(new MemoryStream(new byte[1000]), "small.bin"));
        Assert.Equal(content[..1000], File.ReadAllBytes(server.FileAt("small.bin")));
        await client.DeleteFileAsync("small.bin");

        await client.RenameAsync("half.bin", "sub/moved.bin");
        Assert.True(File.Exists(server.FileAt("sub/moved.bin")));
        await Assert.ThrowsAsync<PathNotFoundException>(() => client.DownloadAsync("half.bin", new MemoryStream()));
        await Assert.ThrowsAsync<PathConflictException>(() => client.DeleteDirectoryAsync("sub"));
        await Assert.ThrowsAsync<PathConflictException>(() => client.CreateDirectoryAsync("sub"));
        await Assert.ThrowsAsync<PathConflictException>(() => client.RenameAsync("sub/moved.bin", "sub"));
        await Assert.ThrowsAsync<PathConflictException>(() => client.DeleteFileAsync("sub"));
        await client.DeleteFileAsync("sub/moved.bin");
        await client.DeleteDirectoryAsync("sub");
        Assert.False(Directory.Exists(server.FileAt("sub")));

        // Recursive, from a local directory and back into a local directory and a store.
        string tree = Path.Combine(_local, "tree");
        Directory.CreateDirectory(Path.Combine(tree, "a", "b"));
        Directory.CreateDirectory(Path.Combine(tree, "none"));
        for (int i = 0; i < 12; i++)
        {
            File.WriteAllBytes(Path.Combine(tree, i % 3 == 0 ? "" : i % 3 == 1 ? "a" : "a/b", $"f{i}"), content[..(i * 10_000)]);
        }

        File.CreateSymbolicLink(Path.Combine(tree, "link"), "/etc/hostname");
        DirectoryTransferResult sent = await client.UploadDirectoryAsync(tree, "up");
        Assert.Equal((12, 3, 660_000L, 1), (sent.Files, sent.Directories, sent.BytesTransferred, sent.Skipped));

        DirectoryTransferResult fetched = await client.DownloadDirectoryAsync("up", Path.Combine(_local, "copy"));
        Assert.Equal((12, 3, 660_000L), (fetched.Files, fetched.Directories, fetched.BytesTransferred));
        Assert.Equal(content[..110_000], File.ReadAllBytes(Path.Combine(_local, "copy", "a/b/f11")));
        Assert.True(Directory.Exists(Path.Combine(_local, "copy", "none")));

        var store = new MemoryFileStore();
        StorageLocation location = Storage.Custom(store, "partners/{user}").Resolve("acme");
        await client.DownloadDirectoryAsync("up", location, "in");
        Assert.Equal(110_000, (await store.StatAsync(VirtualPath.Parse("/partners/acme/in/a/b/f11")))!.Length);
        Assert.True((await store.StatAsync(VirtualPath.Parse("/partners/acme/in/none")))!.IsDirectory);
        DirectoryTransferResult again = await client.UploadDirectoryAsync(location, "in", "again");
        Assert.Equal((12, 3, 660_000L), (again.Files, again.Directories, again.BytesTransferred));
        await client.UploadAsync(location, "in/a/b/f11", "single");
        Assert.Equal(content[..110_000], File.ReadAllBytes(server.FileAt("single")));

        // Every TLS data connection resumed the control session, which require_ssl_reuse=YES demands.
        string log = server.Log;
        Assert.Contains(protocol == SslProtocols.Tls13 ? "SSL version: TLSv1.3" : "SSL version: TLSv1.2", log, StringComparison.Ordinal);
        Assert.Contains(", reused,", log, StringComparison.Ordinal);
        Assert.DoesNotContain("session reuse required", log, StringComparison.OrdinalIgnoreCase);
        Assert.Contains(mode == FtpDataConnectionMode.Active ? "EPRT" : "EPSV", log, StringComparison.Ordinal);
        TestContext.Current.TestOutputHelper!.WriteLine($"{protocol}; {security}; {mode}: data connections resumed");
    }

    [Fact]
    public async Task ADownloadLandsUnderTheUsersPrefixAndACutOneLeavesNothing()
    {
        using Vsftpd server = Vsftpd.Start();
        using var proxy = new CuttingProxy(server);
        byte[] content = RandomNumberGenerator.GetBytes(4 * 1024 * 1024);
        File.WriteAllBytes(server.FileAt("invoice.bin"), content);
        var store = new MemoryFileStore();
        Storage storage = Storage.Custom(store, "partners/{user}");
        FtpClientSettings settings = server.Settings() with { Host = CuttingProxy.Host };
        VirtualPath target = VirtualPath.Parse("/partners/anonymous/invoice.bin");

        await using FtpClient client = await FtpClient.ConnectAsync(settings);
        proxy.CutAfter = content.Length / 2;
        FileTransferException cut = await Assert.ThrowsAnyAsync<FileTransferException>(() => client.DownloadAsync("invoice.bin", storage));
        TestContext.Current.TestOutputHelper!.WriteLine($"{cut.GetType().Name} {cut.ReplyCode}: {cut.Message}; connected {client.IsConnected}");
        Assert.Equal(1, proxy.Cuts);
        Assert.Null(await store.StatAsync(target));
        Assert.Empty((await store.ListAsync(VirtualPath.Root, new ListRequest { Recursive = true })).Entries);
        Assert.Equal(0, store.UsedBytes);

        // Asked to keep what arrived, a later call carries on from there.
        await using FtpClient keeper = await FtpClient.ConnectAsync(settings);
        await Assert.ThrowsAnyAsync<FileTransferException>(() => keeper.ResumeDownloadAsync("invoice.bin", storage));
        Assert.Null(await store.StatAsync(target));
        proxy.CutAfter = long.MaxValue;
        await using FtpClient later = await FtpClient.ConnectAsync(settings);
        TransferResult result = await later.ResumeDownloadAsync("invoice.bin", storage);
        Assert.InRange(result.StartOffset, 1, content.Length - 1);
        Assert.Equal(content.Length, result.Stored!.Length);
        var back = new MemoryStream();
        await store.DownloadAsync(target, back);
        Assert.Equal(content, back.ToArray());
    }

    [Fact]
    public async Task CancellingATransferLeavesTheConnectionUsableOrClosed()
    {
        using Vsftpd server = Vsftpd.Start();
        File.WriteAllBytes(server.FileAt("big"), new byte[64 * 1024 * 1024]);
        using var download = new CancellationTokenSource();
        using var upload = new CancellationTokenSource();
        await using FtpClient client = await FtpClient.ConnectAsync(server.Settings() with
        {
            Progress = new Report(p => (p.RemotePath == "big" ? download : upload).Cancel()),
        });

        var store = new MemoryFileStore();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            client.DownloadAsync("big", Storage.Custom(store).Resolve("a"), cancellationToken: download.Token));
        Assert.Null(await store.StatAsync(VirtualPath.Parse("/a/big")));
        TestContext.Current.TestOutputHelper!.WriteLine($"after a cancelled download: connected {client.IsConnected}");
        if (client.IsConnected)
        {
            Assert.Single(await client.ListAsync());
        }

        await using FtpClient second = await FtpClient.ConnectAsync(server.Settings() with { Progress = new Report(_ => upload.Cancel()) });
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            second.UploadAsync(new MemoryStream(new byte[32 * 1024 * 1024]), "partial", upload.Token));
        TestContext.Current.TestOutputHelper!.WriteLine($"after a cancelled upload: connected {second.IsConnected}");
        if (second.IsConnected)
        {
            Assert.NotEmpty(await second.ListAsync());
        }
    }

    [Fact]
    public async Task UntrustedCertificatesWrongNamesAndServersWithoutTlsAreRefused()
    {
        using (Vsftpd server = Vsftpd.Start())
        {
            // Not signed by a root the system trusts.
            var refused = await Assert.ThrowsAsync<AuthenticationFailedException>(() =>
                FtpClient.ConnectAsync(server.Settings() with { TrustedRoots = null }));
            TestContext.Current.TestOutputHelper!.WriteLine(refused.Message);

            // Trusted, but for another name.
            refused = await Assert.ThrowsAsync<AuthenticationFailedException>(() =>
                FtpClient.ConnectAsync(server.Settings() with { CertificateHostName = "other.example" }));
            TestContext.Current.TestOutputHelper!.WriteLine(refused.Message);
            Assert.DoesNotContain("FTP command: Client \"127.0.0.1\", \"USER", server.Log, StringComparison.Ordinal);

            await using FtpClient accepting = await FtpClient.ConnectAsync(
                server.Settings() with { TrustedRoots = null, CertificateHostName = "other.example", AcceptAnyCertificate = true });
            await accepting.UploadAsync(new MemoryStream([1]), "x");

            // A TLS session left by a connection that did not check the certificate does not let a checking one through.
            await Assert.ThrowsAsync<AuthenticationFailedException>(() => FtpClient.ConnectAsync(server.Settings() with { TrustedRoots = null }));
        }

        using (Vsftpd plain = Vsftpd.Start(tls: false))
        {
            var refused = await Assert.ThrowsAsync<TransferProtocolException>(() => FtpClient.ConnectAsync(plain.Settings()));
            TestContext.Current.TestOutputHelper!.WriteLine(refused.Message);
            Assert.DoesNotContain("FTP command: Client \"127.0.0.1\", \"USER", plain.Log, StringComparison.Ordinal);
            await Assert.ThrowsAnyAsync<FileTransferException>(() => FtpClient.ConnectAsync(plain.Settings(FtpSecurity.ImplicitTls)));

            await using FtpClient client = await FtpClient.ConnectAsync(plain.Settings(FtpSecurity.UnencryptedPlaintext));
            await client.UploadAsync(new MemoryStream([1, 2, 3]), "x");
            Assert.Single(await client.ListAsync());
        }
    }

    [Fact]
    public async Task AServerNamedByAddressCannotHaveItsSessionResumedAndTheErrorSaysSo()
    {
        using Vsftpd server = Vsftpd.Start();
        await using FtpClient client = await FtpClient.ConnectAsync(server.Settings() with { CertificateHostName = null, AcceptAnyCertificate = true });
        var refused = await Assert.ThrowsAsync<TransferProtocolException>(() => client.UploadAsync(new MemoryStream([1]), "x"));
        Assert.Equal(522, refused.ReplyCode);
        Assert.Contains("connect by host name", refused.Message, StringComparison.Ordinal);
        TestContext.Current.TestOutputHelper!.WriteLine(refused.Message);
    }

    [Fact]
    public async Task ClientsTransferringAtTheSameTimeKeepTheirOwnSessions()
    {
        using Vsftpd server = Vsftpd.Start();
        await Task.WhenAll(Enumerable.Range(0, 4).Select(async i =>
        {
            await using FtpClient client = await FtpClient.ConnectAsync(server.Settings());
            for (int n = 0; n < 10; n++)
            {
                await client.UploadAsync(new MemoryStream(new byte[100_000]), $"f{i}-{n}");
            }
        }));
        Assert.Equal(40, Directory.GetFiles(server.Root).Length);
    }

    [Fact]
    public async Task LargeTransfersStreamWithBoundedMemory()
    {
        long size = long.TryParse(Environment.GetEnvironmentVariable("ONEFILETRANSFER_LARGE_BYTES"), out long set) ? set : 256L * 1024 * 1024;
        using Vsftpd server = Vsftpd.Start();
        using (var file = File.Create(server.FileAt("large")))
        {
            file.SetLength(size);
        }

        await using FtpClient client = await FtpClient.ConnectAsync(server.Settings());
        await client.DownloadAsync("large", Stream.Null); // Warm up buffers before measuring.
        foreach (string direction in new[] { "download", "upload" })
        {
            using var process = Process.GetCurrentProcess();
            long heapBefore = GC.GetTotalMemory(forceFullCollection: true);
            process.Refresh();
            long setBefore = process.WorkingSet64;
            long heapPeak = heapBefore;
            long setPeak = setBefore;
            using var done = new CancellationTokenSource();
            Task sampler = Task.Run(async () =>
            {
                while (!done.IsCancellationRequested)
                {
                    heapPeak = Math.Max(heapPeak, GC.GetTotalMemory(forceFullCollection: false));
                    process.Refresh();
                    setPeak = Math.Max(setPeak, process.WorkingSet64);
                    await Task.Delay(5);
                }
            });
            long allocated = GC.GetTotalAllocatedBytes(precise: true);
            var clock = Stopwatch.StartNew();
            TransferResult result = direction == "download"
                ? await client.DownloadAsync("large", Stream.Null)
                : await client.UploadAsync(new Zeros(size), "large-up");
            clock.Stop();
            allocated = GC.GetTotalAllocatedBytes(precise: true) - allocated;
            await done.CancelAsync();
            await sampler;
            Assert.Equal(size, result.Length);
            TestContext.Current.TestOutputHelper!.WriteLine(
                $"{direction} {size >> 20} MiB in {clock.Elapsed.TotalSeconds:F1} s: managed heap {heapBefore >> 20} -> peak {heapPeak >> 20} MiB, " +
                $"working set {setBefore >> 20} -> peak {setPeak >> 20} MiB, allocated {allocated >> 20} MiB");
            Assert.True(heapPeak - heapBefore < 32 * 1024 * 1024);
        }
    }

    private sealed class Report(Action<TransferProgress> report) : IProgress<TransferProgress>
    {
        void IProgress<TransferProgress>.Report(TransferProgress value) => report(value);
    }

    private sealed class Zeros(long length) : Stream
    {
        private long _position;

        public override bool CanRead => true;

        public override bool CanSeek => true;

        public override bool CanWrite => false;

        public override long Length => length;

        public override long Position
        {
            get => _position;
            set => _position = value;
        }

        public override int Read(byte[] buffer, int offset, int count)
        {
            int read = (int)Math.Min(count, length - _position);
            Array.Clear(buffer, offset, read);
            _position += read;
            return read;
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override void Flush()
        {
        }
    }
}
