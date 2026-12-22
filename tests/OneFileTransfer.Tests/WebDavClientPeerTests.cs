using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Clients;
using RecursiveAI.OneFileTransfer.Stores;
using RecursiveAI.OneFileTransfer.WebDav;

namespace OneFileTransfer.Tests;

/// <summary>
/// The WebDAV client against <c>rclone serve webdav</c> over TLS. Skipped unless <c>ONEFILETRANSFER_RCLONE</c> names the
/// program, such as the one <c>tools/fetch-webdav-clients.sh</c> unpacks.
/// </summary>
public sealed class WebDavClientPeerTests
{
    private const string Password = "test-password-not-a-secret";

    private static void Note(string text) => TestContext.Current.TestOutputHelper!.WriteLine(text);

    private static async Task WithServerAsync(Func<WebDavClient, string, Task> test)
    {
        string? program = Environment.GetEnvironmentVariable("ONEFILETRANSFER_RCLONE");
        Assert.SkipWhen(string.IsNullOrEmpty(program), "No rclone is configured.");
        string directory = Directory.CreateTempSubdirectory("dav-peer-").FullName;
        string served = Directory.CreateDirectory(Path.Join(directory, "served")).FullName;
        using X509Certificate2 certificate = HttpRig.SelfSigned("localhost");
        using ECDsa key = certificate.GetECDsaPrivateKey()!;
        string pem = Path.Join(directory, "cert.pem");
        string keyPem = Path.Join(directory, "key.pem");
        await File.WriteAllTextAsync(pem, certificate.ExportCertificatePem());
        await File.WriteAllTextAsync(keyPem, key.ExportPkcs8PrivateKeyPem());
        var probe = new TcpListener(IPAddress.Loopback, 0);
        probe.Start();
        int port = ((IPEndPoint)probe.LocalEndpoint).Port;
        probe.Stop();
        var start = new ProcessStartInfo(
            program!,
            ["serve", "webdav", served, "--addr", $"127.0.0.1:{port}", "--cert", pem, "--key", keyPem, "--user", "alice", "--pass", Password])
        {
            RedirectStandardError = true,
        };
        start.Environment["HOME"] = directory;
        start.Environment["RCLONE_CONFIG"] = Path.Join(directory, "rclone.conf");
        using Process server = Process.Start(start)!;
        Task<string> log = server.StandardError.ReadToEndAsync();
        try
        {
            var settings = new WebDavClientSettings
            {
                Url = new Uri($"https://localhost:{port}/"),
                UserName = "alice",
                Password = Password,
                TrustedRoots = [certificate],
            };
            WebDavClient? client = null;
            for (int attempt = 0; client is null; attempt++)
            {
                try
                {
                    client = await WebDavClient.ConnectAsync(settings);
                }
                catch (TransferProtocolException) when (attempt < 100 && !server.HasExited)
                {
                    await Task.Delay(100);
                }
            }

            await using (client)
            {
                await test(client, directory);
            }
        }
        finally
        {
            server.Kill();
            await server.WaitForExitAsync();
            Note(await log);
            Directory.Delete(directory, recursive: true);
        }
    }

    [Fact]
    public Task NamesAndTransfers() => WithServerAsync(async (client, directory) =>
    {
        string served = Path.Join(directory, "served");
        byte[] content = RandomNumberGenerator.GetBytes(3_000_001);
        const string odd = "docs/a b #%é;&+.bin";
        await client.CreateDirectoryAsync("docs");
        await Assert.ThrowsAsync<PathConflictException>(() => client.CreateDirectoryAsync("docs"));
        Assert.Equal(content.Length, (await client.UploadAsync(new MemoryStream(content), odd)).Length);
        Assert.Equal(content, await File.ReadAllBytesAsync(Path.Join(served, odd)));
        RemoteEntry entry = Assert.Single(await client.ListAsync("docs"));
        Assert.Equal((odd, (long?)content.Length), (entry.Path, entry.Length));
        var back = new MemoryStream();
        await client.DownloadAsync(odd, back);
        Assert.Equal(content, back.ToArray());

        string local = Path.Join(directory, "local.bin");
        await File.WriteAllBytesAsync(local + ".partial", content[..1000]);
        TransferResult unknown = await client.ResumeDownloadAsync(odd, local);
        Note($"resume with no record of the version starts at {unknown.StartOffset}");
        Assert.Equal(content, await File.ReadAllBytesAsync(local));

        // A download cut by cancelling, then resumed: does the server give a strong entity tag and honour the range?
        using var cancel = new CancellationTokenSource();
        var cut = new CancelAfter(cancel, 500_000);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => client.ResumeDownloadAsync(odd, cut, cancel.Token));
        long kept = cut.Length;
        TransferResult resumed = await client.ResumeDownloadAsync(odd, cut);
        Note($"resume after {kept} bytes starts at {resumed.StartOffset}");
        Assert.Equal(content, cut.ToArray());

        await Assert.ThrowsAsync<PathConflictException>(
            () => client.UploadAsync(TransferSource.FromStream(new MemoryStream([1])), odd, resume: false, overwrite: false));
        await client.UploadAsync(new MemoryStream([1]), "docs/one");
        await Assert.ThrowsAsync<PathConflictException>(() => client.RenameAsync("docs/one", odd));
        await client.CopyAsync("docs/one", "docs/two");
        await client.RenameAsync("docs/two", "docs/one", overwrite: true);
        Assert.Null(await client.GetEntryAsync("docs/two"));
        await client.CopyAsync("docs", "copy");
        Assert.Equal(2, (await client.ListAsync("copy")).Count);
        await Assert.ThrowsAsync<PathNotFoundException>(() => client.DownloadAsync("none", new MemoryStream()));
        await Assert.ThrowsAsync<PathNotFoundException>(() => client.DeleteFileAsync("none"));
        await Assert.ThrowsAsync<PathConflictException>(() => client.DeleteDirectoryAsync("docs"));
        await client.DeleteFileAsync("docs/one");

        string tree = Path.Join(directory, "tree");
        DirectoryTransferResult down = await client.DownloadDirectoryAsync("", tree);
        Assert.Equal(down, await client.UploadDirectoryAsync(tree, "again"));

        WebDavLock held = await client.LockAsync(odd, TimeSpan.FromMinutes(5));
        Note($"lock timeout {held.Timeout}");
        await client.UploadAsync(new MemoryStream([2]), odd);
        await client.RefreshLockAsync(held, TimeSpan.FromMinutes(5));
        await client.UnlockAsync(held);

        try
        {
            Note($"space {await client.GetSpaceAsync()}");
        }
        catch (OperationNotSupportedException)
        {
            Note("space is not reported");
        }
    });

    [Fact]
    public Task PullsIntoAnS3Target() => WithServerAsync(async (client, directory) =>
    {
        string bucket = await S3PeerTests.NewBucketAsync();
        Storage target = Storage.S3(bucket, "{user}", S3PeerTests.Settings());
        byte[] content = RandomNumberGenerator.GetBytes(12_000_001);
        await File.WriteAllBytesAsync(Path.Join(directory, "served", "report.bin"), content);
        TransferResult pulled = await client.DownloadAsync("report.bin", target);
        StorageLocation location = target.Resolve("alice");
        await using Stream stored = await location.Store.OpenReadAsync(location.Root.Append("report.bin"));
        Assert.Equal(SHA256.HashData(content), await SHA256.HashDataAsync(stored));
        Note($"{pulled.Length} bytes, SHA-256 {Convert.ToHexStringLower(SHA256.HashData(content))}");
    });

    // Asked for by size, so that ordinary runs stay quick.
    [Fact]
    public Task LargeFilesMoveInBoundedMemory() => WithServerAsync(async (client, directory) =>
    {
        long bytes = long.TryParse(Environment.GetEnvironmentVariable("ONEFILETRANSFER_LARGE_MB"), out long mb) ? mb << 20 : 0;
        Assert.SkipWhen(bytes == 0, "No size was asked for.");
        byte[] piece = RandomNumberGenerator.GetBytes(1 << 20);
        using var written = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        await using (FileStream file = File.Create(Path.Join(directory, "served", "large")))
        {
            for (long left = bytes; left > 0; left -= piece.Length)
            {
                BitConverter.TryWriteBytes(piece, left);
                written.AppendData(piece);
                await file.WriteAsync(piece);
            }
        }

        byte[] hash = written.GetHashAndReset();
        StorageLocation location = Storage.Local(Path.Join(directory, "stored")).Resolve("alice");
        long peakHeap = 0;
        using var stop = new CancellationTokenSource();
        Task sampling = Task.Run(async () =>
        {
            while (!stop.IsCancellationRequested)
            {
                peakHeap = Math.Max(peakHeap, GC.GetTotalMemory(false));
                await Task.Delay(20);
            }
        });
        Assert.Equal(bytes, (await client.DownloadAsync("large", location)).Stored!.Length);
        Assert.Equal(bytes, (await client.UploadAsync(location, "large", "large-back")).BytesTransferred);
        await stop.CancelAsync();
        await sampling;
        await using (FileStream back = File.OpenRead(Path.Join(directory, "served", "large-back")))
        {
            Assert.Equal(hash, await SHA256.HashDataAsync(back));
        }

        Note($"{bytes >> 20} MiB down and up: peak managed heap {peakHeap >> 20} MiB, peak working set {Process.GetCurrentProcess().PeakWorkingSet64 >> 20} MiB");
        Assert.True(peakHeap < 200 << 20);
    });

    // Cancels once this much has arrived.
    private sealed class CancelAfter(CancellationTokenSource cancel, long bytes) : MemoryStream
    {
        public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            await base.WriteAsync(buffer, CancellationToken.None);
            if (Length >= bytes && !cancel.IsCancellationRequested)
            {
                await cancel.CancelAsync();
            }
        }
    }
}
