using System.Diagnostics;
using System.Security.Cryptography;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Clients;
using RecursiveAI.OneFileTransfer.Stores;
using RecursiveAI.OneFileTransfer.Sftp;

namespace OneFileTransfer.Tests;

/// <summary>
/// The SFTP client against OpenSSH's <c>sftp-server</c> program over its standard input and output. Skipped unless
/// <c>ONEFILETRANSFER_SFTP_SERVER</c> names the program, such as the one <c>tools/fetch-sftp-peers.sh</c> unpacks.
/// </summary>
public sealed class SftpPeerTests
{
    private static async Task WithServerAsync(Func<SftpClient, string, Task> test, SftpClientSettings? settings = null)
    {
        string? program = Environment.GetEnvironmentVariable("ONEFILETRANSFER_SFTP_SERVER");
        Assert.SkipWhen(string.IsNullOrEmpty(program), "No sftp-server program is configured.");
        string directory = Directory.CreateTempSubdirectory("sftp-peer-").FullName;
        string remote = Directory.CreateDirectory(Path.Join(directory, "remote")).FullName;
        var start = new ProcessStartInfo(program!, ["-d", remote])
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
        };
        start.Environment["HOME"] = remote;
        using Process server = Process.Start(start)!;
        try
        {
            await using (SftpClient client = await SftpClient.ConnectAsync(server.StandardOutput.BaseStream, server.StandardInput.BaseStream, settings))
            {
                await test(client, directory);
            }

            await server.WaitForExitAsync(new CancellationTokenSource(TimeSpan.FromSeconds(10)).Token);
        }
        finally
        {
            if (!server.HasExited)
            {
                server.Kill();
            }

            Directory.Delete(directory, recursive: true);
        }
    }

    [Fact]
    public Task NamesAndTransfers() => WithServerAsync(async (client, directory) =>
    {
        TestContext.Current.TestOutputHelper!.WriteLine(string.Join(" ", client.ServerExtensions.Select(e => $"{e.Key}={e.Value}")));
        Assert.Equal(Path.Join(directory, "remote"), await client.ResolvePathAsync());
        byte[] content = RandomNumberGenerator.GetBytes(3_000_001);
        await client.CreateDirectoryAsync("docs");
        Assert.Equal(content.Length, (await client.UploadAsync(new MemoryStream(content), "docs/big")).BytesTransferred);
        var back = new MemoryStream();
        Assert.Equal(content.Length, (await client.DownloadAsync("docs/big", back)).BytesTransferred);
        Assert.Equal(content, back.ToArray());

        await client.UploadAsync(new MemoryStream(content, 0, 1_000_000), "docs/part");
        Assert.Equal(2_000_001, (await client.ResumeUploadAsync(new MemoryStream(content), "docs/part")).BytesTransferred);
        string local = Path.Join(directory, "local.bin");
        await File.WriteAllBytesAsync(local + ".partial", content[..12345]);
        Assert.Equal(content.Length - 12345, (await client.ResumeDownloadAsync("docs/part", local)).BytesTransferred);
        Assert.Equal(content, await File.ReadAllBytesAsync(local));

        await client.SetPermissionsAsync("docs/part", 0x180);
        var when = new DateTimeOffset(2001, 2, 3, 4, 5, 6, TimeSpan.Zero);
        await client.SetLastModifiedAsync("docs/part", when);
        RemoteEntry entry = (await client.GetEntryAsync("docs/part"))!;
        Assert.Equal((0x180, when, 3_000_001L), (entry.Permissions, entry.LastModified, entry.Length));
        Assert.Equal(["big", "part"], (await client.ListAsync("docs")).Select(e => e.Name).Order());
        await Assert.ThrowsAsync<PathConflictException>(() => client.RenameAsync("docs/part", "docs/big"));
        await Assert.ThrowsAsync<PathConflictException>(() => client.CreateDirectoryAsync("docs"));
        await client.RenameAsync("docs/part", "docs/big", overwrite: true);
        Assert.Null(await client.GetEntryAsync("docs/part"));
        Assert.True((await client.GetSpaceAsync()).TotalBytes > 0);
        await Assert.ThrowsAsync<PathConflictException>(() => client.DeleteDirectoryAsync("docs"));
        await client.DeleteFileAsync("docs/big");
        await client.DeleteDirectoryAsync("docs");
        await Assert.ThrowsAsync<PathNotFoundException>(() => client.DeleteFileAsync("docs/big"));
    });

    [Fact]
    public Task DirectoriesBothWays() => WithServerAsync(async (client, directory) =>
    {
        string source = Path.Join(directory, "source");
        Directory.CreateDirectory(Path.Join(source, "sub", "deeper"));
        await File.WriteAllTextAsync(Path.Join(source, "a"), "a");
        await File.WriteAllBytesAsync(Path.Join(source, "sub", "b"), RandomNumberGenerator.GetBytes(200_000));
        await File.WriteAllTextAsync(Path.Join(source, "sub", "deeper", "empty"), "");
        DirectoryTransferResult up = await client.UploadDirectoryAsync(source, "tree");
        string target = Path.Join(directory, "target");
        DirectoryTransferResult down = await client.DownloadDirectoryAsync("tree", target);
        Assert.Equal((3, 2, 200_001L), (up.Files, up.Directories, up.BytesTransferred));
        Assert.Equal(up, down);
        Assert.Equal(await File.ReadAllBytesAsync(Path.Join(source, "sub", "b")), await File.ReadAllBytesAsync(Path.Join(target, "sub", "b")));
        Assert.Equal("", await File.ReadAllTextAsync(Path.Join(target, "sub", "deeper", "empty")));
    });

    [Fact]
    public Task PullsIntoALocalTargetAndPushesBack() => WithServerAsync(
        async (client, directory) =>
        {
            Storage target = Storage.Local(Path.Join(directory, "stored"), "{user}");
            await PullAndPushAsync(client, directory, target.Resolve("alice"), target);
        },
        new SftpClientSettings { UserName = "alice" });

    [Fact]
    public Task PullsIntoAnS3TargetAndPushesBack() => WithServerAsync(
        async (client, directory) =>
        {
            string bucket = await S3PeerTests.NewBucketAsync();
            Storage target = Storage.S3(bucket, "{user}", S3PeerTests.Settings());
            await PullAndPushAsync(client, directory, target.Resolve("alice"), target);
        },
        new SftpClientSettings { UserName = "alice" });

    private static async Task PullAndPushAsync(SftpClient client, string directory, StorageLocation location, Storage target)
    {
        byte[] content = RandomNumberGenerator.GetBytes(12_000_001);
        await File.WriteAllBytesAsync(Path.Join(directory, "remote", "report.bin"), content);
        TransferResult pulled = await client.DownloadAsync("report.bin", target);
        Assert.Equal(content.Length, pulled.Stored!.Length);

        await using (Stream stored = await location.Store.OpenReadAsync(location.Root.Append("report.bin")))
        {
            Assert.Equal(SHA256.HashData(content), await SHA256.HashDataAsync(stored));
        }

        Assert.Equal(content.Length, (await client.UploadAsync(target, "report.bin", "back.bin")).Length);
        await using FileStream pushed = File.OpenRead(Path.Join(directory, "remote", "back.bin"));
        Assert.Equal(SHA256.HashData(content), await SHA256.HashDataAsync(pushed));
        TestContext.Current.TestOutputHelper!.WriteLine($"{content.Length} bytes each way, SHA-256 {Convert.ToHexStringLower(SHA256.HashData(content))}");
    }

    // A file of many gigabytes would make the same point; the size is asked for so that ordinary runs stay quick.
    [Fact]
    public Task LargeFilesMoveInBoundedMemory() => WithServerAsync(async (client, directory) =>
    {
        long bytes = long.TryParse(Environment.GetEnvironmentVariable("ONEFILETRANSFER_LARGE_MB"), out long mb) ? mb << 20 : 0;
        Assert.SkipWhen(bytes == 0, "No size was asked for.");
        string path = Path.Join(directory, "remote", "large");
        byte[] piece = RandomNumberGenerator.GetBytes(1 << 20);
        using var written = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        await using (FileStream file = File.Create(path))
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
        await using (FileStream back = File.OpenRead(Path.Join(directory, "remote", "large-back")))
        {
            Assert.Equal(hash, await SHA256.HashDataAsync(back));
        }

        TestContext.Current.TestOutputHelper!.WriteLine(
            $"{bytes >> 20} MiB down and up: peak managed heap {peakHeap >> 20} MiB, peak working set {Process.GetCurrentProcess().PeakWorkingSet64 >> 20} MiB");
        Assert.True(peakHeap < 200 << 20);
    });
}
