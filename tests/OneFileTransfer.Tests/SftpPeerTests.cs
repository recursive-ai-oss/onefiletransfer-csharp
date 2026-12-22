using System.Diagnostics;
using System.Security.Cryptography;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Sftp;

namespace OneFileTransfer.Tests;

/// <summary>
/// The SFTP client against OpenSSH's <c>sftp-server</c> program over its standard input and output. Skipped unless
/// <c>ONEFILETRANSFER_SFTP_SERVER</c> names the program, such as the one <c>tools/fetch-sftp-peers.sh</c> unpacks.
/// </summary>
public sealed class SftpPeerTests
{
    private static async Task WithServerAsync(Func<SftpClient, string, Task> test)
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
            await using (SftpClient client = await SftpClient.ConnectAsync(server.StandardOutput.BaseStream, server.StandardInput.BaseStream))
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
        Assert.Equal(content.Length, await client.UploadAsync(new MemoryStream(content), "docs/big"));
        var back = new MemoryStream();
        Assert.Equal(content.Length, await client.DownloadAsync("docs/big", back));
        Assert.Equal(content, back.ToArray());

        await client.UploadAsync(new MemoryStream(content, 0, 1_000_000), "docs/part");
        Assert.Equal(2_000_001, await client.ResumeUploadAsync(new MemoryStream(content), "docs/part"));
        string local = Path.Join(directory, "local.bin");
        await File.WriteAllBytesAsync(local + ".partial", content[..12345]);
        Assert.Equal(content.Length - 12345, await client.ResumeDownloadAsync("docs/part", local));
        Assert.Equal(content, await File.ReadAllBytesAsync(local));

        await client.SetPermissionsAsync("docs/part", 0x180);
        var when = new DateTimeOffset(2001, 2, 3, 4, 5, 6, TimeSpan.Zero);
        await client.SetLastModifiedAsync("docs/part", when);
        SftpEntry entry = (await client.GetEntryAsync("docs/part"))!;
        Assert.Equal((0x180, when, 3_000_001L), (entry.Permissions, entry.LastModified, entry.Length));
        Assert.Equal(["big", "part"], (await client.ListAsync("docs")).Select(e => e.Name).Order());
        await Assert.ThrowsAsync<RemoteStorageException>(() => client.RenameAsync("docs/part", "docs/big"));
        await client.RenameAsync("docs/part", "docs/big", overwrite: true);
        Assert.Null(await client.GetEntryAsync("docs/part"));
        Assert.True((await client.GetSpaceAsync()).TotalBytes > 0);
        await Assert.ThrowsAsync<RemoteStorageException>(() => client.DeleteDirectoryAsync("docs"));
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
        SftpDirectoryResult up = await client.UploadDirectoryAsync(source, "tree");
        string target = Path.Join(directory, "target");
        SftpDirectoryResult down = await client.DownloadDirectoryAsync("tree", target);
        Assert.Equal((3, 2, 200_001L), (up.Files, up.Directories, up.BytesTransferred));
        Assert.Equal(up, down);
        Assert.Equal(await File.ReadAllBytesAsync(Path.Join(source, "sub", "b")), await File.ReadAllBytesAsync(Path.Join(target, "sub", "b")));
        Assert.Equal("", await File.ReadAllTextAsync(Path.Join(target, "sub", "deeper", "empty")));
    });
}
