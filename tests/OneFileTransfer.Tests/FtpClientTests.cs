using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Clients;
using RecursiveAI.OneFileTransfer.Ftp;
using RecursiveAI.OneFileTransfer.Stores;

namespace OneFileTransfer.Tests;

public class FtpClientTests
{
    [Fact]
    public async Task AServerThatRefusesTlsGetsNoCredentials()
    {
        using var server = new FakeFtpServer();
        server.Handlers["AUTH"] = (s, _) => s.SendAsync("502 no TLS here");
        FtpClientSettings settings = server.Settings with { Security = FtpSecurity.ExplicitTls, Password = "test-password-not-a-secret" };
        var refused = await Assert.ThrowsAsync<TransferProtocolException>(() => FtpClient.ConnectAsync(settings));
        Assert.Equal(502, refused.ReplyCode);
        Assert.Equal(["AUTH TLS"], server.Received);
        Assert.DoesNotContain("test-password", settings.ToString(), StringComparison.Ordinal);

        // Text slipped in behind the go-ahead would be read as if it had been protected.
        server.Handlers["AUTH"] = (s, _) => s.SendAsync("234 go\r\n230 you are in");
        refused = await Assert.ThrowsAsync<TransferProtocolException>(() => FtpClient.ConnectAsync(settings));
        Assert.Contains("ahead", refused.Message, StringComparison.Ordinal);
        Assert.False(server.Saw("USER"));
    }

    [Fact]
    public async Task ARefusedLoginIsAnAuthenticationFailureThatQuotesNothing()
    {
        using var server = new FakeFtpServer();
        server.Handlers["PASS"] = (s, password) => s.SendAsync("530 wrong: " + password);
        var refused = await Assert.ThrowsAsync<AuthenticationFailedException>(() =>
            FtpClient.ConnectAsync(server.Settings with { Password = "test-password-not-a-secret" }));
        Assert.Equal(530, refused.ReplyCode);
        Assert.DoesNotContain("test-password", refused.ToString(), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ADownloadWhoseLengthNothingConfirmsSaysSo(bool answersSize)
    {
        using var server = new FakeFtpServer();
        server.Files["f"] = "content"u8.ToArray();
        if (!answersSize)
        {
            server.Handlers["SIZE"] = (s, _) => s.SendAsync("502 no");

            // A cut data connection that the server reports as complete.
            server.Handlers["RETR"] = (s, _) => s.TransferAsync(data => data.WriteAsync("cont"u8.ToArray()).AsTask());
        }

        await using FtpClient client = await FtpClient.ConnectAsync(server.Settings);
        var received = new MemoryStream();
        TransferResult result = await client.DownloadAsync("f", received);

        Assert.Equal(!answersSize, result.LengthNotConfirmed);
        Assert.Equal(answersSize ? "content" : "cont", Encoding.UTF8.GetString(received.ToArray()));
    }

    [Theory]
    [InlineData("a\r\nDELE b")]
    [InlineData("a\nb")]
    [InlineData("a\0b")]
    public async Task NamesWithLineEndsOrNulAreRefusedBeforeAnythingIsSent(string name)
    {
        using var server = new FakeFtpServer();
        await using FtpClient client = await FtpClient.ConnectAsync(server.Settings);
        int sent = server.Received.Count;
        var store = new MemoryFileStore();
        StorageLocation location = Storage.Custom(store).Resolve("a");
        Func<Task>[] calls =
        [
            () => client.DeleteFileAsync(name),
            () => client.DeleteDirectoryAsync(name),
            () => client.CreateDirectoryAsync(name),
            () => client.RenameAsync("a", name),
            () => client.RenameAsync(name, "a"),
            () => client.ListAsync(name),
            () => client.GetEntryAsync(name),
            () => client.DownloadAsync(name, new MemoryStream()),
            () => client.DownloadAsync(name, location, "x"),
            () => client.UploadAsync(new MemoryStream(), name),
            () => client.UploadDirectoryAsync(location, "", name),
            () => client.DownloadDirectoryAsync(name, location),
            () => FtpClient.ConnectAsync(server.Settings with { UserName = name }),
        ];
        foreach (Func<Task> call in calls)
        {
            await Assert.ThrowsAsync<PermissionDeniedException>(call);
        }

        Assert.Equal(sent, server.Received.Count);
    }

    [Fact]
    public async Task APassiveReplyNamingAnotherHostIsNotFollowed()
    {
        using var server = new FakeFtpServer { Files = { ["f"] = [1, 2, 3] } };
        server.Handlers["EPSV"] = (s, _) => s.SendAsync("500 what");
        server.Handlers["PASV"] = (s, _) =>
        {
            int port = s.ListenForData();
            return s.SendAsync($"227 ok (192,0,2,1,{port >> 8},{port & 255})");
        };
        await using (FtpClient client = await FtpClient.ConnectAsync(server.Settings))
        {
            var refused = await Assert.ThrowsAsync<TransferProtocolException>(() => client.DownloadAsync("f", new MemoryStream()));
            Assert.Contains("another host", refused.Message, StringComparison.Ordinal);
            Assert.False(server.Saw("RETR"));
        }

        // Asked to, the client goes to the server's own address at that port instead.
        await using FtpClient behindNat = await FtpClient.ConnectAsync(server.Settings with { ReplacePassiveAddress = true });
        var into = new MemoryStream();
        await behindNat.DownloadAsync("f", into);
        Assert.Equal([1, 2, 3], into.ToArray());
    }

    [Theory]
    [InlineData(true, "type=file;size=1; ../x\r\n")]
    [InlineData(true, "type=dir; a/b\r\n")]
    [InlineData(false, "-rw-r--r-- 1 o g 1 Jan 01 2020 ../x\r\n")]
    public async Task AListedNameThatIsAPathIsRefused(bool mlsd, string listing)
    {
        using var server = new FakeFtpServer { Listing = listing };
        if (!mlsd)
        {
            server.Features = "211 none";
        }

        var store = new MemoryFileStore();
        await using FtpClient client = await FtpClient.ConnectAsync(server.Settings);
        await Assert.ThrowsAsync<PermissionDeniedException>(() => client.ListAsync());
        await Assert.ThrowsAsync<PermissionDeniedException>(() => client.DownloadDirectoryAsync("d", Storage.Custom(store).Resolve("a")));
        Assert.Empty((await store.ListAsync(VirtualPath.Root, new ListRequest { Recursive = true })).Entries);
        Assert.False(server.Saw("RETR"));
    }

    [Theory]
    [InlineData("a:stream")]
    [InlineData("..\\x")]
    [InlineData("CON")]
    public async Task AListedNameThatStorageRefusesIsNeverWritten(string name)
    {
        using var server = new FakeFtpServer { Listing = $"type=file;size=1; ok\r\ntype=file;size=1; {name}\r\n", Files = { ["d/ok"] = [1] } };
        var store = new MemoryFileStore();
        string local = Directory.CreateTempSubdirectory().FullName;
        try
        {
            await using FtpClient client = await FtpClient.ConnectAsync(server.Settings);
            Assert.Contains(await client.ListAsync("d"), e => e.Name == name);
            await Assert.ThrowsAsync<PermissionDeniedException>(() => client.DownloadDirectoryAsync("d", Storage.Custom(store).Resolve("a")));
            await Assert.ThrowsAsync<PermissionDeniedException>(() => client.DownloadDirectoryAsync("d", local));
            await Assert.ThrowsAsync<PermissionDeniedException>(() => client.DownloadAsync("d/" + name, Storage.Custom(store).Resolve("a")));
            Assert.Empty((await store.ListAsync(VirtualPath.Root, new ListRequest { Recursive = true })).Entries);
            Assert.Empty(Directory.GetFileSystemEntries(local));
        }
        finally
        {
            Directory.Delete(local, recursive: true);
        }
    }

    [Theory]
    [InlineData("220-never\r\n ends")]
    [InlineData("hello")]
    [InlineData("22")]
    [InlineData("220x")]
    [InlineData("")]
    public async Task ABrokenOrSilentGreetingFailsInTime(string greeting)
    {
        using var server = new FakeFtpServer { Greeting = greeting };
        var clock = Stopwatch.StartNew();
        await Assert.ThrowsAsync<TransferProtocolException>(() => FtpClient.ConnectAsync(server.Settings));
        Assert.True(clock.Elapsed < TimeSpan.FromSeconds(10));
    }

    [Theory]
    [InlineData("endless lines")]
    [InlineData("one endless line")]
    [InlineData("endless preliminaries")]
    [InlineData("trickle")]
    public async Task AnEndlessReplyFailsInTimeAndClosesTheConnection(string how)
    {
        using var server = new FakeFtpServer();
        server.Handlers["DELE"] = async (s, _) =>
        {
            if (how == "endless lines")
            {
                await s.SendAsync("250-start");
            }

            while (true)
            {
                await s.SendAsync(how switch
                {
                    "endless lines" => new string('x', 500),
                    "one endless line" => new string('2', 100_000),
                    "endless preliminaries" => "150 wait",
                    _ => "250-more",
                });
                if (how == "trickle")
                {
                    await Task.Delay(200);
                }
            }
        };
        await using FtpClient client = await FtpClient.ConnectAsync(server.Settings);
        var clock = Stopwatch.StartNew();
        await Assert.ThrowsAsync<TransferProtocolException>(() => client.DeleteFileAsync("f"));
        Assert.True(clock.Elapsed < TimeSpan.FromSeconds(10));
        Assert.False(client.IsConnected);
        await Assert.ThrowsAsync<TransferProtocolException>(() => client.DeleteFileAsync("f"));
    }

    [Fact]
    public async Task AStalledDownloadTimesOutAndStoresNothing()
    {
        using var server = new FakeFtpServer { Files = { ["f"] = new byte[100] } };
        server.Handlers["RETR"] = (s, _) => s.TransferAsync(
            async data =>
            {
                await data.WriteAsync(new byte[10]);
                await data.CopyToAsync(Stream.Null); // Until the client gives up.
            },
            "426 cut");
        var store = new MemoryFileStore();
        await using FtpClient client = await FtpClient.ConnectAsync(server.Settings);
        var clock = Stopwatch.StartNew();
        var failed = await Assert.ThrowsAsync<TransferProtocolException>(() => client.DownloadAsync("f", Storage.Custom(store).Resolve("a")));
        Assert.True(clock.Elapsed < TimeSpan.FromSeconds(10));
        Assert.Equal(426, failed.ReplyCode);
        Assert.Null(await store.StatAsync(VirtualPath.Parse("/a/f")));
        Assert.True(client.IsConnected);
        Assert.Empty(await client.ListAsync());
    }

    [Fact]
    public async Task AShortFileWithAHappyReplyIsNotCommitted()
    {
        using var server = new FakeFtpServer { Files = { ["f"] = new byte[100] } };
        server.Handlers["RETR"] = (s, _) => s.TransferAsync(data => data.WriteAsync(new byte[60]).AsTask());
        var store = new MemoryFileStore();
        string local = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName());
        await using FtpClient client = await FtpClient.ConnectAsync(server.Settings);
        await Assert.ThrowsAsync<TransferProtocolException>(() => client.DownloadAsync("f", Storage.Custom(store).Resolve("a")));
        await Assert.ThrowsAsync<TransferProtocolException>(() => client.DownloadAsync("f", local));
        Assert.Equal(0, store.UsedBytes);
        Assert.False(File.Exists(local));
        Assert.Empty(Directory.GetFiles(Path.GetTempPath(), Path.GetFileName(local) + "*"));
    }

    [Fact]
    public async Task EndlessListingsAndOversizedFilesAreRefused()
    {
        using var server = new FakeFtpServer { Files = { ["f"] = new byte[100] } };
        server.Handlers["MLSD"] = (s, _) => s.TransferAsync(
            async data =>
            {
                byte[] line = "type=file; x\r\n"u8.ToArray();
                while (true)
                {
                    await data.WriteAsync(line);
                }
            },
            "426 cut");
        await using FtpClient client = await FtpClient.ConnectAsync(server.Settings with { MaxListingEntries = 100, MaxFileBytes = 50 });
        var limit = await Assert.ThrowsAnyAsync<FileTransferException>(() => client.ListAsync());
        Assert.Equal(FailureKind.Limit, limit.Kind);
        await Assert.ThrowsAsync<LimitExceededException>(() => client.DownloadAsync("f", new MemoryStream()));
    }

    [Fact]
    public async Task InActiveModeOnlyTheServersAddressMayConnect()
    {
        using var server = new FakeFtpServer { Files = { ["f"] = [7] } };
        IPEndPoint? target = null;
        server.Handlers["EPRT"] = (s, argument) =>
        {
            string[] parts = argument.Split('|');
            target = new IPEndPoint(IPAddress.Parse(parts[2]), int.Parse(parts[3]));
            return s.SendAsync("200 ok");
        };
        server.Handlers["RETR"] = async (s, _) =>
        {
            await s.SendAsync("150 coming");

            // A third party gets there first, from another address.
            using var stranger = new TcpClient(new IPEndPoint(IPAddress.Parse("127.0.0.2"), 0));
            await stranger.ConnectAsync(target!);
            await stranger.GetStream().WriteAsync(new byte[] { 66 });
            using (var own = new TcpClient(new IPEndPoint(IPAddress.Loopback, 0)))
            {
                await own.ConnectAsync(target!);
                await own.GetStream().WriteAsync(new byte[] { 7 });
            }

            await s.SendAsync("226 done");
        };
        Assert.SkipUnless(Loopback.HasSecondAddress, "Only 127.0.0.1 is configured on the loopback interface.");
        await using FtpClient client = await FtpClient.ConnectAsync(server.Settings with { DataConnectionMode = FtpDataConnectionMode.Active });
        var into = new MemoryStream();
        await client.DownloadAsync("f", into);
        Assert.Equal([7], into.ToArray());
    }

    [Fact]
    public async Task ListingsInTheUnixAndDosFormsAreUnderstood()
    {
        using var server = new FakeFtpServer
        {
            Features = "211 none",
            Listing = "total 8\r\n"
                + "drwxr-xr-x    2 ftp      ftp          4096 Jan 05  2020 a dir\r\n"
                + "-rw-r--r--    1 1000     1000      5000000000 Mar 10 2021  lead and Jan 2 3 \r\n"
                + "-rw-r--r--    1 owner 12 Dec 31 23:59 no-group\r\n"
                + "lrwxrwxrwx    1 o g 3 Jan 01 2020 link -> /etc\r\n"
                + "drwxr-xr-x    2 ftp ftp 4096 Jan 05 2020 .\r\n"
                + "02-03-21  03:45PM       <DIR>          dos dir\r\n"
                + "12-31-2019  23:05              1234 dos.txt\r\n",
        };
        await using FtpClient client = await FtpClient.ConnectAsync(server.Settings);
        IReadOnlyList<RemoteEntry> entries = await client.ListAsync("d");
        Assert.Equal(["a dir", " lead and Jan 2 3 ", "no-group", "link", "dos dir", "dos.txt"], entries.Select(e => e.Name));
        Assert.Equal("d/a dir", entries[0].Path);
        Assert.Equal((RemoteEntryKind.Directory, new DateTimeOffset(2020, 1, 5, 0, 0, 0, TimeSpan.Zero)), (entries[0].Kind, entries[0].LastModified));
        Assert.Equal(5_000_000_000, entries[1].Length);
        Assert.True(entries[2].LastModified <= DateTimeOffset.UtcNow.AddDays(1));
        Assert.Equal(RemoteEntryKind.Link, entries[3].Kind);
        Assert.Equal(new DateTimeOffset(2021, 2, 3, 15, 45, 0, TimeSpan.Zero), entries[4].LastModified);
        Assert.Equal((RemoteEntryKind.File, 1234L), (entries[5].Kind, entries[5].Length));
        Assert.Equal("CWD /", server.Received.Last(l => l.StartsWith("CWD", StringComparison.Ordinal)));

        server.Listing = "something else entirely\r\n";
        await Assert.ThrowsAsync<TransferProtocolException>(() => client.ListAsync());
    }

    [Fact]
    public async Task MachineListingsAreUnderstoodAndAFileWithoutATransferIsNotStored()
    {
        using var server = new FakeFtpServer
        {
            Listing = "type=cdir; .\r\ntype=pdir; ..\r\n"
                + "Type=file;Size=12;Modify=20200102030405.678;UNIX.mode=0644; a; b \r\n"
                + "type=dir;modify=20200102030405; d\r\n"
                + "type=OS.unix=slink:/etc; l\r\n",
        };
        server.Handlers["MLST"] = (s, path) => s.SendAsync($"250-facts\r\n type=file;size=12; /{path}\r\n250 end");
        await using FtpClient client = await FtpClient.ConnectAsync(server.Settings);
        IReadOnlyList<RemoteEntry> entries = await client.ListAsync("/top");
        Assert.Equal(["a; b ", "d", "l"], entries.Select(e => e.Name));
        Assert.Equal(new RemoteEntry("a; b ", "/top/a; b ", RemoteEntryKind.File, 12, new DateTimeOffset(2020, 1, 2, 3, 4, 5, TimeSpan.Zero)), entries[0]);
        Assert.Equal((RemoteEntryKind.Directory, RemoteEntryKind.Link), (entries[1].Kind, entries[2].Kind));
        Assert.Equal((RemoteEntryKind.File, 12L), ((await client.GetEntryAsync("f"))!.Kind, (await client.GetEntryAsync("f"))!.Length));

        // A success reply to RETR with no transfer is not an empty file.
        server.Handlers["RETR"] = (s, _) => s.SendAsync("226 nothing to do");
        var store = new MemoryFileStore();
        await Assert.ThrowsAsync<TransferProtocolException>(() => client.DownloadAsync("f", Storage.Custom(store).Resolve("a")));
        Assert.Null(await store.StatAsync(VirtualPath.Parse("/a/f")));
    }

    [Fact]
    public async Task AServerWithoutEprtIsSentPort()
    {
        using var server = new FakeFtpServer();
        IPEndPoint? target = null;
        server.Handlers["EPRT"] = (s, _) => s.SendAsync("500 what");
        server.Handlers["PORT"] = (s, argument) =>
        {
            int[] n = argument.Split(',').Select(int.Parse).ToArray();
            target = new IPEndPoint(new IPAddress([(byte)n[0], (byte)n[1], (byte)n[2], (byte)n[3]]), (n[4] << 8) | n[5]);
            return s.SendAsync("200 ok");
        };
        server.Handlers["MLSD"] = async (s, _) =>
        {
            await s.SendAsync("150 coming");
            using (var data = new TcpClient(new IPEndPoint(IPAddress.Loopback, 0)))
            {
                await data.ConnectAsync(target!);
                await data.GetStream().WriteAsync("type=file; x\r\n"u8.ToArray());
            }

            await s.SendAsync("226 done");
        };
        await using FtpClient client = await FtpClient.ConnectAsync(server.Settings with { DataConnectionMode = FtpDataConnectionMode.Active });
        Assert.Equal("x", Assert.Single(await client.ListAsync()).Name);
    }

    [Theory]
    [InlineData("229 ok")]
    [InlineData("229 ok (|||0|)")]
    [InlineData("229 ok (|||99999|)")]
    [InlineData("229 (")]
    public async Task AMalformedPassiveReplyIsAProtocolError(string reply)
    {
        using var server = new FakeFtpServer();
        server.Handlers["EPSV"] = (s, _) => s.SendAsync(reply);
        await using FtpClient client = await FtpClient.ConnectAsync(server.Settings);
        await Assert.ThrowsAsync<TransferProtocolException>(() => client.ListAsync());

        server.Handlers["EPSV"] = (s, _) => s.SendAsync("500 no");
        server.Handlers["PASV"] = (s, _) => s.SendAsync("227 (1,2,3,4,999,1)");
        await Assert.ThrowsAsync<TransferProtocolException>(() => client.ListAsync());
    }
}
