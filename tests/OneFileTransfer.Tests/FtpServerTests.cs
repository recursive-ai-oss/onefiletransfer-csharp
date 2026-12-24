using RecursiveAI.OneFileTransfer.Stores;
using System.Diagnostics;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Auditing;
using RecursiveAI.OneFileTransfer.Ftp;
using RecursiveAI.OneFileTransfer.Ftp.Server;
using RecursiveAI.OneFileTransfer.Limits;
using RecursiveAI.OneFileTransfer.Tls;

namespace OneFileTransfer.Tests;

public class FtpServerTests
{
    [Fact]
    public async Task FilesRoundTripOverExplicitTlsAndEachUploadIsReportedOnce()
    {
        await using var server = new FtpRig();
        using FtpProbe ftp = await server.LoginAsync();

        await ftp.ExpectAsync("MKD docs", 257);
        await ftp.ExpectAsync("CWD docs", 250);
        Assert.Contains("\"/docs\"", await ftp.ExpectAsync("PWD", 257), StringComparison.Ordinal);
        await ftp.UploadAsync("STOR a file.txt", "hello");
        Assert.Equal("hello", await server.Rig.ReadAsync("alice/docs/a file.txt"));
        Assert.Equal("hello", await ftp.DownloadAsync("RETR a file.txt"));
        Assert.Contains("213 5", await ftp.ExpectAsync("SIZE a file.txt", 213), StringComparison.Ordinal);
        await ftp.ExpectAsync("MDTM a file.txt", 213);
        Assert.Contains("type=file;size=5;", await ftp.DownloadAsync("MLSD"), StringComparison.Ordinal);
        Assert.Matches(@"^-rw-r--r-- 1 ftp ftp +5 \w{3} \d\d \d\d:\d\d a file\.txt\r\n$", await ftp.DownloadAsync("LIST -a"));
        Assert.Equal("a file.txt\r\n", await ftp.DownloadAsync("NLST"));
        Assert.Contains(" type=file;size=5;", await ftp.ExpectAsync("MLST a file.txt", 250), StringComparison.Ordinal);
        await ftp.ExpectAsync("APPE a file.txt", 425);
        await ftp.UploadAsync("APPE a file.txt", " world");
        await ftp.ExpectAsync("REST 6", 350);
        Assert.Equal("world", await ftp.DownloadAsync("RETR a file.txt"));
        await ftp.ExpectAsync("REST 6", 350);
        await ftp.UploadAsync("STOR a file.txt", "there");
        Assert.Equal("hello there", await server.Rig.ReadAsync("alice/docs/a file.txt"));
        await ftp.ExpectAsync("RNFR a file.txt", 350);
        await ftp.ExpectAsync("RNTO b.txt", 250);
        await ftp.ExpectAsync("DELE b.txt", 250);
        await ftp.ExpectAsync("CDUP", 250);
        await ftp.ExpectAsync("RMD docs", 250);
        await ftp.ExpectAsync("QUIT", 221);

        Assert.Equal(["upload /docs/a file.txt", "upload /docs/a file.txt", "upload /docs/a file.txt"], server.Rig.EventsOf("upload"));
        Assert.DoesNotContain(server.Rig.Audit, a => (a.Detail + a.Path).Contains(Rig.Password, StringComparison.Ordinal));
    }

    [Fact]
    public async Task ImplicitTlsAndActiveModeWork()
    {
        await using var server = new FtpRig(configure: s => s with { ImplicitTls = true });
        using FtpProbe ftp = await FtpProbe.ConnectAsync(server.Server.LocalEndPoint, greet: false);
        await ftp.SecureAsync();
        await ftp.ExpectAsync(null, 220);
        await ftp.ExpectAsync("USER alice", 331);
        await ftp.ExpectAsync("PASS " + Rig.Password, 230);

        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        await ftp.ExpectAsync($"PORT 127,0,0,1,{port >> 8},{port & 255}", 200);
        await ftp.ExpectAsync("STOR active.txt", 150);
        using TcpClient data = await listener.AcceptTcpClientAsync();
        await using SslStream tls = await FtpProbe.TlsAsync(data.GetStream());
        await tls.WriteAsync("by port"u8.ToArray());
        await FtpProbe.EndAsync(data, tls);
        await ftp.ExpectAsync(null, 226);
        Assert.Equal("by port", await server.Rig.ReadAsync("alice/active.txt"));
    }

    [Fact]
    public async Task PlaintextAndAnonymousAreRefusedUnlessEnabled()
    {
        await using (var server = new FtpRig())
        {
            using FtpProbe ftp = await server.ConnectAsync();
            await ftp.ExpectAsync("USER alice", 530);
            await ftp.ExpectAsync("PASS " + Rig.Password, 503);
            await ftp.ExpectAsync("LIST", 530);
            await ftp.ExpectAsync("PBSZ 0", 503);
            await ftp.ExpectAsync("AUTH SSL", 504);
            await ftp.ExpectAsync("AUTH TLS", 234);
            await ftp.SecureAsync();
            await ftp.ExpectAsync("USER anonymous", 530);
            await ftp.ExpectAsync("USER FTP", 530);
            await ftp.ExpectAsync("CCC", 534);
            await ftp.ExpectAsync("REIN", 502);
        }

        await using (var server = new FtpRig(configure: s => s with { Tls = null }))
        {
            using FtpProbe ftp = await server.ConnectAsync();
            await ftp.ExpectAsync("AUTH TLS", 502);
            await ftp.ExpectAsync("USER alice", 530);
        }

        await using (var server = new FtpRig(configure: s => s with { AllowPlaintextLogin = true, AllowAnonymous = true }))
        {
            using FtpProbe ftp = await server.ConnectAsync();
            await ftp.ExpectAsync("USER anonymous", 331);
            await ftp.ExpectAsync("PASS " + Rig.Password, 230);
            await ftp.UploadAsync("STOR plain.txt", "in the clear");
            Assert.Equal("in the clear", await ftp.DownloadAsync("RETR plain.txt"));
        }
    }

    [Fact]
    public async Task DataConnectionsMustBeProtectedUnlessClearOnesAreEnabled()
    {
        foreach (bool allow in new[] { false, true })
        {
            await using var server = new FtpRig(configure: s => s with { AllowClearDataConnections = allow });
            using FtpProbe ftp = await server.ConnectAsync();
            await ftp.ExpectAsync("AUTH TLS", 234);
            await ftp.SecureAsync();
            await ftp.ExpectAsync("USER alice", 331);
            await ftp.ExpectAsync("PASS " + Rig.Password, 230);
            if (!allow)
            {
                await ftp.PassivePortAsync();
                await ftp.ExpectAsync("LIST", 521);
                await ftp.ExpectAsync("STOR x", 521);
                await ftp.ExpectAsync("PBSZ 0", 200);
                await ftp.ExpectAsync("PROT C", 534);
                await ftp.ExpectAsync("PROT S", 536);
                await ftp.ExpectAsync("RETR x", 521);
                await ftp.ExpectAsync("PROT P", 200);
                await ftp.ExpectAsync("RETR x", 550);
                continue;
            }

            await ftp.ExpectAsync("PBSZ 0", 200);
            await ftp.ExpectAsync("PROT C", 200);
            using TcpClient data = await ftp.OpenDataAsync();
            await ftp.ExpectAsync("STOR clear.txt", 150);
            await data.GetStream().WriteAsync("clear"u8.ToArray());
            data.Client.Shutdown(SocketShutdown.Send);
            await ftp.ExpectAsync(null, 226);
            Assert.Equal("clear", await server.Rig.ReadAsync("alice/clear.txt"));
        }
    }

    [Theory]
    [InlineData("PORT 127,0,0,2,200,10")]
    [InlineData("PORT 10,0,0,1,200,10")]
    [InlineData("PORT 127,0,0,1,0,22")]
    [InlineData("PORT 127,0,0,1,3,255")]
    [InlineData("EPRT |1|127.0.0.2|51210|")]
    [InlineData("EPRT |1|127.0.0.1|25|")]
    [InlineData("EPRT |2|::1|51210|")]
    public async Task ActiveModeToAThirdPartyOrAServicePortIsRefused(string command)
    {
        await using var server = new FtpRig();
        using FtpProbe ftp = await server.LoginAsync();
        await ftp.ExpectAsync(command, 504);
        await ftp.ExpectAsync("LIST", 425);
    }

    [Fact]
    public async Task APassiveConnectionFromAnotherAddressIsClosedWithoutData()
    {
        Assert.SkipUnless(Loopback.HasSecondAddress, "Only 127.0.0.1 is configured on the loopback interface.");
        await using var server = new FtpRig(configure: s => s with { DataConnectionTimeout = TimeSpan.FromSeconds(2) });
        await server.Rig.SeedAsync("alice/secret.txt", "secret");
        using FtpProbe ftp = await server.LoginAsync();

        // Only the intruder: nothing for it, and the transfer fails.
        using (TcpClient intruder = await ftp.OpenDataAsync(from: "127.0.0.2"))
        {
            await ftp.ExpectAsync("RETR secret.txt", 150);
            Assert.Equal(0, await ReadOrResetAsync(intruder));
            await ftp.ExpectAsync(null, 425);
        }

        // The intruder first, then the client: the client is served.
        int port = await ftp.PassivePortAsync();
        using var first = new TcpClient(new IPEndPoint(IPAddress.Parse("127.0.0.2"), 0));
        await first.ConnectAsync(IPAddress.Loopback, port);
        using var mine = new TcpClient();
        await mine.ConnectAsync(IPAddress.Loopback, port);
        await ftp.ExpectAsync("RETR secret.txt", 150);
        await using SslStream tls = await FtpProbe.TlsAsync(mine.GetStream());
        var content = new MemoryStream();
        await tls.CopyToAsync(content);
        Assert.Equal("secret", Encoding.UTF8.GetString(content.ToArray()));
        Assert.Equal(0, await ReadOrResetAsync(first));
        await ftp.ExpectAsync(null, 226);
    }

    [Theory]
    [InlineData("CWD")]
    [InlineData("MKD")]
    [InlineData("RMD")]
    [InlineData("DELE")]
    [InlineData("SIZE")]
    [InlineData("MDTM")]
    [InlineData("MLST")]
    [InlineData("RNFR")]
    [InlineData("STAT")]
    [InlineData("MFMT 20300101000000")]
    [InlineData("RETR")]
    [InlineData("STOR")]
    [InlineData("APPE")]
    [InlineData("LIST")]
    [InlineData("NLST")]
    [InlineData("MLSD")]
    public async Task EveryPathCommandRefusesEscapes(string command)
    {
        await using var server = new FtpRig();
        await server.Rig.SeedAsync("bob/secret.txt", "secret");
        using FtpProbe ftp = await server.LoginAsync();
        foreach (string path in new[] { "../bob/secret.txt", "/../bob/secret.txt", "a/../../bob", "..\\bob\\secret.txt", "//host/share", "C:/x", "CON", "x:stream" })
        {
            if (command is "RETR" or "STOR" or "APPE" or "LIST" or "NLST" or "MLSD")
            {
                await ftp.PassivePortAsync();
            }

            string reply = await ftp.ExpectAsync($"{command} {path}", 550);
            Assert.Contains("Permission denied", reply, StringComparison.Ordinal);
        }

        // RNTO escapes too.
        await server.Rig.SeedAsync("alice/mine.txt", "mine");
        await ftp.ExpectAsync("RNFR mine.txt", 350);
        await ftp.ExpectAsync("RNTO ../bob/mine.txt", 550);
        await ftp.ExpectAsync("CDUP", 550);
        Assert.Equal("secret", await server.Rig.ReadAsync("bob/secret.txt"));
        Assert.Empty(server.Rig.EventsOf("upload"));
        Assert.Contains(server.Rig.Audit, a => a.Action == AuditAction.ResolvePath && a.Outcome == AuditOutcome.Denied);
    }

    [Theory]
    [InlineData(Permissions.Read, "RETR file")]
    [InlineData(Permissions.Write, "STOR new")]
    [InlineData(Permissions.Write, "APPE file")]
    [InlineData(Permissions.Write, "MFMT 20300101000000 file")]
    [InlineData(Permissions.Delete, "DELE file")]
    [InlineData(Permissions.Delete, "RMD dir")]
    [InlineData(Permissions.Delete, "RNTO other")]
    [InlineData(Permissions.Write, "RNTO other")]
    [InlineData(Permissions.List, "LIST")]
    [InlineData(Permissions.List, "LIST file")]
    [InlineData(Permissions.List, "MLSD")]
    [InlineData(Permissions.CreateDirectory, "MKD made")]
    public async Task EveryMissingPermissionIsRefused(Permissions missing, string command)
    {
        var rig = new Rig { Permissions = Permissions.All & ~missing };
        await rig.SeedAsync("alice/file", "content");
        await rig.Store.CreateDirectoryAsync(Rig.P("alice/dir"));
        await using var server = new FtpRig(rig);
        using FtpProbe ftp = await server.LoginAsync();
        if (command.StartsWith("RNTO", StringComparison.Ordinal))
        {
            await ftp.ExpectAsync("RNFR file", 350);
        }

        if (command.Split(' ')[0] is "RETR" or "STOR" or "APPE" or "LIST" or "MLSD")
        {
            await ftp.PassivePortAsync();
        }

        Assert.Contains("Permission denied", await ftp.ExpectAsync(command, 550), StringComparison.Ordinal);
        Assert.Equal("content", await rig.ReadAsync("alice/file"));
        Assert.True(await rig.ExistsAsync("alice/dir"));
        Assert.False(await rig.ExistsAsync("alice/new"));
        Assert.False(await rig.ExistsAsync("alice/made"));
    }

    [Fact]
    public async Task PassingTheQuotaMidUploadGets552AndLeavesNothing()
    {
        var rig = new Rig { Quota = 100_000 };
        await using var server = new FtpRig(rig);
        using FtpProbe ftp = await server.LoginAsync();
        (TcpClient socket, Stream stream) = await ftp.BeginTransferAsync("STOR big");
        using (socket)
        {
            try
            {
                for (int i = 0; i < 100; i++)
                {
                    await stream.WriteAsync(new byte[10_000]);
                }

                await FtpProbe.EndAsync(socket, stream);
            }
            catch (Exception e) when (e is IOException or SocketException)
            {
                // The server resets the data connection.
            }

            await ftp.ExpectAsync(null, 552);
        }

        Assert.False(await rig.ExistsAsync("alice/big"));
        Assert.Empty(rig.EventsOf("upload"));
        Assert.Contains("550", await ftp.ExpectAsync("SIZE big", 550), StringComparison.Ordinal);
    }

    [Fact]
    public async Task AnUploadThePreCommitHookRejectsLeavesNothing()
    {
        var rig = new Rig(preCommit: _ => new(false));
        await using var server = new FtpRig(rig);
        using FtpProbe ftp = await server.LoginAsync();
        Assert.Contains("rejected", await ftp.UploadAsync("STOR no", "bad", code: 550), StringComparison.Ordinal);
        Assert.False(await rig.ExistsAsync("alice/no"));
        Assert.Empty(rig.EventsOf("upload"));
        await ftp.ExpectAsync("SIZE no", 550);
    }

    [Theory]
    [InlineData(false, "APPE")]
    [InlineData(true, "APPE")]
    [InlineData(true, "STOR")]
    public async Task AnUploadCutOffWithoutCloseNotifyIsKeptForResumeAndNotPublished(bool overExisting, string resume)
    {
        await using var server = new FtpRig();
        if (overExisting)
        {
            await server.Rig.SeedAsync("alice/cut", "old");
        }

        using (FtpProbe ftp = await server.LoginAsync())
        {
            (TcpClient socket, Stream stream) = await ftp.BeginTransferAsync("STOR cut");
            using (socket)
            {
                await stream.WriteAsync("first part,"u8.ToArray());

                // A bare TCP close, as a truncating attacker or a dying client would leave it.
                socket.Client.Shutdown(SocketShutdown.Send);
                Assert.Contains("close_notify", await ftp.ExpectAsync(null, 426), StringComparison.Ordinal);
            }
        }

        Assert.Empty(server.Rig.EventsOf("upload"));
        Assert.Equal(overExisting, await server.Rig.ExistsAsync("alice/cut"));
        using FtpProbe again = await server.LoginAsync();
        Assert.Contains("213 11", await again.ExpectAsync("SIZE cut", 213), StringComparison.Ordinal);
        if (resume == "STOR")
        {
            await again.ExpectAsync("REST 11", 350);
        }

        await again.UploadAsync(resume + " cut", " second");
        Assert.Equal("first part, second", await server.Rig.ReadAsync("alice/cut"));
        Assert.Equal(["upload /cut"], server.Rig.EventsOf("upload"));
    }

    // Many TLS records, cut by a close or by silence, the last of them only partly sent: every whole one is kept.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ALongUploadCutInsideARecordKeepsEveryByteReceivedAndResumes(bool stall)
    {
        await using FtpRig server = FtpRig.WithLimits(new TransferLimits { IdleTimeout = TimeSpan.FromSeconds(2) });
        byte[] content = Encoding.ASCII.GetBytes(string.Concat(Enumerable.Range(0, 40_000).Select(i => $"{i:D9};")));
        const int Sent = 300_000;
        using (FtpProbe ftp = await server.LoginAsync())
        {
            (TcpClient socket, Stream stream) = await ftp.BeginTransferAsync("STOR long");
            using (socket)
            {
                await stream.WriteAsync(content.AsMemory(0, Sent));

                // Most of another record, which never arrives whole: enough that some of it is still waiting when the last whole
                // record is read.
                byte[] partial = new byte[16_000];
                new byte[] { 0x17, 0x03, 0x03, 0x40, 0x00 }.CopyTo(partial, 0);
                await socket.GetStream().WriteAsync(partial);
                if (!stall)
                {
                    socket.Client.Shutdown(SocketShutdown.Send);
                }

                await ftp.ExpectAsync(null, 426);
            }
        }

        using FtpProbe again = await server.LoginAsync();
        Assert.Contains($"213 {Sent}", await again.ExpectAsync("SIZE long", 213), StringComparison.Ordinal);
        await again.ExpectAsync($"REST {Sent}", 350);
        await again.UploadAsync("STOR long", Encoding.ASCII.GetString(content, Sent, content.Length - Sent));
        Assert.Equal(Encoding.ASCII.GetString(content), await server.Rig.ReadAsync("alice/long"));
        Assert.Equal(["upload /long"], server.Rig.EventsOf("upload"));
    }

    // The limit falls inside what one write gathers.
    [Theory]
    [InlineData(100_000, 226)]
    [InlineData(100_001, 552)]
    public async Task AFileSizeLimitHitPartwayRefusesExactlyWhatIsOverIt(int length, int reply)
    {
        await using FtpRig server = FtpRig.WithLimits(new TransferLimits { MaxFileBytes = 100_000 });
        using FtpProbe ftp = await server.LoginAsync();
        (TcpClient socket, Stream stream) = await ftp.BeginTransferAsync("STOR big");
        using (socket)
        {
            try
            {
                await stream.WriteAsync(new byte[length]);
                await FtpProbe.EndAsync(socket, stream);
            }
            catch (Exception e) when (e is IOException or SocketException)
            {
                // The server resets the data connection.
            }

            await ftp.ExpectAsync(null, reply);
        }

        Assert.Equal(reply == 226, await server.Rig.ExistsAsync("alice/big"));
    }

    [Fact]
    public async Task ARestartPointBeyondWhatIsThereIsRefusedAndTheKeptUploadSurvives()
    {
        await using var server = new FtpRig();
        using FtpProbe ftp = await server.LoginAsync();
        (TcpClient socket, Stream stream) = await ftp.BeginTransferAsync("STOR cut");
        using (socket)
        {
            await stream.WriteAsync("12345"u8.ToArray());
            socket.Client.Shutdown(SocketShutdown.Send);
            await ftp.ExpectAsync(null, 426);
        }

        await ftp.ExpectAsync("REST 99", 350);
        await ftp.PassivePortAsync();
        await ftp.ExpectAsync("STOR cut", 550);
        Assert.Contains("213 5", await ftp.ExpectAsync("SIZE cut", 213), StringComparison.Ordinal);
        await ftp.ExpectAsync("REST 9", 350);
        await ftp.ExpectAsync("NOOP", 200);
    }

    // What FileZilla does: it takes the position to resume at from the listing.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ListingsShowAKeptUploadsLengthSoThatAClientResumesThere(bool overExisting)
    {
        await using var server = new FtpRig();
        if (overExisting)
        {
            await server.Rig.SeedAsync("alice/cut", "the old content, longer than the part");
        }

        using FtpProbe ftp = await server.LoginAsync();
        await CutAsync(ftp, "cut", "first part,");

        foreach (string verb in new[] { "MLSD", "LIST" })
        {
            string line = Assert.Single((await ftp.DownloadAsync(verb)).Split("\r\n", StringSplitOptions.RemoveEmptyEntries));
            Assert.Matches(verb == "MLSD" ? "^type=file;size=11;perm=[a-z]+; cut$" : " 11 .* cut$", line);
        }

        Assert.Contains("size=11;", await ftp.ExpectAsync("MLST cut", 250), StringComparison.Ordinal);
        Assert.Equal(overExisting ? "cut\r\n" : "", await ftp.DownloadAsync("NLST"));

        await ftp.ExpectAsync("REST 11", 350);
        await ftp.UploadAsync("STOR cut", " second");
        Assert.Equal("first part, second", await server.Rig.ReadAsync("alice/cut"));
        Assert.Contains("size=18;", await ftp.ExpectAsync("MLST cut", 250), StringComparison.Ordinal);
    }

    // Restarting from the committed file here would join its bytes to the tail of the file that was being sent.
    [Theory]
    [InlineData("REST 37")]
    [InlineData("REST 4")]
    public async Task ARestartThatDoesNotMatchTheKeptUploadChangesNothing(string restart)
    {
        await using var server = new FtpRig();
        await server.Rig.SeedAsync("alice/cut", "the old content, longer than the part");
        using FtpProbe ftp = await server.LoginAsync();
        await CutAsync(ftp, "cut", "first part,");

        await ftp.ExpectAsync(restart, 350);
        await ftp.PassivePortAsync();
        Assert.Contains("after 11 bytes", await ftp.ExpectAsync("STOR cut", 550), StringComparison.Ordinal);
        Assert.Equal("the old content, longer than the part", await server.Rig.ReadAsync("alice/cut"));
        Assert.Contains("213 11", await ftp.ExpectAsync("SIZE cut", 213), StringComparison.Ordinal);
        Assert.Empty(server.Rig.EventsOf("upload"));
    }

    [Fact]
    public async Task DeletingANewFileThatIsOnlyAKeptUploadDropsIt()
    {
        await using var server = new FtpRig();
        using FtpProbe ftp = await server.LoginAsync();
        await CutAsync(ftp, "cut", "first part,");

        await ftp.ExpectAsync("DELE cut", 250);
        await ftp.ExpectAsync("SIZE cut", 550);
        Assert.Equal("", await ftp.DownloadAsync("MLSD"));
        await ftp.ExpectAsync("DELE cut", 550);
    }

    private static async Task CutAsync(FtpProbe ftp, string name, string sent)
    {
        (TcpClient socket, Stream stream) = await ftp.BeginTransferAsync("STOR " + name);
        using (socket)
        {
            await stream.WriteAsync(Encoding.ASCII.GetBytes(sent));
            socket.Client.Shutdown(SocketShutdown.Send);
            await ftp.ExpectAsync(null, 426);
        }
    }

    // The size was asked for the upload's sake: once the client has moved on, the download is the whole committed file.
    [Theory]
    [InlineData("LIST")]
    [InlineData("STOR other")]
    public async Task ADownloadLaterThanSizeGetsTheWholeCommittedFile(string between)
    {
        await using var server = new FtpRig();
        await server.Rig.SeedAsync("alice/f", "the old content");
        using FtpProbe ftp = await server.LoginAsync();
        await CutAsync(ftp, "f", "new");
        Assert.Contains("213 3", await ftp.ExpectAsync("SIZE f", 213), StringComparison.Ordinal);

        // What a client sends on the way to a download does not count as moving on.
        await ftp.ExpectAsync("TYPE I", 200);
        await ftp.ExpectAsync("MDTM f", 213);
        await ftp.PassivePortAsync();
        await ftp.ExpectAsync("RETR f", 450);

        if (between == "LIST")
        {
            await ftp.DownloadAsync(between);
        }
        else
        {
            await ftp.UploadAsync(between, "x");
        }

        Assert.Equal("the old content", await ftp.DownloadAsync("RETR f"));
    }

    [Fact]
    public async Task ADownloadAfterSizeGaveAKeptUploadsShorterLengthIsRefused()
    {
        await using var server = new FtpRig();
        await server.Rig.SeedAsync("alice/f", "the old content");
        using FtpProbe ftp = await server.LoginAsync();
        (TcpClient socket, Stream stream) = await ftp.BeginTransferAsync("STOR f");
        using (socket)
        {
            await stream.WriteAsync("new"u8.ToArray());
            socket.Client.Shutdown(SocketShutdown.Send);
            await ftp.ExpectAsync(null, 426);
        }

        // Without having asked for the size, the committed file is served whole.
        Assert.Equal("the old content", await ftp.DownloadAsync("RETR f"));
        Assert.Contains("213 3", await ftp.ExpectAsync("SIZE f", 213), StringComparison.Ordinal);
        await ftp.PassivePortAsync();
        await ftp.ExpectAsync("RETR f", 450);
        await ftp.UploadAsync("APPE f", " content");
        Assert.Equal("new content", await ftp.DownloadAsync("RETR f"));

        // A user who cannot write is never told of kept uploads.
        server.Rig.Permissions = Permissions.ReadOnly;
        using FtpProbe reader = await server.LoginAsync();
        Assert.Contains("213 11", await reader.ExpectAsync("SIZE f", 213), StringComparison.Ordinal);
    }

    [Fact]
    public async Task AbortStopsAnUploadWithoutPublishingIt()
    {
        await using var server = new FtpRig();
        using FtpProbe ftp = await server.LoginAsync();
        (TcpClient socket, Stream stream) = await ftp.BeginTransferAsync("STOR stopped");
        using (socket)
        {
            await stream.WriteAsync("part"u8.ToArray());
            await ftp.ExpectAsync("STAT", 211);

            // Telnet Interrupt Process and Data Mark ahead of the command, as RFC 959 clients send it.
            await ftp.SendRawAsync([0xFF, 0xF4, 0xFF, 0xF2, .. "ABOR\r\n"u8]);
            await ftp.ExpectAsync(null, 426);
            await ftp.ExpectAsync(null, 226);
        }

        Assert.False(await server.Rig.ExistsAsync("alice/stopped"));
        Assert.Empty(server.Rig.EventsOf("upload"));
        await ftp.ExpectAsync("ABOR", 226);
        await ftp.ExpectAsync("NOOP", 200);
    }

    // The client can be through the handshake, and send ABOR, before the server is: with the handshake not yet begun, this
    // is that case every time.
    [Theory]
    [InlineData("STOR stopped")]
    [InlineData("RETR a.txt")]
    public async Task AbortDuringTheDataHandshakeIsAnAbortedTransfer(string command)
    {
        await using var server = new FtpRig();
        await server.Rig.SeedAsync("alice/a.txt", "content");
        using FtpProbe ftp = await server.LoginAsync();
        using TcpClient data = await ftp.OpenDataAsync();
        await ftp.ExpectAsync(command, 150);

        await ftp.ExpectAsync("ABOR", 426);
        await ftp.ExpectAsync(null, 226);

        Assert.False(await server.Rig.ExistsAsync("alice/stopped"));
        Assert.DoesNotContain(server.Rig.Audit, a => a.Action == AuditAction.Handshake);
        await ftp.ExpectAsync("NOOP", 200);
    }

    [Fact]
    public async Task ACommandSentDuringATransferRunsAfterIt()
    {
        await using var server = new FtpRig();
        using FtpProbe ftp = await server.LoginAsync();
        (TcpClient socket, Stream stream) = await ftp.BeginTransferAsync("STOR x");
        using (socket)
        {
            await ftp.SendAsync("PWD");
            await stream.WriteAsync("x"u8.ToArray());
            await FtpProbe.EndAsync(socket, stream);
            await ftp.ExpectAsync(null, 226);
            await ftp.ExpectAsync(null, 257);
        }
    }

    [Fact]
    public async Task BytesSentInClearAheadOfTheHandshakeAreNotRun()
    {
        await using var server = new FtpRig(configure: s => s with { AllowPlaintextLogin = true });
        using FtpProbe ftp = await server.ConnectAsync();
        await ftp.SendRawAsync("AUTH TLS\r\nUSER mallory\r\n"u8.ToArray());
        await ftp.ExpectAsync(null, 234);
        await ftp.SecureAsync();

        // Had the injected USER survived, its 331 would arrive first and PASS would log mallory in.
        await ftp.ExpectAsync("PASS " + Rig.Password, 503);
        Assert.Empty(server.Rig.EventsOf("login"));
    }

    [Fact]
    public async Task MalformedAndOversizedCommandsGetAnErrorReply()
    {
        await using var server = new FtpRig();
        using FtpProbe ftp = await server.LoginAsync();
        await ftp.ExpectAsync("", 500);
        await ftp.ExpectAsync("!!!", 500);
        await ftp.ExpectAsync("BOGUSVERBTOOLONG", 500);
        await ftp.ExpectAsync("XYZZY", 502);
        await ftp.SendRawAsync([.. "CWD "u8, 0xC0, 0xAF, .. "\r\n"u8]);
        await ftp.ExpectAsync(null, 501);
        await ftp.ExpectAsync("CWD a\0b", 550);
        await ftp.ExpectAsync("CWD a\rb", 550);
        await ftp.ExpectAsync("REST -1", 501);
        await ftp.ExpectAsync("REST 99999999999999999999", 501);
        await ftp.ExpectAsync("PORT 1,2,3", 501);
        await ftp.ExpectAsync("PORT 256,0,0,1,1,1", 501);
        await ftp.ExpectAsync("EPRT |9|x|1|", 522);
        await ftp.ExpectAsync("EPRT ||||", 522);
        await ftp.ExpectAsync("EPRT x", 501);
        await ftp.ExpectAsync("EPSV 2", 522);
        await ftp.ExpectAsync("MFMT tomorrow x", 501);
        await ftp.ExpectAsync("TYPE E", 504);
        await ftp.ExpectAsync("EPSV ALL", 200);
        await ftp.ExpectAsync("PASV", 501);

        await ftp.ExpectAsync("CWD " + new string('a', 20_000), 500);
        Assert.Equal("", await ftp.ReadReplyAsync());
    }

    [Theory]
    [InlineData("NOOP", "NOOP", "")]
    [InlineData("stor a  b ", "STOR", "a  b ")]
    [InlineData("", "", "")]
    [InlineData(" x", "", "")]
    [InlineData("AB1 c", "", "")]
    public void CommandLinesAreSplitAtTheFirstSpace(string line, string verb, string argument) =>
        Assert.Equal(new CommandLine(CommandLineStatus.Line, verb, argument), CommandReader.Parse(Encoding.UTF8.GetBytes(line)));

    [Fact]
    public async Task TheCommandReaderJoinsAndSplitsWhatArrives()
    {
        var reader = new CommandReader(new MemoryStream([.. "A\r\nB c\nD"u8]), 16);
        Assert.Equal("A", (await reader.ReadAsync(default)).Verb);
        Assert.Equal("c", (await reader.ReadAsync(default)).Argument);
        Assert.Equal(CommandLineStatus.EndOfStream, (await reader.ReadAsync(default)).Status);
        var tooLong = new CommandReader(new MemoryStream(new byte[100]), 16);
        Assert.Equal(CommandLineStatus.TooLong, (await tooLong.ReadAsync(default)).Status);
        Assert.Equal("", CommandReader.Parse([0xFF]).Verb);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AClientThatStallsBeforeLoggingInIsDropped(bool inTheHandshake)
    {
        await using FtpRig server = FtpRig.WithLimits(new TransferLimits { LoginTimeout = TimeSpan.FromSeconds(1) });
        using FtpProbe ftp = await server.ConnectAsync();
        if (inTheHandshake)
        {
            await ftp.ExpectAsync("AUTH TLS", 234);
            await ftp.SendRawAsync([0x16, 0x03, 0x01]);
        }
        else
        {
            await ftp.ExpectAsync(null, 421);
        }

        Assert.Equal("", await ftp.ReadReplyAsync());
    }

    [Fact]
    public async Task AnIdleSessionAndAStalledDataConnectionTimeOut()
    {
        await using FtpRig server = FtpRig.WithLimits(new TransferLimits { IdleTimeout = TimeSpan.FromSeconds(1) });
        using FtpProbe ftp = await server.LoginAsync();
        (TcpClient socket, Stream stream) = await ftp.BeginTransferAsync("STOR stall");
        using (socket)
        {
            await stream.WriteAsync("x"u8.ToArray());
            await ftp.ExpectAsync(null, 426);
        }

        await ftp.ExpectAsync(null, 421);
    }

    [Fact]
    public async Task FailedLoginsAndTooManyConnectionsCloseTheConnection()
    {
        await using FtpRig server = FtpRig.WithLimits(new TransferLimits { MaxConnectionsPerAddress = 1 });
        using FtpProbe ftp = await server.ConnectAsync();
        using (FtpProbe extra = await FtpProbe.ConnectAsync(server.Server.LocalEndPoint, greet: false))
        {
            await extra.ExpectAsync(null, 421);
        }

        await ftp.ExpectAsync("AUTH TLS", 234);
        await ftp.SecureAsync();
        for (int i = 0; i < 2; i++)
        {
            await ftp.ExpectAsync("USER alice", 331);
            await ftp.ExpectAsync("PASS wrong", 530);
        }

        await ftp.ExpectAsync("USER alice", 331);
        await ftp.ExpectAsync("PASS wrong", 421);
        Assert.Equal("", await ftp.ReadReplyAsync());
    }

    [Fact]
    public async Task StoppingLetsATransferFinishAndClosesIdleConnections()
    {
        await using var server = new FtpRig();
        using FtpProbe idle = await server.LoginAsync();
        using FtpProbe busy = await server.LoginAsync();
        (TcpClient socket, Stream stream) = await busy.BeginTransferAsync("STOR last");
        using (socket)
        {
            Task stopped = server.Server.StopAsync();
            await idle.ExpectAsync(null, 421);
            Assert.False(stopped.IsCompleted);
            await stream.WriteAsync("done"u8.ToArray());
            await FtpProbe.EndAsync(socket, stream);
            await busy.ExpectAsync(null, 226);
            await busy.ExpectAsync(null, 421);
            await stopped.WaitAsync(TimeSpan.FromSeconds(20));
        }

        Assert.Equal("done", await server.Rig.ReadAsync("alice/last"));
    }

    [Fact]
    public async Task AStoppingServerStillAnswersAboutTheFileJustSent()
    {
        await using var server = new FtpRig();
        using FtpProbe ftp = await server.LoginAsync();
        (TcpClient socket, Stream stream) = await ftp.BeginTransferAsync("STOR last");
        using (socket)
        {
            Task stopped = server.Server.StopAsync();
            await stream.WriteAsync("done"u8.ToArray());
            await FtpProbe.EndAsync(socket, stream);
            await ftp.ExpectAsync(null, 226);
            Assert.Contains("213 4", await ftp.ExpectAsync("SIZE last", 213), StringComparison.Ordinal);
            await ftp.ExpectAsync("MFMT 20200102030405 last", 213);

            // Nothing new is started.
            await ftp.ExpectAsync("EPSV", 421);
            await stopped.WaitAsync(TimeSpan.FromSeconds(20));
        }
    }

    [Fact]
    public async Task QuestionsCannotKeepAStoppingServerOpen()
    {
        await using var server = new FtpRig();
        using FtpProbe ftp = await server.LoginAsync();
        await ftp.UploadAsync("STOR last", "done");
        Task stopped = server.Server.StopAsync();
        var clock = Stopwatch.StartNew();
        string reply;
        do
        {
            await Task.Delay(100);
            await ftp.SendAsync("NOOP");
            reply = await ftp.ReadReplyAsync();
        }
        while (reply.StartsWith("200", StringComparison.Ordinal) && clock.Elapsed < TimeSpan.FromSeconds(10));

        // A question sent into the closing connection resets it, which on Windows discards the 421 not yet read.
        Assert.True(reply.Length == 0 || reply.StartsWith("421", StringComparison.Ordinal), reply);
        Assert.True(clock.Elapsed < TimeSpan.FromSeconds(10), "The server was still answering.");
        await stopped.WaitAsync(TimeSpan.FromSeconds(20));
    }

    [Theory]
    [InlineData("memory", true)]
    [InlineData("s3", false)]
    public async Task FeatOffersMfmtOnlyWhereTimesCanBeSet(string target, bool offered)
    {
        var rig = new Rig();
        if (target == "s3")
        {
            // Never reached: neither logging in nor FEAT touches the storage.
            rig.UseStorage(Storage.S3("bucket", null, new S3ClientSettings
            {
                Endpoint = new Uri("http://127.0.0.1:9"),
                AllowInsecureHttp = true,
                Region = "us-east-1",
                Credentials = AwsCredentialProviders.Static("TESTKEY", "test-secret-not-real"),
            }));
        }

        await using var server = new FtpRig(rig);
        using (FtpProbe before = await server.ConnectAsync())
        {
            Assert.DoesNotContain("MFMT", await before.ExpectAsync("FEAT", 211), StringComparison.Ordinal);
        }

        using FtpProbe ftp = await server.LoginAsync();
        string features = await ftp.ExpectAsync("FEAT", 211);
        Assert.Equal(offered, features.Contains(" MFMT", StringComparison.Ordinal));
        Assert.Contains(" MDTM", features, StringComparison.Ordinal);
    }

    [Fact]
    public async Task CancellingStopCutsTransfersOff()
    {
        await using var server = new FtpRig();
        using FtpProbe ftp = await server.LoginAsync();
        (TcpClient socket, Stream stream) = await ftp.BeginTransferAsync("STOR never");
        using (socket)
        {
            await stream.WriteAsync("part"u8.ToArray());
            using var limit = new CancellationTokenSource(TimeSpan.FromMilliseconds(200));
            await server.Server.StopAsync(limit.Token).WaitAsync(TimeSpan.FromSeconds(20));
        }

        Assert.False(await server.Rig.ExistsAsync("alice/never"));
        Assert.Empty(server.Rig.EventsOf("upload"));
    }

    [Fact]
    public async Task ADataConnectionMustPresentTheControlConnectionsClientCertificate()
    {
        using X509Certificate2 mine = SelfSigned("test client");
        using X509Certificate2 other = SelfSigned("other test client");
        var settings = new TlsSettings(FtpRig.Tls.Certificate)
        {
            ClientCertificates = ClientCertificateMode.Request,
            ClientCertificateValidator = (_, presented, _, _) => presented is not null,
        };
        await using var server = new FtpRig(configure: s => s with { Tls = settings });
        using FtpProbe ftp = await server.ConnectAsync();
        await ftp.ExpectAsync("AUTH TLS", 234);
        await ftp.SecureAsync(mine);
        await ftp.ExpectAsync("USER alice", 331);
        await ftp.ExpectAsync("PASS " + Rig.Password, 230);
        await ftp.ExpectAsync("PBSZ 0", 200);
        await ftp.ExpectAsync("PROT P", 200);
        foreach ((X509Certificate2 identity, int code) in new[] { (other, 522), (mine, 226) })
        {
            using TcpClient data = await ftp.OpenDataAsync();
            await ftp.ExpectAsync("STOR bound", 150);
            await using SslStream tls = await FtpProbe.TlsAsync(data.GetStream(), identity);
            if (code == 226)
            {
                await tls.WriteAsync("x"u8.ToArray());
                await FtpProbe.EndAsync(data, tls);
            }

            await ftp.ExpectAsync(null, code);
        }
    }

    [Fact]
    public async Task AnUploadOnlyUserCanResumeAndUniqueNamesAndTimesWork()
    {
        var rig = new Rig { Permissions = Permissions.Write };
        await using var server = new FtpRig(rig);
        using FtpProbe ftp = await server.LoginAsync();
        (TcpClient socket, Stream stream) = await ftp.BeginTransferAsync("STOR up");
        using (socket)
        {
            await stream.WriteAsync("123"u8.ToArray());
            socket.Client.Shutdown(SocketShutdown.Send);
            await ftp.ExpectAsync(null, 426);
        }

        Assert.Contains("213 3", await ftp.ExpectAsync("SIZE up", 213), StringComparison.Ordinal);
        await ftp.UploadAsync("APPE up", "45");
        Assert.Equal("12345", await rig.ReadAsync("alice/up"));
        await ftp.ExpectAsync("SIZE up", 550);
        await ftp.ExpectAsync("MFMT 20200102030405 up", 213);
        Assert.Equal(new DateTimeOffset(2020, 1, 2, 3, 4, 5, TimeSpan.Zero), (await rig.Store.StatAsync(Rig.P("alice/up")))!.LastModified);

        (TcpClient unique, Stream content) = await ftp.BeginTransferAsync("STOU");
        using (unique)
        {
            await FtpProbe.EndAsync(unique, content);
            await ftp.ExpectAsync(null, 226);
        }

        Assert.Matches("^upload /upload-[0-9a-f]{16}$", rig.EventsOf("upload").Last());
    }

    private static X509Certificate2 SelfSigned(string name)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=" + name, key, HashAlgorithmName.SHA256);
        using X509Certificate2 certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(1));

        // Through PKCS#12: Windows cannot sign with a key that only exists in memory.
        return X509CertificateLoader.LoadPkcs12(certificate.Export(X509ContentType.Pkcs12), null);
    }

    [Fact]
    public async Task ListenIsOneLine()
    {
        var uploaded = new TaskCompletionSource<string>();
        await using FtpServer server = FtpServer.Listen(0, FtpRig.Tls, RecursiveAI.OneFileTransfer.Users.CallbackAuthenticator.Passwords((name, _) => new User(name, Storage.Memory())), onUpload: (e, _) => new(Task.Run(() => uploaded.SetResult(e.Path.Value), CancellationToken.None)), address: IPAddress.Loopback);
        using FtpProbe ftp = await FtpProbe.ConnectAsync(server.LocalEndPoint);
        await ftp.ExpectAsync("AUTH TLS", 234);
        await ftp.SecureAsync();
        await ftp.ExpectAsync("USER alice", 331);
        await ftp.ExpectAsync("PASS " + Rig.Password, 230);
        await ftp.ExpectAsync("PBSZ 0", 200);
        await ftp.ExpectAsync("PROT P", 200);
        await ftp.UploadAsync("STOR one", "1");
        Assert.Equal("/one", await uploaded.Task);
    }

    private static async Task<int> ReadOrResetAsync(TcpClient client)
    {
        try
        {
            return await client.GetStream().ReadAsync(new byte[16]).AsTask().WaitAsync(TimeSpan.FromSeconds(20));
        }
        catch (IOException)
        {
            return 0;
        }
    }
}
