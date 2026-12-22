using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Events;
using RecursiveAI.OneFileTransfer.Sessions;
using RecursiveAI.OneFileTransfer.Sftp;
using RecursiveAI.OneFileTransfer.Stores;

namespace OneFileTransfer.Tests;

/// <summary>What the download event says about how much of the file was sent.</summary>
public class DownloadEventTests
{
    private const string Content = "0123456789";

    private static async Task<Rig> SeededAsync(string content = Content)
    {
        var rig = new Rig();
        await rig.SeedAsync("alice/f", content);
        return rig;
    }

    private static async Task<DownloadEvent> ReadAsync(params ByteRange[] ranges)
    {
        Rig rig = await SeededAsync();
        await using TransferSession session = await rig.LoginAsync();
        await using FileDownload download = await session.OpenDownloadAsync(Rig.P("f"));
        foreach (ByteRange range in ranges)
        {
            await using Stream content = await download.OpenReadAsync(range);
            await content.CopyToAsync(Stream.Null);
        }

        await download.CompleteAsync();
        return Assert.Single(rig.Downloads);
    }

    private static void Sent(DownloadEvent e, long offset, long length, bool whole, long bytes)
    {
        Assert.Equal((new ByteRange(offset, length), whole, bytes), (e.Range, e.IsWholeFile, e.BytesRead));
    }

    [Fact]
    public async Task AWholeFileAndARangeAreToldApart()
    {
        Sent(await ReadAsync(ByteRange.All), 0, 10, true, 10);
        Sent(await ReadAsync(new ByteRange(2, 3)), 2, 3, false, 3);
        Sent(await ReadAsync(new ByteRange(0, 9)), 0, 9, false, 9);
        Sent(await ReadAsync(new ByteRange(4)), 4, 6, false, 6);
        Sent(await ReadAsync(new ByteRange(10)), 10, 0, false, 0);
    }

    [Fact]
    public async Task PiecesCountTogetherAndAGapOrARepeatDoesNotMakeThemWhole()
    {
        Sent(await ReadAsync(new ByteRange(5), new ByteRange(0, 5)), 0, 10, true, 10);
        Sent(await ReadAsync(new ByteRange(0, 4), new ByteRange(5)), 0, 10, false, 9);
        Sent(await ReadAsync(new ByteRange(0, 6), new ByteRange(0, 6)), 0, 6, false, 12);
        Sent(await ReadAsync(new ByteRange(0, 2), new ByteRange(6, 2), new ByteRange(1, 6), new ByteRange(8)), 0, 10, true, 12);
    }

    [Fact]
    public async Task AnEmptyFileIsSentWhole()
    {
        Rig rig = await SeededAsync("");
        await using TransferSession session = await rig.LoginAsync();
        await using FileDownload download = await session.OpenDownloadAsync(Rig.P("f"));
        await download.CompleteAsync();

        Sent(Assert.Single(rig.Downloads), 0, 0, true, 0);
    }

    [Fact]
    public async Task AResumedFtpDownloadIsNotTheWholeFile()
    {
        await using var server = new FtpRig();
        await server.Rig.SeedAsync("alice/f", Content);
        using FtpProbe ftp = await server.LoginAsync();

        Assert.Equal(Content, await ftp.DownloadAsync("RETR f"));
        await ftp.ExpectAsync("REST 6", 350);
        Assert.Equal("6789", await ftp.DownloadAsync("RETR f"));

        Assert.Equal(2, server.Rig.Downloads.Count);
        Sent(server.Rig.Downloads[0], 0, 10, true, 10);
        Sent(server.Rig.Downloads[1], 6, 4, false, 4);
    }

    [Fact]
    public async Task AnSftpReadCountsTheOffsetsTheClientAskedFor()
    {
        var rig = new Rig();
        await rig.SeedAsync("alice/f", Content);
        await using RawSftp sftp = await RawSftp.StartAsync(rig);

        async Task ReadHandleAsync(params (long Offset, int Length)[] reads)
        {
            byte[] handle = await sftp.OpenAsync("f", OpenFlags.Read);
            foreach ((long offset, int length) in reads)
            {
                (PacketType type, _) = await sftp.CallAsync(PacketType.Read, p => p.Bytes(handle).UInt64((ulong)offset).UInt32((uint)length));
                Assert.Equal(PacketType.Data, type);
            }

            Assert.Equal(StatusCode.Ok, await sftp.CloseAsync(handle));
        }

        await ReadHandleAsync((5, 5), (0, 5));
        await ReadHandleAsync((7, 100));
        await ReadHandleAsync((0, 3), (8, 2));

        Assert.Equal(3, rig.Downloads.Count);
        Sent(rig.Downloads[0], 0, 10, true, 10);
        Sent(rig.Downloads[1], 7, 3, false, 3);
        Sent(rig.Downloads[2], 0, 10, false, 5);
    }

    [Fact]
    public async Task AnS3RangeIsNotTheWholeObject()
    {
        await using S3Rig rig = await new S3Rig().WithBucketsAsync();
        Assert.Equal(200, (await rig.SendAsync("alice", "PUT", "/bkt/f", Content)).Status);

        Assert.Equal("234", (await rig.SendAsync("alice", "GET", "/bkt/f", (byte[]?)null, ("Range", "bytes=2-4"))).Text);
        Assert.Equal(Content, (await rig.SendAsync("alice", "GET", "/bkt/f")).Text);

        Assert.Equal(2, rig.Downloads.Count);
        Sent(rig.Downloads[0], 2, 3, false, 3);
        Sent(rig.Downloads[1], 0, 10, true, 10);
    }

    [Fact]
    public async Task TooManyScatteredPiecesAreNotTakenForTheWholeFile()
    {
        // Every other byte of 9000 leaves more pieces than are kept; reading the rest afterwards does not bring them back.
        Rig rig = await SeededAsync(new string('x', 9000));
        await using TransferSession session = await rig.LoginAsync();
        await using FileDownload download = await session.OpenDownloadAsync(Rig.P("f"));
        for (int i = 0; i < 9000; i += 2)
        {
            await using Stream one = await download.OpenReadAsync(new ByteRange(i, 1));
            await one.CopyToAsync(Stream.Null);
        }

        for (int i = 1; i < 9000; i += 2)
        {
            await using Stream one = await download.OpenReadAsync(new ByteRange(i, 1));
            await one.CopyToAsync(Stream.Null);
        }

        await download.CompleteAsync();

        Sent(Assert.Single(rig.Downloads), 0, 9000, false, 9000);
    }
}
