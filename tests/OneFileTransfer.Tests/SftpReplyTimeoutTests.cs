using System.IO.Pipelines;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Sftp;

namespace OneFileTransfer.Tests;

public class SftpReplyTimeoutTests
{
    private static readonly TimeSpan Patience = TimeSpan.FromSeconds(20);

    [Fact]
    public async Task AServerThatStopsAnsweringFailsTheCallAndTheClient()
    {
        Assert.Equal(TimeSpan.FromSeconds(60), new SftpClientSettings().ReplyTimeout);
        await using ScriptedSftp server = await ScriptedSftp.StartAsync(
            (_, _, _, _) => Task.FromResult(true),
            new SftpClientSettings { ReplyTimeout = TimeSpan.FromMilliseconds(500) });

        await Assert.ThrowsAsync<TransferProtocolException>(() => server.Client.GetEntryAsync("f").WaitAsync(Patience));
        Assert.False(server.Client.IsConnected);
    }

    [Fact]
    public async Task AServerThatStopsAnsweringIsGivenUpOnDuringAChangeToo()
    {
        await using ScriptedSftp server = await ScriptedSftp.StartAsync(
            (_, _, _, _) => Task.FromResult(true),
            new SftpClientSettings { ReplyTimeout = TimeSpan.FromMilliseconds(200) });

        var waited = System.Diagnostics.Stopwatch.StartNew();
        await Assert.ThrowsAsync<TransferProtocolException>(() => server.Client.RenameAsync("a", "b").WaitAsync(Patience));

        Assert.True(waited.Elapsed > TimeSpan.FromSeconds(1.8), "given up too early");
        Assert.False(server.Client.IsConnected);
    }

    [Fact]
    public async Task RepliesThatKeepComingAreNotCutHoweverLongTheWholeTakes()
    {
        await using ScriptedSftp server = await ScriptedSftp.StartAsync(
            async (script, _, id, _) =>
            {
                await Task.Delay(300);
                await script.AttributesAsync(id, 1);
                return true;
            },
            new SftpClientSettings { ReplyTimeout = TimeSpan.FromSeconds(1) });

        // Asked at once, the last is answered well after the time for one.
        await Task.WhenAll(Enumerable.Range(0, 8).Select(i => server.Client.GetEntryAsync("f" + i))).WaitAsync(Patience);
        Assert.True(server.Client.IsConnected);
    }

    [Fact]
    public async Task AServerThatNeverSendsItsVersionIsGivenUpOn()
    {
        var down = new Pipe();
        var up = new Pipe();
        await Assert.ThrowsAsync<TransferProtocolException>(() => SftpClient.ConnectAsync(
            down.Reader.AsStream(),
            up.Writer.AsStream(),
            new SftpClientSettings { ReplyTimeout = TimeSpan.FromMilliseconds(300) }).WaitAsync(Patience));
    }
}
