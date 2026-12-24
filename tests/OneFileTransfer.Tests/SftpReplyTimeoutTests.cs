using System.IO.Pipelines;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Sftp;

namespace OneFileTransfer.Tests;

public class SftpReplyTimeoutTests
{
    private static readonly TimeSpan Patience = TimeSpan.FromSeconds(20);

    [Fact]
    public async Task A_server_that_stops_answering_fails_the_call_and_the_client()
    {
        Assert.Equal(TimeSpan.FromSeconds(60), new SftpClientSettings().ReplyTimeout);
        await using ScriptedSftp server = await ScriptedSftp.StartAsync(
            (_, _, _, _) => Task.FromResult(true),
            new SftpClientSettings { ReplyTimeout = TimeSpan.FromMilliseconds(500) });

        await Assert.ThrowsAsync<TransferProtocolException>(() => server.Client.StatAsync("f").WaitAsync(Patience));
        Assert.False(server.Client.IsConnected);
    }

    [Fact]
    public async Task Replies_that_keep_coming_are_not_cut_however_long_the_whole_takes()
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
        await Task.WhenAll(Enumerable.Range(0, 8).Select(i => server.Client.StatAsync("f" + i))).WaitAsync(Patience);
        Assert.True(server.Client.IsConnected);
    }

    [Fact]
    public async Task A_server_that_never_sends_its_version_is_given_up_on()
    {
        var down = new Pipe();
        var up = new Pipe();
        await Assert.ThrowsAsync<TransferProtocolException>(() => SftpClient.ConnectAsync(
            down.Reader.AsStream(),
            up.Writer.AsStream(),
            new SftpClientSettings { ReplyTimeout = TimeSpan.FromMilliseconds(300) }).WaitAsync(Patience));
    }
}
