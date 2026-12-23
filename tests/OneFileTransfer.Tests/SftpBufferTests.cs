using System.IO.Pipelines;
using System.Security.Cryptography;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Clients;
using RecursiveAI.OneFileTransfer.Sftp;
using RecursiveAI.OneFileTransfer.Stores;

namespace OneFileTransfer.Tests;

/// <summary>The SFTP client reuses its packet buffers: transfers that share a connection keep their own bytes.</summary>
public sealed class SftpBufferTests
{
    private const int Length = 1_500_000;

    private sealed class CancelOne(string path) : IProgress<TransferProgress>
    {
        public CancellationTokenSource Cancel { get; set; } = new();

        public void Report(TransferProgress value)
        {
            if (value.RemotePath == path && value.BytesTransferred > Length / 4)
            {
                Cancel.Cancel();
            }
        }
    }

    // Gives up part of the way, reading or writing.
    private sealed class Failing : MemoryStream
    {
        public Failing()
        {
        }

        public Failing(byte[] content)
            : base(content)
        {
        }

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            Position > Length / 3 ? throw new IOException("gone") : base.ReadAsync(buffer, cancellationToken);

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) =>
            Position > Length / 3 ? throw new IOException("gone") : base.WriteAsync(buffer, cancellationToken);
    }

    [Fact]
    public async Task ACancelledOrBrokenTransferLeavesTheOthersOnTheConnectionIntact()
    {
        var rig = new Rig();
        byte[][] contents = [.. Enumerable.Range(0, 8).Select(_ => RandomNumberGenerator.GetBytes(Length))];
        var stopDown = new CancelOne("d");
        var stopUp = new CancelOne("u");
        await using SftpPair pair = await SftpPair.StartAsync(rig, client: new SftpClientSettings
        {
            MaxPendingRequests = 8,
            Progress = new Both(stopDown, stopUp),
        });
        await pair.Client.UploadAsync(new MemoryStream(contents[0]), "a");
        await pair.Client.UploadAsync(new MemoryStream(contents[1]), "d");

        for (int round = 0; round < 3; round++)
        {
            CancellationTokenSource cancelDown = stopDown.Cancel = new();
            CancellationTokenSource cancelUp = stopUp.Cancel = new();
            var a = new MemoryStream();
            var a2 = new MemoryStream();
            Task down = pair.Client.DownloadAsync("a", a);
            Task down2 = pair.Client.DownloadAsync("a", a2);
            Task cancelledDown = pair.Client.DownloadAsync("d", new MemoryStream(), cancelDown.Token);
            Task brokenDown = pair.Client.DownloadAsync("a", new Failing());
            Task up = pair.Client.UploadAsync(new MemoryStream(contents[2 + round]), "b" + round);
            Task up2 = pair.Client.UploadAsync(new MemoryStream(contents[5 + round]), "c" + round);
            Task cancelledUp = pair.Client.UploadAsync(new MemoryStream(contents[3]), "u", cancelUp.Token);
            Task brokenUp = pair.Client.UploadAsync(new Failing(contents[4]), "e");

            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => cancelledDown);
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => cancelledUp);
            await Assert.ThrowsAsync<IOException>(() => brokenDown);
            await Assert.ThrowsAsync<IOException>(() => brokenUp);
            await Task.WhenAll(down, down2, up, up2);
            Assert.Equal(contents[0], a.ToArray());
            Assert.Equal(contents[0], a2.ToArray());
            Assert.Equal(contents[2 + round], await ReadAsync(rig, "alice/b" + round));
            Assert.Equal(contents[5 + round], await ReadAsync(rig, "alice/c" + round));
            Assert.False(await rig.ExistsAsync("alice/u"));
            Assert.False(await rig.ExistsAsync("alice/e"));
        }
    }

    // Ends the connection, as the client sees it, once that many more bytes have come from the server.
    private sealed class Cut(Stream inner) : MemoryStream
    {
        private long _left = long.MaxValue;

        public void After(long bytes) => Interlocked.Exchange(ref _left, bytes);

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            long left = Interlocked.Read(ref _left);
            if (left <= 0)
            {
                return 0;
            }

            int read = await inner.ReadAsync(buffer[..(int)Math.Min(left, buffer.Length)], cancellationToken);
            Interlocked.Add(ref _left, -read);
            return read;
        }
    }

    // A source that stops part of the way until it is let go.
    private sealed class Held(byte[] content) : MemoryStream(content)
    {
        public TaskCompletionSource Stopped { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public TaskCompletionSource Release { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (Position > Length / 3)
            {
                Stopped.TrySetResult();
                await Release.Task.WaitAsync(cancellationToken);
            }

            return await base.ReadAsync(buffer, cancellationToken);
        }
    }

    [Fact]
    public async Task ALostConnectionFailsEveryTransferAndStoresNothingTorn()
    {
        var rig = new Rig();
        byte[] content = RandomNumberGenerator.GetBytes(Length);
        await using var session = await rig.LoginAsync();
        var up = new Pipe();
        var down = new Pipe();
        Task serving = SftpServerChannel.ServeAsync(session, up.Reader.AsStream(), down.Writer.AsStream());
        using var fromServer = new Cut(down.Reader.AsStream());
        await using SftpClient client = await SftpClient.ConnectAsync(fromServer, up.Writer.AsStream());
        await client.UploadAsync(new MemoryStream(content), "a");

        // Neither can finish before the connection is gone: the upload waits for its source until then, and the download
        // needs far more than the server is still heard saying.
        using var source = new Held(content);
        Task upload = client.UploadAsync(source, "b");
        await source.Stopped.Task;
        fromServer.After(200_000);
        Task download = client.DownloadAsync("a", new MemoryStream());

        await Assert.ThrowsAnyAsync<FileTransferException>(() => download);
        Assert.False(client.IsConnected);
        source.Release.SetResult();
        await Assert.ThrowsAnyAsync<FileTransferException>(() => upload);

        // Nobody reads what the server still has to say, and it hears the end of its input.
        await down.Reader.CompleteAsync();
        await up.Writer.CompleteAsync();
        await ((Task)serving).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing | ConfigureAwaitOptions.ContinueOnCapturedContext);
        Assert.Equal(content, await ReadAsync(rig, "alice/a"));
        Assert.False(await rig.ExistsAsync("alice/b"));
    }

    private static async Task<byte[]> ReadAsync(Rig rig, string path)
    {
        var content = new MemoryStream();
        await rig.Store.DownloadAsync(Rig.P(path), content);
        return content.ToArray();
    }

    private sealed class Both(params IProgress<TransferProgress>[] all) : IProgress<TransferProgress>
    {
        public void Report(TransferProgress value)
        {
            foreach (IProgress<TransferProgress> one in all)
            {
                one.Report(value);
            }
        }
    }
}
