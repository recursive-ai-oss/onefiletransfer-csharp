using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Limits;
using RecursiveAI.OneFileTransfer.Sftp;

namespace OneFileTransfer.Tests.Ssh;

/// <summary>
/// The other side stops taking bytes with a transfer under way, so that what was to be sent piles up. Cancelling, ending a
/// user's sessions, the idle timeout and stopping must none of them wait for it.
/// </summary>
public sealed class StalledPeerTests
{
    private static readonly TimeSpan Promptly = TimeSpan.FromSeconds(10);

    // One connection at a time, so that a new login shows that the stalled one has gone.
    private static readonly TransferLimits OneConnection = new() { MaxConnections = 1, MaxSessionsPerUser = 1 };

    private const int Size = 32 * 1024 * 1024;

    [Theory]
    [InlineData("end sessions")]
    [InlineData("idle timeout")]
    [InlineData("dispose")]
    public async Task AServerDoesNotWaitForAClientThatStoppedReading(string how)
    {
        await using var rig = new SshRig(
            OneConnection,
            how == "idle timeout" ? settings => settings with { IdleTimeout = TimeSpan.FromSeconds(1) } : null);
        await using (SftpClient first = await rig.ConnectAsync())
        {
            await first.UploadAsync(new MemoryStream(new byte[Size]), "big");
        }

        await WaitUntilAsync(rig.TryConnect);
        using var relay = new StallingRelay(rig.Port);
        SftpClient client = await SftpClient.ConnectAsync(rig.Connection() with { Port = relay.Port });
        using var cancel = new CancellationTokenSource();
        Task download = client.DownloadAsync("big", new StallAfterFirstWrite(relay), cancellationToken: cancel.Token);
        await relay.Stalled.WaitAsync(Promptly);
        await Task.Delay(500);

        if (how == "end sessions")
        {
            Assert.Equal(1, await rig.Host.EndSessionsAsync("alice").AsTask().WaitAsync(Promptly));
        }

        if (how == "dispose")
        {
            await rig.Server.DisposeAsync().AsTask().WaitAsync(Promptly);
        }
        else
        {
            await WaitUntilAsync(rig.TryConnect);
        }

        await cancel.CancelAsync();
        await Assert.ThrowsAnyAsync<Exception>(() => download.WaitAsync(Promptly));
        await client.DisposeAsync().AsTask().WaitAsync(Promptly);
    }

    [Fact]
    public async Task ACancelledUploadToAServerThatStoppedReadingReturns()
    {
        await using var rig = new SshRig();
        using var relay = new StallingRelay(rig.Port);
        SftpClient client = await SftpClient.ConnectAsync(rig.Connection() with { Port = relay.Port });
        using var cancel = new CancellationTokenSource();
        relay.Stall();
        Task upload = client.UploadAsync(new MemoryStream(new byte[Size]), "f", cancellationToken: cancel.Token);
        await Task.Delay(1000);
        Assert.False(upload.IsCompleted);

        var clock = Stopwatch.StartNew();
        await cancel.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => upload.WaitAsync(Promptly));
        await client.DisposeAsync().AsTask().WaitAsync(Promptly);
        Assert.True(clock.Elapsed < Promptly, $"Giving up took {clock.Elapsed}.");
    }

    private static async Task WaitUntilAsync(Func<bool> done)
    {
        var clock = Stopwatch.StartNew();
        while (!done())
        {
            Assert.True(clock.Elapsed < Promptly, "The server still holds the connection.");
            await Task.Delay(100);
        }
    }

    private sealed class StallAfterFirstWrite(StallingRelay relay) : MemoryStream
    {
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            relay.Stall();
            return ValueTask.CompletedTask;
        }
    }

    // Passes one connection on, both ways, until told to stop; then it reads nothing more and closes nothing.
    private sealed class StallingRelay : IDisposable
    {
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        private readonly TaskCompletionSource _stalled = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly CancellationTokenSource _closed = new();
        private readonly TcpClient _server = new() { ReceiveBufferSize = 16 * 1024, SendBufferSize = 16 * 1024 };
        private TcpClient? _client;

        public StallingRelay(int serverPort)
        {
            _listener.Server.ReceiveBufferSize = 16 * 1024;
            _listener.Start();
            _ = RunAsync(serverPort);
        }

        public int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;

        public Task Stalled => _stalled.Task;

        public void Stall() => _stalled.TrySetResult();

        private async Task RunAsync(int serverPort)
        {
            _client = await _listener.AcceptTcpClientAsync(_closed.Token);
            await _server.ConnectAsync(IPAddress.Loopback, serverPort, _closed.Token);
            await Task.WhenAll(CopyAsync(_client, _server), CopyAsync(_server, _client));
        }

        private async Task CopyAsync(TcpClient from, TcpClient to)
        {
            byte[] buffer = new byte[8 * 1024];
            try
            {
                int read;
                while ((read = await from.GetStream().ReadAsync(buffer, _closed.Token)) > 0 && !Stalled.IsCompleted)
                {
                    await to.GetStream().WriteAsync(buffer.AsMemory(0, read), _closed.Token);
                }

                if (!Stalled.IsCompleted)
                {
                    to.Client.Shutdown(SocketShutdown.Send);
                }
            }
            catch (Exception e) when (e is IOException or SocketException or OperationCanceledException or ObjectDisposedException)
            {
                // The connection is over.
            }
        }

        public void Dispose()
        {
            _closed.Cancel();
            _listener.Stop();
            _client?.Dispose();
            _server.Dispose();
        }
    }
}
