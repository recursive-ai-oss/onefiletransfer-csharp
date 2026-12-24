using System.Buffers.Binary;
using RecursiveAI.OneFileTransfer.Sftp;

namespace OneFileTransfer.Tests;

public class SftpPendingBytesTests
{
    [Fact]
    public async Task A_client_that_takes_no_replies_is_read_from_only_so_far()
    {
        var rig = new Rig();
        await using var session = await rig.LoginAsync();

        // The version request, then writes of 256 KiB to a handle that is not open: each is refused, and the refusals are
        // never taken.
        var input = new MemoryStream();
        Packet(input, [1, 0, 0, 0, 3]);
        for (uint id = 1; id <= 64; id++)
        {
            byte[] write = new byte[1 + 4 + 4 + 1 + 8 + 4 + (256 * 1024)];
            write[0] = 6;
            BinaryPrimitives.WriteUInt32BigEndian(write.AsSpan(1), id);
            BinaryPrimitives.WriteUInt32BigEndian(write.AsSpan(5), 1);
            write[9] = (byte)'x';
            BinaryPrimitives.WriteUInt32BigEndian(write.AsSpan(18), 256 * 1024);
            Packet(input, write);
        }

        input.Position = 0;
        using var cancel = new CancellationTokenSource();
        Task serving = SftpServerChannel.ServeAsync(session, input, new TakesOneReply(), cancellationToken: cancel.Token);
        await Task.Delay(1000);
        Assert.InRange(input.Position, 1, 5 * 1024 * 1024);
        cancel.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => serving.WaitAsync(TimeSpan.FromSeconds(20)));
    }

    private static void Packet(Stream to, byte[] body)
    {
        byte[] length = new byte[4];
        BinaryPrimitives.WriteInt32BigEndian(length, body.Length);
        to.Write(length);
        to.Write(body);
    }

    // Takes the version reply and then no more.
    private sealed class TakesOneReply : MemoryStream
    {
        private int _replies;

        public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (_replies++ > 0)
            {
                await Task.Delay(Timeout.Infinite, cancellationToken);
            }
        }
    }
}
