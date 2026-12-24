using System.Globalization;
using System.Net;
using System.Buffers.Binary;
using System.IO.Pipelines;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Clients;
using RecursiveAI.OneFileTransfer.Sessions;
using RecursiveAI.OneFileTransfer.Sftp;

namespace OneFileTransfer.Fuzz;

// Both ends of SFTP. An input is a list of packets, each a two byte length and that many bytes; the four byte length of the
// wire is put in front of each, so that changing a packet does not unframe the ones after it.
internal static class SftpTargets
{
    private static (byte[] ToServer, byte[] ToClient)? _recorded;

    public static IEnumerable<FuzzTarget> All =>
    [
        new("sftp-server", Server, ServerSeeds),
        new("sftp-client", Client, () => [Records(Recorded.ToClient)]),
        new("sftp-stream", Unframed, () => [Recorded.ToServer]),
        new("sftp-attributes", ReadAttributes, AttributeSeeds),
    ];

    private static (byte[] ToServer, byte[] ToClient) Recorded => _recorded ??= Fuzzing.Wait(RecordAsync());

    private static void Server(byte[] data) => Serve(new LockStepStream(Packets(data), ownPacketFirst: true));

    // The wire's own lengths, all at once.
    private static void Unframed(byte[] data) => Serve(new LockStepStream([data], ownPacketFirst: true));

    private static void Serve(LockStepStream wire)
    {
        var sandbox = new Sandbox();
        Fuzzing.Wait(Task.Run(async () =>
        {
            await using TransferSession session = sandbox.Login();
            await Fuzzing.TypedAsync(() => SftpServerChannel.ServeAsync(session, wire, wire.Output));
        }));

        // What the server wrote reads back.
        foreach (byte[] packet in wire.Output.Packets)
        {
            var reader = new PacketReader(packet.AsMemory(4));
            var type = (PacketType)reader.Byte();
            Fuzzing.Require(
                type is PacketType.Version or PacketType.Status or PacketType.Handle or PacketType.Data or PacketType.Name or PacketType.Attrs or PacketType.ExtendedReply,
                "the server sent an unknown packet");
        }

        sandbox.Check();
    }

    // A client against a server that sends whatever it likes, one reply for each request.
    private static void Client(byte[] data)
    {
        var sandbox = new Sandbox();
        var wire = new LockStepStream(Packets(data), ownPacketFirst: false);
        Fuzzing.Wait(Task.Run(async () =>
        {
            SftpClient? client = null;
            var settings = new SftpClientSettings
            {
                UserName = "alice",
                MaxReplyBytes = 64 * 1024,
                BlockBytes = 1024,
                MaxPendingRequests = 1,
                MaxListingEntries = 100,
                MaxListingBytes = 64 * 1024,
                MaxDirectoryDepth = 3,
                MaxFileBytes = Sandbox.MaxFileBytes,
            };
            if (await Fuzzing.TypedAsync(async () => client = await SftpClient.ConnectAsync(wire, wire.Output, settings)))
            {
                await using (client!)
                {
                    await Script(client!, sandbox, static step => Fuzzing.TypedAsync(step));
                }
            }
        }));
        sandbox.Check();
    }

    private static async Task Script(SftpClient client, Sandbox sandbox, Func<Func<Task>, Task> run)
    {
        await run(() => client.ListAsync(""));
        await run(() => client.GetEntryAsync("f"));
        await run(() => client.DownloadDirectoryAsync("d", Storage.Custom(sandbox.Store, "home/u"), "copy"));
        await run(() => client.DownloadAsync("f", Stream.Null));
        await run(() => client.UploadAsync(TransferSource.FromStream(new MemoryStream(new byte[2000])), "up"));
        await run(() => client.CreateDirectoryAsync("n"));
        await run(() => client.RenameAsync("up", "n/up"));
        await run(() => client.DeleteFileAsync("n/up"));
    }

    private static IEnumerable<byte[]> ServerSeeds()
    {
        const OpenFlags Put = OpenFlags.Write | OpenFlags.Create | OpenFlags.Truncate;
        yield return Records(Recorded.ToServer);

        // WinSCP's way of replacing a file, as the tests replay it.
        yield return Records(
        [
            .. new PacketWriter(PacketType.Init).UInt32(3).Finish().ToArray(),
            .. new PacketWriter(PacketType.LStat).UInt32(1).String("/f.filepart").Finish().ToArray(),
            .. new PacketWriter(PacketType.Open).UInt32(2).String("/f.filepart").UInt32((uint)Put).UInt32(0).Finish().ToArray(),
            .. new PacketWriter(PacketType.Write).UInt32(3).String(HandleName(0)).UInt64(0).String("new").Finish().ToArray(),
            .. new PacketWriter(PacketType.Close).UInt32(4).String(HandleName(0)).Finish().ToArray(),
            .. new PacketWriter(PacketType.Remove).UInt32(5).String("/f").Finish().ToArray(),
            .. new PacketWriter(PacketType.Rename).UInt32(6).String("/f.filepart").String("/f").Finish().ToArray(),
            .. new PacketWriter(PacketType.SetStat).UInt32(7).String("/f").UInt32(8).UInt32(1_583_298_367).UInt32(1_583_298_367).Finish().ToArray(),
        ]);

        // The other versions and the extensions.
        foreach (uint version in new uint[] { 4, 5, 6 })
        {
            yield return Records(
            [
                .. new PacketWriter(PacketType.Init).UInt32(version).Finish().ToArray(),
                .. new PacketWriter(PacketType.RealPath).UInt32(1).String(".").Finish().ToArray(),
                .. new PacketWriter(PacketType.OpenDir).UInt32(2).String("/d").Finish().ToArray(),
                .. new PacketWriter(PacketType.ReadDir).UInt32(3).String(HandleName(0)).Finish().ToArray(),
                .. new PacketWriter(PacketType.Stat).UInt32(4).String("/f").UInt32(uint.MaxValue).Finish().ToArray(),
                .. new PacketWriter(PacketType.Extended).UInt32(5).String("statvfs@openssh.com").String("/").Finish().ToArray(),
                .. new PacketWriter(PacketType.Extended).UInt32(6).String("posix-rename@openssh.com").String("/f").String("/e").Finish().ToArray(),
                .. new PacketWriter(PacketType.Extended).UInt32(7).String("limits@openssh.com").Finish().ToArray(),
                .. new PacketWriter(PacketType.Extended).UInt32(8).String("home-directory").String("").Finish().ToArray(),
                .. new PacketWriter(PacketType.MkDir).UInt32(9).String("/m").UInt32(0).Byte(2).Finish().ToArray(),
            ]);
        }
    }

    private static async Task<(byte[] ToServer, byte[] ToClient)> RecordAsync()
    {
        var sandbox = new Sandbox();
        await using TransferSession session = sandbox.Login();
        var up = new Pipe();
        var down = new Pipe();
        var sent = new MemoryStream();
        var received = new MemoryStream();
        Stream serverOutput = down.Writer.AsStream();
        Task serving = Task.Run(async () =>
        {
            await SftpServerChannel.ServeAsync(session, up.Reader.AsStream(), new Recording(serverOutput, received));
            await serverOutput.DisposeAsync();
        });
        await using (SftpClient client = await SftpClient.ConnectAsync(down.Reader.AsStream(), new Recording(up.Writer.AsStream(), sent), new SftpClientSettings { UserName = "alice", MaxPendingRequests = 1, BlockBytes = 1024 }))
        {
            await Script(client, sandbox, static step => step());
        }

        await up.Writer.CompleteAsync();
        await serving;
        // Handles are random: a placeholder of the same length stands for the first issued, the second, and so on.
        byte[] toServer = sent.ToArray();
        List<byte[]> handles = [.. Whole(received.ToArray()).Where(p => p[4] == (byte)PacketType.Handle).Select(p => new PacketReader(p.AsMemory(9)).Bytes().ToArray())];
        for (int i = 0; i < handles.Count; i++)
        {
            Replace(toServer, handles[i], Fuzzing.Bytes(HandleName(i)));
        }

        return (toServer, received.ToArray());
    }

    private static string HandleName(int index) => string.Create(CultureInfo.InvariantCulture, $"$handle:{index:D24}");

    private static void Replace(Span<byte> data, ReadOnlySpan<byte> old, ReadOnlySpan<byte> replacement)
    {
        for (int at = data.IndexOf(old); at >= 0 && old.Length == replacement.Length; at = data.IndexOf(old))
        {
            replacement.CopyTo(data[at..]);
        }
    }

    private static IEnumerable<byte[]> Whole(byte[] wire)
    {
        for (int at = 0; at + 4 <= wire.Length;)
        {
            int size = BinaryPrimitives.ReadInt32BigEndian(wire.AsSpan(at));
            yield return wire[at..(at + 4 + size)];
            at += 4 + size;
        }
    }

    // Whole wire packets to the list form of an input.
    private static byte[] Records(byte[] wire)
    {
        var records = new MemoryStream();
        Span<byte> length = stackalloc byte[2]; // two bytes
        for (int at = 0; at + 4 <= wire.Length;)
        {
            int size = BinaryPrimitives.ReadInt32BigEndian(wire.AsSpan(at));
            BinaryPrimitives.WriteUInt16BigEndian(length, checked((ushort)size));
            records.Write(length);
            records.Write(wire, at + 4, size);
            at += 4 + size;
        }

        return records.ToArray();
    }

    private static List<byte[]> Packets(byte[] records)
    {
        var packets = new List<byte[]>();
        for (int at = 0; at + 2 <= records.Length && packets.Count < 64;)
        {
            int size = Math.Min(BinaryPrimitives.ReadUInt16BigEndian(records.AsSpan(at)), records.Length - at - 2);
            byte[] packet = new byte[4 + size];
            BinaryPrimitives.WriteInt32BigEndian(packet, size);
            records.AsSpan(at + 2, size).CopyTo(packet.AsSpan(4));
            packets.Add(packet);
            at += 2 + size;
        }

        return packets;
    }

    private static IEnumerable<byte[]> AttributeSeeds()
    {
        foreach (byte version in new byte[] { 3, 4, 5, 6 })
        {
            yield return [version, 0, 0, 0, 13, 1, 0, 0, 0, 0, 0, 0, 0, 9, 0, 0, 1, 0xa4, 0, 0, 0, 1, 0, 0, 0, 2];
            yield return [version, 0x80, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 1, (byte)'a', 0, 0, 0, 1, (byte)'b'];
        }
    }

    private static void ReadAttributes(byte[] data)
    {
        if (data.Length == 0)
        {
            return;
        }

        int version = 3 + (data[0] % 4);
        Fuzzing.Typed(() =>
        {
            Attributes read = Attributes.Read(new PacketReader(data.AsMemory(1)), version);
            byte[] written = Write(read, version);
            Attributes again = Attributes.Read(new PacketReader(written.AsMemory(5)), version);
            Fuzzing.Require(Write(again, version).AsSpan().SequenceEqual(written), "attributes do not read back");
        });

        static byte[] Write(Attributes attributes, int version)
        {
            var packet = new PacketWriter(PacketType.Attrs);
            attributes.Write(packet, version);
            return packet.Finish().ToArray();
        }
    }

    // Hands the peer's packets to the reader one at a time: a server's next request once it has answered all before, and a
    // server's reply once the client has sent as many requests.
    private sealed class LockStepStream(List<byte[]> packets, bool ownPacketFirst) : Stream
    {
        private int _next;
        private int _offset;

        public PacketSink Output { get; } = new();

        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => false;

        public override long Length => throw new NotSupportedException();

        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (_next >= packets.Count)
            {
                return 0;
            }

            if (_offset == 0)
            {
                await Output.WaitForAsync(ownPacketFirst ? _next : _next + 1, cancellationToken).ConfigureAwait(false);
            }

            byte[] packet = packets[_next];
            if (_offset == 0 && ownPacketFirst)
            {
                for (int i = 0; i < Output.Handles.Count; i++)
                {
                    // Past the length: its last byte can be the '$' a placeholder starts with.
                    Replace(packet.AsSpan(4), Fuzzing.Bytes(HandleName(i)), Output.Handles[i]);
                }
            }

            int count = Math.Min(buffer.Length, packet.Length - _offset);
            packet.AsMemory(_offset, count).CopyTo(buffer);
            _offset += count;
            if (_offset == packet.Length)
            {
                _next++;
                _offset = 0;
            }

            return count;
        }

        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override void Flush()
        {
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    // Collects what is written and cuts it into packets.
    private sealed class PacketSink : Stream
    {
        private readonly Lock _lock = new();
        private readonly MemoryStream _pending = new();
        private readonly List<byte[]> _packets = [];
        private TaskCompletionSource _arrived = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public IReadOnlyList<byte[]> Packets => _packets;

        public List<byte[]> Handles
        {
            get
            {
                lock (_lock)
                {
                    return [.. _packets.Where(p => p.Length > 13 && p[4] == (byte)PacketType.Handle).Select(p => p[13..])];
                }
            }
        }

        public override bool CanRead => false;

        public override bool CanSeek => false;

        public override bool CanWrite => true;

        public override long Length => throw new NotSupportedException();

        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

        public async ValueTask WaitForAsync(int packets, CancellationToken cancellationToken)
        {
            while (true)
            {
                Task arrived;
                lock (_lock)
                {
                    if (_packets.Count >= packets)
                    {
                        return;
                    }

                    arrived = _arrived.Task;
                }

                await arrived.WaitAsync(cancellationToken).ConfigureAwait(false);
            }
        }

        public override void Write(byte[] buffer, int offset, int count)
        {
            TaskCompletionSource? done = null;
            lock (_lock)
            {
                _pending.Write(buffer, offset, count);
                byte[] all = _pending.ToArray();
                int at = 0;
                while (at + 4 <= all.Length && BinaryPrimitives.ReadInt32BigEndian(all.AsSpan(at)) is var size && size <= all.Length - at - 4)
                {
                    _packets.Add(all[at..(at + 4 + size)]);
                    at += 4 + size;
                }

                if (at > 0)
                {
                    _pending.SetLength(0);
                    _pending.Write(all, at, all.Length - at);
                    done = _arrived;
                    _arrived = new(TaskCreationOptions.RunContinuationsAsynchronously);
                }
            }

            done?.SetResult();
        }

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            Write(buffer.ToArray(), 0, buffer.Length);
            return default;
        }

        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
        {
            Write(buffer, offset, count);
            return Task.CompletedTask;
        }

        public override void Flush()
        {
        }

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();
    }

    // Passes bytes on and keeps a copy.
    private sealed class Recording(Stream inner, MemoryStream copy) : Stream
    {
        public override bool CanRead => false;

        public override bool CanSeek => false;

        public override bool CanWrite => true;

        public override long Length => throw new NotSupportedException();

        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

        public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            copy.Write(buffer.Span);
            await inner.WriteAsync(buffer, cancellationToken).ConfigureAwait(false);
        }

        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            WriteAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

        public override void Write(byte[] buffer, int offset, int count)
        {
            copy.Write(buffer, offset, count);
            inner.Write(buffer, offset, count);
        }

        public override void Flush() => inner.Flush();

        public override Task FlushAsync(CancellationToken cancellationToken) => inner.FlushAsync(cancellationToken);

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                inner.Dispose();
            }

            base.Dispose(disposing);
        }
    }
}
