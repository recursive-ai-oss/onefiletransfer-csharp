using System.Buffers;
using System.Buffers.Binary;
using System.Text;

namespace RecursiveAI.OneFileTransfer.Sftp;

// The fields of one packet. Every read is checked against what is left, so no length or count a peer sends is trusted.
internal sealed class PacketReader(ReadOnlyMemory<byte> data)
{
    private static readonly UTF8Encoding Strict = new(false, throwOnInvalidBytes: true);

    private ReadOnlyMemory<byte> _rest = data;

    public int Remaining => _rest.Length;

    public byte Byte() => Take(1).Span[0];

    public uint UInt32() => BinaryPrimitives.ReadUInt32BigEndian(Take(4).Span);

    public ulong UInt64() => BinaryPrimitives.ReadUInt64BigEndian(Take(8).Span);

    public ReadOnlyMemory<byte> Bytes()
    {
        uint length = UInt32();
        return length > (uint)_rest.Length ? throw Truncated() : Take((int)length);
    }

    /// <summary>Text that is only compared or displayed; bad UTF-8 is replaced.</summary>
    public string Text() => Encoding.UTF8.GetString(Bytes().Span);

    /// <summary>A file name. Names must be valid UTF-8, so that one name is never read as two.</summary>
    public string FileName()
    {
        try
        {
            return Strict.GetString(Bytes().Span);
        }
        catch (DecoderFallbackException)
        {
            throw new PermissionDeniedException("The file name is not valid UTF-8.");
        }
    }

    private ReadOnlyMemory<byte> Take(int count)
    {
        if (count > _rest.Length)
        {
            throw Truncated();
        }

        ReadOnlyMemory<byte> taken = _rest[..count];
        _rest = _rest[count..];
        return taken;
    }

    private static TransferProtocolException Truncated() => new("A packet field runs past the end of the packet.");
}

// Builds one packet, with room for the length in front.
internal sealed class PacketWriter
{
    private byte[] _buffer;
    private int _length = 4;

    public PacketWriter(PacketType type, int capacity = 128)
    {
        _buffer = new byte[Math.Max(capacity, 16)];
        Byte((byte)type);
    }

    public int Length => _length;

    // Starts another packet in the same buffer. Whatever Finish returned before is overwritten.
    public PacketWriter Reset(PacketType type)
    {
        _length = 4;
        return Byte((byte)type);
    }

    public ReadOnlyMemory<byte> Finish()
    {
        BinaryPrimitives.WriteUInt32BigEndian(_buffer, (uint)(_length - 4));
        return _buffer.AsMemory(0, _length);
    }

    public PacketWriter Byte(byte value)
    {
        Room(1)[0] = value;
        return this;
    }

    public PacketWriter UInt32(uint value)
    {
        BinaryPrimitives.WriteUInt32BigEndian(Room(4), value);
        return this;
    }

    public PacketWriter UInt64(ulong value)
    {
        BinaryPrimitives.WriteUInt64BigEndian(Room(8), value);
        return this;
    }

    public PacketWriter Bytes(ReadOnlySpan<byte> value)
    {
        UInt32((uint)value.Length);
        value.CopyTo(Room(value.Length));
        return this;
    }

    public PacketWriter String(string value)
    {
        int count = Encoding.UTF8.GetByteCount(value);
        UInt32((uint)count);
        Encoding.UTF8.GetBytes(value, Room(count));
        return this;
    }

    private Span<byte> Room(int count)
    {
        if (_length + count > _buffer.Length)
        {
            Array.Resize(ref _buffer, Math.Max(_length + count, _buffer.Length * 2));
        }

        Span<byte> room = _buffer.AsSpan(_length, count);
        _length += count;
        return room;
    }
}

// Packet framing (draft-02 section 3): a length, then a type byte and the payload. Only asynchronous stream calls are used.
internal static class PacketStream
{
    /// <summary>
    /// Reads one packet into a pooled array, which the caller returns. Returns a null buffer at the end of the input. An end in
    /// the middle of a packet is also the end: what was cut off is never acted on.
    /// </summary>
    public static async ValueTask<(byte[]? Buffer, int Length)> ReadAsync(Stream input, byte[] header, int maxBytes, CancellationToken cancellationToken)
    {
        if (await input.ReadAtLeastAsync(header.AsMemory(0, 4), 4, throwOnEndOfStream: false, cancellationToken).ConfigureAwait(false) < 4)
        {
            return (null, 0);
        }

        uint length = BinaryPrimitives.ReadUInt32BigEndian(header);
        if (length == 0 || length > (uint)maxBytes)
        {
            throw new TransferProtocolException($"A packet of {length} bytes is outside the limit of {maxBytes}.");
        }

        byte[] buffer = ArrayPool<byte>.Shared.Rent((int)length);
        bool complete = false;
        try
        {
            complete = await input.ReadAtLeastAsync(buffer.AsMemory(0, (int)length), (int)length, throwOnEndOfStream: false, cancellationToken)
                .ConfigureAwait(false) == (int)length;
        }
        finally
        {
            if (!complete)
            {
                ArrayPool<byte>.Shared.Return(buffer);
            }
        }

        return complete ? (buffer, (int)length) : (null, 0);
    }
}
