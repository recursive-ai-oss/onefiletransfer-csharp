using System.Buffers;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;

namespace RecursiveAI.OneFileTransfer.Stores;

/// <summary>
/// One part or block held in memory while it is sent, in pooled segments so that it grows without copying. Segments go back to
/// the pool only through <see cref="Release"/>, which callers use once no request can still be reading them.
/// </summary>
internal sealed class SegmentBuffer
{
    private const int SegmentBytes = 128 * 1024;

    private readonly List<byte[]> _segments = [];

    public long Length { get; private set; }

    /// <summary>The share of the upload budget the content was taken under, if any.</summary>
    public UploadBudget.Share? Share { get; set; }

    public void Append(ReadOnlySpan<byte> data)
    {
        while (!data.IsEmpty)
        {
            int offset = (int)(Length % SegmentBytes);
            if (offset == 0)
            {
                _segments.Add(ArrayPool<byte>.Shared.Rent(SegmentBytes));
            }

            int count = Math.Min(data.Length, SegmentBytes - offset);
            data[..count].CopyTo(_segments[^1].AsSpan(offset));
            data = data[count..];
            Length += count;
        }
    }

    public string Hash(HashAlgorithmName algorithm)
    {
        using var hash = IncrementalHash.CreateHash(algorithm);
        for (int i = 0; i < _segments.Count; i++)
        {
            hash.AppendData(Segment(i).Span);
        }

        return Convert.ToHexStringLower(hash.GetHashAndReset());
    }

    public HttpContent ToContent() => new Content(this, 0, Length);

    /// <summary>Part of the content as a request body.</summary>
    public HttpContent ToContent(long offset, long count) => new Content(this, offset, count);

    /// <summary>The content as a stream; reads see the buffer as it is now.</summary>
    public Stream OpenRead() => new Reader(this);

    public void Release()
    {
        foreach (byte[] segment in _segments)
        {
            ArrayPool<byte>.Shared.Return(segment);
        }

        _segments.Clear();
        Length = 0;
        ReturnShare();
    }

    /// <summary>Gives the share back and leaves the segments, which a failed request may still be reading, to the collector.</summary>
    public void ReturnShare()
    {
        Share?.Dispose();
        Share = null;
    }

    private ReadOnlyMemory<byte> Segment(int index) =>
        _segments[index].AsMemory(0, (int)Math.Min(SegmentBytes, Length - ((long)index * SegmentBytes)));

    private sealed class Content(SegmentBuffer buffer, long offset, long count) : HttpContent
    {
        protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context) =>
            SerializeToStreamAsync(stream, context, CancellationToken.None);

        protected override async Task SerializeToStreamAsync(Stream stream, TransportContext? context, CancellationToken cancellationToken)
        {
            long end = offset + count;
            for (long at = offset; at < end;)
            {
                ReadOnlyMemory<byte> segment = buffer.Segment((int)(at / SegmentBytes))[(int)(at % SegmentBytes)..];
                int length = (int)Math.Min(segment.Length, end - at);
                await stream.WriteAsync(segment[..length], cancellationToken).ConfigureAwait(false);
                at += length;
            }
        }

        protected override bool TryComputeLength(out long length)
        {
            length = count;
            return true;
        }
    }

    private sealed class Reader(SegmentBuffer buffer) : Stream
    {
        private long _position;

        public override bool CanRead => true;

        public override bool CanSeek => true;

        public override bool CanWrite => false;

        public override long Length => buffer.Length;

        public override long Position
        {
            get => _position;
            set
            {
                ArgumentOutOfRangeException.ThrowIfNegative(value);
                _position = value;
            }
        }

        public override int Read(Span<byte> destination)
        {
            if (_position >= buffer.Length || destination.IsEmpty)
            {
                return 0;
            }

            ReadOnlySpan<byte> source = buffer.Segment((int)(_position / SegmentBytes)).Span[(int)(_position % SegmentBytes)..];
            int count = Math.Min(source.Length, destination.Length);
            source[..count].CopyTo(destination);
            _position += count;
            return count;
        }

        public override int Read(byte[] destination, int offset, int count) => Read(destination.AsSpan(offset, count));

        public override ValueTask<int> ReadAsync(Memory<byte> destination, CancellationToken cancellationToken = default) =>
            cancellationToken.IsCancellationRequested ? ValueTask.FromCanceled<int>(cancellationToken) : new(Read(destination.Span));

        public override Task<int> ReadAsync(byte[] destination, int offset, int count, CancellationToken cancellationToken) =>
            ReadAsync(destination.AsMemory(offset, count), cancellationToken).AsTask();

        public override long Seek(long offset, SeekOrigin origin) => Position = offset + origin switch
        {
            SeekOrigin.Begin => 0,
            SeekOrigin.Current => _position,
            _ => buffer.Length,
        };

        public override void Flush()
        {
        }

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] source, int offset, int count) => throw new NotSupportedException();
    }
}
