namespace RecursiveAI.OneFileTransfer.As2;

/// <summary>A read-only, seekable stream base.</summary>
internal abstract class ReadOnlyStream : Stream
{
    public override bool CanRead => true;

    public override bool CanSeek => true;

    public override bool CanWrite => false;

    public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

    public override long Seek(long offset, SeekOrigin origin)
    {
        Position = origin switch { SeekOrigin.Begin => offset, SeekOrigin.Current => Position + offset, _ => Length + offset };
        return Position;
    }

    public override void Flush()
    {
    }

    public override void SetLength(long value) => throw new NotSupportedException();

    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
}

/// <summary>A range of a seekable stream. Several may share one source as long as one is read at a time.</summary>
internal sealed class SliceStream(Stream source, long offset, long length) : ReadOnlyStream
{
    private long _position;

    public override long Length => length;

    public override long Position
    {
        get => _position;
        set => _position = value;
    }

    public override int Read(Span<byte> buffer)
    {
        int n = (int)Math.Min(buffer.Length, Math.Max(0, length - _position));
        if (n == 0)
        {
            return 0;
        }

        source.Position = offset + _position;
        n = source.Read(buffer[..n]);
        _position += n;
        return n;
    }

    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        int n = (int)Math.Min(buffer.Length, Math.Max(0, length - _position));
        if (n == 0)
        {
            return 0;
        }

        source.Position = offset + _position;
        n = await source.ReadAsync(buffer[..n], cancellationToken).ConfigureAwait(false);
        _position += n;
        return n;
    }
}

/// <summary>Seekable streams read one after another.</summary>
internal sealed class ConcatStream : ReadOnlyStream
{
    private readonly Stream[] _parts;
    private long _position;

    public ConcatStream(params Stream[] parts)
    {
        _parts = parts;
        foreach (Stream p in parts)
        {
            Length0 += p.Length;
        }
    }

    private long Length0 { get; }

    public override long Length => Length0;

    public override long Position
    {
        get => _position;
        set => _position = value;
    }

    public override int Read(Span<byte> buffer)
    {
        long start = 0;
        foreach (Stream p in _parts)
        {
            if (_position < start + p.Length)
            {
                p.Position = _position - start;
                int n = p.Read(buffer);
                _position += n;
                return n;
            }

            start += p.Length;
        }

        return 0;
    }

    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        long start = 0;
        foreach (Stream p in _parts)
        {
            if (_position < start + p.Length)
            {
                p.Position = _position - start;
                int n = await p.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
                _position += n;
                return n;
            }

            start += p.Length;
        }

        return 0;
    }
}

/// <summary>
/// Temporary content: in memory up to a threshold, then in an owner-only file that is deleted when closed. Writing past the limit
/// throws <see cref="LimitExceededException"/>, whichever library call is doing the writing.
/// </summary>
internal sealed class SpoolStream(As2Settings settings, long limit, UnverifiedSpace.Share? share = null) : Stream
{
    private Stream _inner = new MemoryStream();
    private long _taken;

    public override bool CanRead => true;

    public override bool CanSeek => true;

    public override bool CanWrite => true;

    public override long Length => _inner.Length;

    public override long Position
    {
        get => _inner.Position;
        set => _inner.Position = value;
    }

    public override int Read(byte[] buffer, int offset, int count) => _inner.Read(buffer, offset, count);

    public override int Read(Span<byte> buffer) => _inner.Read(buffer);

    public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
        _inner.ReadAsync(buffer, cancellationToken);

    public override void Write(byte[] buffer, int offset, int count) => Write(buffer.AsSpan(offset, count));

    public override void Write(ReadOnlySpan<byte> buffer)
    {
        Reserve(buffer.Length);
        _inner.Write(buffer);
    }

    public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
    {
        Reserve(buffer.Length);
        return _inner.WriteAsync(buffer, cancellationToken);
    }

    public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
        WriteAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    private void Reserve(int count)
    {
        long end = _inner.Position + count;
        if (end > limit)
        {
            throw new LimitExceededException($"The content is larger than the limit of {limit} bytes.");
        }

        if (share is not null && end > _taken)
        {
            share.Take(end - _taken);
            _taken = end;
        }

        if (_inner is MemoryStream memory && end > settings.SpoolThresholdBytes)
        {
            var options = new FileStreamOptions
            {
                Mode = FileMode.CreateNew,
                Access = FileAccess.ReadWrite,
                Share = FileShare.None,
                Options = FileOptions.DeleteOnClose | FileOptions.Asynchronous,
                BufferSize = 64 * 1024,
            };
            if (!OperatingSystem.IsWindows())
            {
                options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
            }

            var file = new FileStream(Path.Combine(settings.SpoolDirectory ?? Path.GetTempPath(), "as2-" + Path.GetRandomFileName()), options);
            long position = memory.Position;
            file.Write(memory.GetBuffer(), 0, (int)memory.Length);
            file.Position = position;
            _inner = file;
        }
    }

    public override long Seek(long offset, SeekOrigin origin) => _inner.Seek(offset, origin);

    public override void SetLength(long value) => _inner.SetLength(value);

    public override void Flush() => _inner.Flush();

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            _inner.Dispose();
            share?.Give(_taken);
            _taken = 0;
        }

        base.Dispose(disposing);
    }
}

/// <summary>The temporary content of one message, released together.</summary>
internal sealed class Spools(As2Settings settings, UnverifiedSpace.Share? share = null) : IDisposable
{
    private readonly List<Stream> _spools = [];

    public As2Settings Settings => settings;

    /// <summary>What counts against the room for unverified messages, until it is disposed.</summary>
    public UnverifiedSpace.Share? Share => share;

    public SpoolStream New(long limit = long.MaxValue)
    {
        var s = new SpoolStream(settings, limit, share);
        _spools.Add(s);
        return s;
    }

    public async Task<SpoolStream> CopyAsync(Stream source, long limit, CancellationToken cancellationToken)
    {
        SpoolStream s = New(limit);
        await source.CopyToAsync(s, 64 * 1024, cancellationToken).ConfigureAwait(false);
        s.Position = 0;
        return s;
    }

    public void Release(Stream spool)
    {
        if (_spools.Remove(spool))
        {
            spool.Dispose();
        }
    }

    public void Dispose()
    {
        foreach (Stream s in _spools)
        {
            s.Dispose();
        }

        _spools.Clear();
        share?.Dispose();
    }
}
