using System.Buffers.Binary;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace RecursiveAI.OneFileTransfer.As2;

/// <summary>
/// An <see cref="IAs2Store"/> in a folder on a local disk, so that a restart forgets nothing: a message sent again is still
/// answered as before and not stored twice, and a delayed receipt still finds the message it answers. Give
/// <c>stateDirectory</c> to <c>As2Server.Listen</c>, or set this as the <c>Store</c> of the server and client settings.
/// </summary>
/// <remarks>
/// <para>
/// Every record is flushed to disk before the call that writes it returns, and carries a checksum: one cut off by a killed
/// process or a power failure, or damaged since, is skipped and never stops the store from opening. A power failure can lose
/// the records being written at that moment, and, on a file system that does not keep a new file's name until its folder is
/// flushed (which .NET cannot ask for), the records in the newest file.
/// </para>
/// <para>
/// The folder is used by one instance in one process at a time; a second is refused. Use a local disk: the lock does not hold
/// on every network file system. The files are readable by their owner only. Keep the folder out of any storage that users
/// or partners can reach, and do not edit it: whoever can write to it decides what counts as received.
/// </para>
/// </remarks>
public sealed class As2FileStore : IAs2Store, IDisposable
{
    private const int HeaderBytes = 8;
    private const int ChecksumBytes = 16;
    private const int FixedBytes = 1 + 8 + 32;
    private const int MaxBodyBytes = 1024 * 1024;
    private const string Extension = ".as2log";

    // Bytes that no header text holds, so that a damaged file is picked up again at a real record.
    private static ReadOnlySpan<byte> Magic => [0x00, 0x41, 0x0A, 0xFF];

    private enum Kind : byte
    {
        Received = 1,
        Sent = 2,
        SentRemoved = 3,
    }

    private readonly Lock _lock = new();
    private readonly string _directory;
    private readonly long _maxAgeTicks;
    private readonly long _segmentBytes;
    private readonly TimeProvider _time;
    private readonly Table _received;
    private readonly Table _sent;

    // How many received records hold each signature digest, per partner.
    private readonly Dictionary<Hash, int> _signed = [];

    // Oldest first; the last one is written to.
    private readonly List<Segment> _segments = [];
    private readonly SafeFileHandle _exclusive;
    private SafeFileHandle? _active;
    private bool _disposed;

    /// <summary>Opens the store in a folder, which is made if it is missing, and reads what it holds.</summary>
    /// <param name="directory">The folder, for this store alone.</param>
    /// <param name="maxReceived">The most received messages remembered; the oldest goes first. 100,000 by default.</param>
    /// <param name="maxSent">The most sent messages kept waiting for a receipt; the oldest goes first. 10,000 by default.</param>
    /// <param name="maxAge">How long a record is kept; 90 days by default. A message sent again later than that is new.</param>
    /// <param name="timeProvider">The clock records are dated by.</param>
    /// <exception cref="IOException">The folder is in use by another instance or process, or cannot be read or written.</exception>
    /// <exception cref="UnauthorizedAccessException">The folder may not be read or written.</exception>
    public As2FileStore(
        string directory, int maxReceived = 100_000, int maxSent = 10_000, TimeSpan? maxAge = null, TimeProvider? timeProvider = null)
        : this(directory, maxReceived, maxSent, maxAge, timeProvider, 8 * 1024 * 1024)
    {
    }

    internal As2FileStore(
        string directory, int maxReceived, int maxSent, TimeSpan? maxAge, TimeProvider? timeProvider, long segmentBytes)
    {
        ArgumentException.ThrowIfNullOrEmpty(directory);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxReceived);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxSent);
        TimeSpan age = maxAge ?? TimeSpan.FromDays(90);
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(age, TimeSpan.Zero, nameof(maxAge));
        _directory = Path.GetFullPath(directory);
        _maxAgeTicks = age.Ticks;
        _segmentBytes = segmentBytes;
        _time = timeProvider ?? TimeProvider.System;
        _received = new Table(maxReceived, _signed);
        _sent = new Table(maxSent, _signed);

        string lockFile = Path.Join(_directory, "lock");
        OwnerOnlyFile.Create(lockFile, []);
        try
        {
            _exclusive = File.OpenHandle(lockFile, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
        }
        catch (IOException e)
        {
            throw new IOException(
                $"The AS2 store in '{_directory}' could not be locked. It is used by one server or client in one process at a time; "
                + "stop the other one, or give this one a folder of its own.",
                e);
        }

        try
        {
            Load();
        }
        catch
        {
            _active?.Dispose();
            _exclusive.Dispose();
            throw;
        }
    }

    /// <summary>How many bytes found when the store was opened were no whole record and were skipped; 0 normally.</summary>
    public long DamagedBytes { get; private set; }

    /// <inheritdoc/>
    public ValueTask<As2StoredReceipt?> FindReceivedAsync(string partnerName, string messageId, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        Hash key = Hash.Of(partnerName, messageId);
        lock (_lock)
        {
            return new(Find(_received, key) is { } entry ? ReadReceipt(ReadRecord(entry)) : null);
        }
    }

    /// <inheritdoc/>
    public ValueTask<bool> HasReceivedSignedAsync(string partnerName, string signatureDigest, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        Hash digest = Hash.Of(partnerName, signatureDigest);
        lock (_lock)
        {
            ThrowIfDisposed();
            Expire();
            return new(_signed.ContainsKey(digest));
        }
    }

    /// <inheritdoc/>
    public ValueTask AddReceivedAsync(
        string partnerName,
        string messageId,
        As2StoredReceipt receipt,
        IReadOnlyList<string> signatureDigests,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(receipt);
        ArgumentNullException.ThrowIfNull(signatureDigests);
        cancellationToken.ThrowIfCancellationRequested();
        Hash[] digests = [.. signatureDigests.Select(d => Hash.Of(partnerName, d))];
        byte[] payload = Payload(writer =>
        {
            writer.Write(digests.Length);
            Span<byte> bytes = stackalloc byte[32]; // One SHA-256 digest.
            foreach (Hash digest in digests)
            {
                digest.CopyTo(bytes);
                writer.Write(bytes);
            }

            writer.Write(receipt.Headers.Count);
            foreach ((string name, string value) in receipt.Headers)
            {
                writer.Write(name);
                writer.Write(value);
            }

            writer.Write(receipt.Body.Length);
            writer.Write(receipt.Body.Span);
        });
        Hash key = Hash.Of(partnerName, messageId);
        lock (_lock)
        {
            Add(_received, Kind.Received, key, payload, digests);
        }

        return default;
    }

    /// <inheritdoc/>
    public ValueTask AddSentAsync(string partnerName, string messageId, As2SentMessage sent, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(sent);
        cancellationToken.ThrowIfCancellationRequested();
        byte[] payload = Payload(writer =>
        {
            writer.Write(sent.MessageId);
            writer.Write(sent.PartnerName);
            writer.Write((byte)sent.Receipt);
            writer.Write(sent.Mic.ToString());
        });
        Hash key = Hash.Of(partnerName, messageId);
        lock (_lock)
        {
            Add(_sent, Kind.Sent, key, payload, []);
        }

        return default;
    }

    /// <inheritdoc/>
    public ValueTask<As2SentMessage?> FindSentAsync(string partnerName, string messageId, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        Hash key = Hash.Of(partnerName, messageId);
        lock (_lock)
        {
            return new(Find(_sent, key) is { } entry ? ReadSent(ReadRecord(entry)) : null);
        }
    }

    /// <inheritdoc/>
    public ValueTask<bool> RemoveSentAsync(string partnerName, string messageId, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        Hash key = Hash.Of(partnerName, messageId);
        lock (_lock)
        {
            if (Find(_sent, key) is null)
            {
                return new(false);
            }

            // Written first: a removal that did not reach the disk has not happened.
            Append(Record(Kind.SentRemoved, _time.GetUtcNow().UtcTicks, key, []), flush: true);
            _sent.Remove(key);
            return new(true);
        }
    }

    /// <summary>Closes the files and releases the folder.</summary>
    public void Dispose()
    {
        lock (_lock)
        {
            if (!_disposed)
            {
                _disposed = true;
                _active?.Dispose();
                _exclusive.Dispose();
            }
        }
    }

    private void ThrowIfDisposed() => ObjectDisposedException.ThrowIf(_disposed, this);

    private Entry? Find(Table table, Hash key)
    {
        ThrowIfDisposed();
        Expire();
        return table.Find(key);
    }

    private void Expire()
    {
        long oldest = _time.GetUtcNow().UtcTicks - _maxAgeTicks;
        _received.Expire(oldest);
        _sent.Expire(oldest);
    }

    private void Add(Table table, Kind kind, Hash key, byte[] payload, Hash[] digests)
    {
        ThrowIfDisposed();
        long now = _time.GetUtcNow().UtcTicks;
        (Segment segment, long offset, int length) = Append(Record(kind, now, key, payload), flush: true);
        table.Put(new Entry(key, now, digests) { Segment = segment, Offset = offset, Length = length });
        table.Trim();
        Expire();
    }

    private static byte[] Payload(Action<BinaryWriter> write)
    {
        var buffer = new MemoryStream();
        using (var writer = new BinaryWriter(buffer, Encoding.UTF8, leaveOpen: true))
        {
            write(writer);
        }

        return buffer.ToArray();
    }

    // Magic, body length, body (kind, time, key, payload), then the start of a SHA-256 over all of that.
    private static byte[] Record(Kind kind, long ticks, Hash key, byte[] payload)
    {
        int body = FixedBytes + payload.Length;
        if (body > MaxBodyBytes)
        {
            throw new ArgumentException("The record is too large for the AS2 store.", nameof(payload));
        }

        byte[] record = new byte[HeaderBytes + body + ChecksumBytes];
        Magic.CopyTo(record);
        BinaryPrimitives.WriteInt32LittleEndian(record.AsSpan(4), body);
        record[HeaderBytes] = (byte)kind;
        BinaryPrimitives.WriteInt64LittleEndian(record.AsSpan(HeaderBytes + 1), ticks);
        key.CopyTo(record.AsSpan(HeaderBytes + 9));
        payload.CopyTo(record, HeaderBytes + FixedBytes);
        SHA256.HashData(record.AsSpan(0, HeaderBytes + body)).AsSpan(0, ChecksumBytes).CopyTo(record.AsSpan(HeaderBytes + body));
        return record;
    }

    // The length of the record that starts the data, or 0 when what is there is not a whole, unaltered one.
    private static int Whole(ReadOnlySpan<byte> data)
    {
        if (data.Length < HeaderBytes + FixedBytes + ChecksumBytes || !data.StartsWith(Magic))
        {
            return 0;
        }

        int body = BinaryPrimitives.ReadInt32LittleEndian(data[4..]);
        if (body < FixedBytes || body > MaxBodyBytes || body > data.Length - HeaderBytes - ChecksumBytes)
        {
            return 0;
        }

        Span<byte> digest = stackalloc byte[32]; // One SHA-256 digest.
        SHA256.HashData(data[..(HeaderBytes + body)], digest);
        return data.Slice(HeaderBytes + body, ChecksumBytes).SequenceEqual(digest[..ChecksumBytes])
            ? HeaderBytes + body + ChecksumBytes
            : 0;
    }

    private (Segment Segment, long Offset, int Length) Append(byte[] record, bool flush)
    {
        ThrowIfDisposed();
        if (_segments[^1].Length >= _segmentBytes)
        {
            Start(_segments[^1].Number + 1);
            Compact();
        }

        return Write(record, flush);
    }

    // Written at the known end, so that what a failed write left behind is written over by the next.
    private (Segment Segment, long Offset, int Length) Write(byte[] record, bool flush)
    {
        Segment segment = _segments[^1];
        long offset = segment.Length;
        RandomAccess.Write(_active!, record, offset);
        if (flush)
        {
            RandomAccess.FlushToDisk(_active!);
        }

        segment.Length = offset + record.Length;
        return (segment, offset, record.Length);
    }

    private string PathOf(long number) => Path.Join(_directory, number.ToString("D12", CultureInfo.InvariantCulture) + Extension);

    private static SafeFileHandle OpenForWriting(string path) => File.OpenHandle(path, FileMode.Open, FileAccess.ReadWrite, FileShare.Read);

    private void Start(long number)
    {
        string path = PathOf(number);
        OwnerOnlyFile.Create(path, []);
        SafeFileHandle handle = OpenForWriting(path);
        _active?.Dispose();
        _active = handle;
        _segments.Add(new Segment(number) { Length = RandomAccess.GetLength(handle) });
    }

    // Deletes files from the oldest on while at most half of one is still wanted, after copying that part to the newest. Only
    // ever from the oldest: a later file may hold the removal of what an earlier one records.
    private void Compact()
    {
        while (_segments.Count > 1)
        {
            Segment oldest = _segments[0];
            List<(Table Table, Entry Entry)> live =
                [.. _received.In(oldest).Select(e => (_received, e)), .. _sent.In(oldest).Select(e => (_sent, e))];
            if (live.Sum(static l => (long)l.Entry.Length) * 2 > oldest.Length)
            {
                return;
            }

            try
            {
                List<(Entry Entry, Segment Segment, long Offset)> moved = new(live.Count);
                foreach ((Table table, Entry entry) in live)
                {
                    byte[] record = new byte[entry.Length];
                    if (!TryRead(entry, record))
                    {
                        table.Remove(entry.Key);
                        continue;
                    }

                    (Segment segment, long offset, _) = Write(record, flush: false);
                    moved.Add((entry, segment, offset));
                }

                // The copies are on disk before the originals go.
                RandomAccess.FlushToDisk(_active!);
                foreach ((Entry entry, Segment segment, long offset) in moved)
                {
                    (entry.Segment, entry.Offset) = (segment, offset);
                }

                File.Delete(PathOf(oldest.Number));
                _segments.RemoveAt(0);
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                // Nothing is lost by keeping the file; it is tried again with the next one.
                return;
            }
        }
    }

    private bool TryRead(Entry entry, byte[] record)
    {
        using SafeFileHandle? other = entry.Segment == _segments[^1]
            ? null
            : File.OpenHandle(PathOf(entry.Segment.Number), FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        int read = 0;
        while (read < record.Length)
        {
            int n = RandomAccess.Read(other ?? _active!, record.AsSpan(read), entry.Offset + read);
            if (n == 0)
            {
                return false;
            }

            read += n;
        }

        return Whole(record) == record.Length;
    }

    private byte[] ReadRecord(Entry entry)
    {
        byte[] record = new byte[entry.Length];
        return TryRead(entry, record) ? record : throw new IOException("A record of the AS2 store has been damaged on disk.");
    }

    private static BinaryReader PayloadOf(byte[] record) => new(
        new MemoryStream(record, HeaderBytes + FixedBytes, record.Length - HeaderBytes - FixedBytes - ChecksumBytes, writable: false),
        Encoding.UTF8);

    private static As2StoredReceipt ReadReceipt(byte[] record)
    {
        using BinaryReader reader = PayloadOf(record);
        int digests = reader.ReadInt32();
        reader.BaseStream.Position += digests * 32L;
        var headers = new As2Headers();
        for (int i = reader.ReadInt32(); i > 0; i--)
        {
            headers.Add(reader.ReadString(), reader.ReadString());
        }

        return new As2StoredReceipt(headers, reader.ReadBytes(reader.ReadInt32()));
    }

    private static As2SentMessage ReadSent(byte[] record)
    {
        using BinaryReader reader = PayloadOf(record);
        string messageId = reader.ReadString();
        string partnerName = reader.ReadString();
        var receipt = (As2ReceiptRequest)reader.ReadByte();
        return MessageIntegrityCheck.TryParse(reader.ReadString(), out MessageIntegrityCheck? mic)
            ? new As2SentMessage(messageId, partnerName, receipt, mic!)
            : throw new IOException("A record of the AS2 store cannot be read.");
    }

    private void Load()
    {
        // Left by a process killed while it was making a file.
        foreach (string leftover in Directory.EnumerateFiles(_directory, ".new-*"))
        {
            try
            {
                File.Delete(leftover);
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                // Someone trying the lock is writing it; it harms nothing.
            }
        }

        List<long> numbers = [];
        foreach (string file in Directory.EnumerateFiles(_directory, "*" + Extension))
        {
            if (long.TryParse(Path.GetFileNameWithoutExtension(file), NumberStyles.None, CultureInfo.InvariantCulture, out long number)
                && number > 0 && Path.GetFullPath(file) == PathOf(number))
            {
                numbers.Add(number);
            }
        }

        numbers.Sort();
        foreach (long number in numbers)
        {
            var segment = new Segment(number);
            _segments.Add(segment);
            Read(segment, last: number == numbers[^1]);
        }

        // A copy made by compaction sits later in the files than its age says.
        _received.SortByAge();
        _sent.SortByAge();
        Expire();
        _received.Trim();
        _sent.Trim();

        if (_segments.Count == 0)
        {
            Start(1);
        }
        else
        {
            _active = OpenForWriting(PathOf(_segments[^1].Number));
            Compact();
        }
    }

    private void Read(Segment segment, bool last)
    {
        byte[] data = File.ReadAllBytes(PathOf(segment.Number));
        int at = 0;
        int end = 0;
        long whole = 0;
        while (at < data.Length)
        {
            int length = Whole(data.AsSpan(at));
            if (length == 0)
            {
                int next = data.AsSpan(at + 1).IndexOf(Magic);
                if (next < 0)
                {
                    break;
                }

                at += 1 + next;
                continue;
            }

            Apply(segment, data.AsSpan(at, length), at);
            whole += length;
            at += length;
            end = at;
        }

        DamagedBytes += data.Length - whole;
        segment.Length = data.Length;

        // What a killed process cut off is removed, so that the next record follows the last whole one.
        if (last && end < data.Length)
        {
            using SafeFileHandle handle = OpenForWriting(PathOf(segment.Number));
            RandomAccess.SetLength(handle, end);
            segment.Length = end;
        }
    }

    private void Apply(Segment segment, ReadOnlySpan<byte> record, long offset)
    {
        var kind = (Kind)record[HeaderBytes];
        long ticks = BinaryPrimitives.ReadInt64LittleEndian(record[(HeaderBytes + 1)..]);
        var key = Hash.Read(record[(HeaderBytes + 9)..]);
        var entry = new Entry(key, ticks, []) { Segment = segment, Offset = offset, Length = record.Length };
        switch (kind)
        {
            case Kind.Received:
                ReadOnlySpan<byte> payload = record[(HeaderBytes + FixedBytes)..^ChecksumBytes];
                var digests = new Hash[BinaryPrimitives.ReadInt32LittleEndian(payload)];
                for (int i = 0; i < digests.Length; i++)
                {
                    digests[i] = Hash.Read(payload[(4 + (i * 32))..]);
                }

                _received.Put(entry with { Digests = digests });
                break;
            case Kind.Sent:
                _sent.Put(entry);
                break;
            case Kind.SentRemoved:
                _sent.Remove(key);
                break;
        }
    }

    // A SHA-256 of a partner's name and a text from the network, which is all that is kept of either as a key.
    private readonly record struct Hash(UInt128 High, UInt128 Low)
    {
        public static Hash Of(string partnerName, string text) => Read(SHA256.HashData(Encoding.UTF8.GetBytes(partnerName + "\0" + text)));

        public static Hash Read(ReadOnlySpan<byte> bytes) =>
            new(BinaryPrimitives.ReadUInt128BigEndian(bytes), BinaryPrimitives.ReadUInt128BigEndian(bytes[16..]));

        public void CopyTo(Span<byte> bytes)
        {
            BinaryPrimitives.WriteUInt128BigEndian(bytes, High);
            BinaryPrimitives.WriteUInt128BigEndian(bytes[16..], Low);
        }
    }

    private sealed class Segment(long number)
    {
        public long Number => number;

        public long Length { get; set; }
    }

    private sealed record Entry(Hash Key, long Ticks, Hash[] Digests)
    {
        public required Segment Segment { get; set; }

        public required long Offset { get; set; }

        public required int Length { get; init; }
    }

    // The records of one kind, oldest first, and where each is on disk.
    private sealed class Table(int capacity, Dictionary<Hash, int> signed)
    {
        private readonly Dictionary<Hash, LinkedListNode<Entry>> _entries = [];
        private readonly LinkedList<Entry> _order = new();

        public Entry? Find(Hash key) => _entries.TryGetValue(key, out LinkedListNode<Entry>? node) ? node.Value : null;

        public IEnumerable<Entry> In(Segment segment) => _order.Where(e => e.Segment == segment);

        public void Put(Entry entry)
        {
            Remove(entry.Key);
            _entries[entry.Key] = _order.AddLast(entry);
            foreach (Hash digest in entry.Digests)
            {
                signed[digest] = signed.GetValueOrDefault(digest) + 1;
            }
        }

        public void Remove(Hash key)
        {
            if (!_entries.Remove(key, out LinkedListNode<Entry>? node))
            {
                return;
            }

            _order.Remove(node);
            foreach (Hash digest in node.Value.Digests)
            {
                if (--signed[digest] == 0)
                {
                    signed.Remove(digest);
                }
            }
        }

        public void Trim()
        {
            while (_entries.Count > capacity)
            {
                Remove(_order.First!.Value.Key);
            }
        }

        public void Expire(long oldest)
        {
            while (_order.First is { } first && first.Value.Ticks < oldest)
            {
                Remove(first.Value.Key);
            }
        }

        public void SortByAge()
        {
            Entry[] sorted = [.. _order.OrderBy(static e => e.Ticks)];
            _order.Clear();
            foreach (Entry entry in sorted)
            {
                _entries[entry.Key] = _order.AddLast(entry);
            }
        }
    }
}
