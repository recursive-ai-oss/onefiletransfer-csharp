using System.Diagnostics;
using System.Globalization;
using System.Security.Cryptography;
using RecursiveAI.OneFileTransfer.As2;
using static OneFileTransfer.Tests.As2.As2TestPartners;

namespace OneFileTransfer.Tests.As2;

/// <summary>
/// Builds and opens a large message and reports the process's peak working set. It needs several times the payload in temporary
/// disk space, so it runs only when ONEFILETRANSFER_LARGE_BYTES gives a size. Run it alone, or the peak is the whole run's.
/// </summary>
public sealed class As2LargeMessageTests
{
    [Fact]
    public async Task LargePayloadStreamsInBoundedMemory()
    {
        Assert.SkipUnless(
            long.TryParse(Environment.GetEnvironmentVariable("ONEFILETRANSFER_LARGE_BYTES"), CultureInfo.InvariantCulture, out long size),
            "set ONEFILETRANSFER_LARGE_BYTES to run");
        var limits = new As2Limits { MaxContentBytes = size * 2, MaxMessageBytes = size * 2 };
        var settings = new As2Settings { Limits = limits };
        foreach (As2Compression compression in Enum.GetValues<As2Compression>())
        {
            var clock = Stopwatch.StartNew();
            using var source = new RecordStream(size);
            As2Partner bob = BobPartner with { Compression = compression };
            using As2OutgoingMessage sent = await As2MessageBuilder.BuildAsync(
                AliceIdentity, bob, [new As2Attachment { Content = source, FileName = "large.edi" }], settings: settings);
            TimeSpan built = clock.Elapsed;
            using As2IncomingMessage received = await As2MessageReader.ReadAsync(BobIdentity, _ => AlicePartner, sent.Headers, sent.Content, settings);
            Assert.Null(received.Failure);
            Assert.True(sent.Sent!.Mic.Matches(received.Mic));
            Stream content = received.Attachments[0].Content;
            Assert.Equal(size, content.Length);
            using var expected = new RecordStream(size);
            Assert.Equal(await SHA256.HashDataAsync(expected), await SHA256.HashDataAsync(content));
            using var process = Process.GetCurrentProcess();
            File.AppendAllText(
                Path.Combine(Path.GetTempPath(), "as2-large.txt"),
                string.Create(CultureInfo.InvariantCulture, $"{size} {compression} body={sent.Content.Length} build={built.TotalSeconds:F1}s total={clock.Elapsed.TotalSeconds:F1}s peakMiB={process.PeakWorkingSet64 / (1024 * 1024)}\n"));
        }
    }

    /// <summary>Numbered records of the given total length, made as they are read.</summary>
    private sealed class RecordStream(long length) : Stream
    {
        private long _position;

        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => false;

        public override long Length => length;

        public override long Position
        {
            get => _position;
            set => throw new NotSupportedException();
        }

        public override int Read(byte[] buffer, int offset, int count)
        {
            int n = (int)Math.Min(count, length - _position);
            for (int i = 0; i < n; i++)
            {
                long at = _position + i;
                long record = at >> 6;
                buffer[offset + i] = (byte)(' ' + ((record * 2654435761L >> ((int)(at & 63) % 24)) & 63));
            }

            _position += n;
            return n;
        }

        public override void Flush()
        {
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
