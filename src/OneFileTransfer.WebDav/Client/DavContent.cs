using System.Buffers;
using System.Net;
using System.Net.Http;
using System.Runtime.ExceptionServices;
using RecursiveAI.OneFileTransfer.Clients;

namespace RecursiveAI.OneFileTransfer.WebDav.Client;

/// <summary>The body of a PUT: a source sent as it is read, watched for stalls and checked against the length it gave.</summary>
internal sealed class SourceContent(
    TransferSource source,
    long? length,
    Action<long> progress,
    CancellationTokenSource stall,
    TimeSpan dataTimeout,
    TimeSpan replyTimeout) : HttpContent
{
    private const int BlockBytes = 128 * 1024;
    private bool _started;

    public long Sent { get; private set; }

    public bool Completed { get; private set; }

    /// <summary>What the source threw, which the HTTP stack would otherwise report as a connection failure.</summary>
    public ExceptionDispatchInfo? Failure { get; private set; }

    protected override bool TryComputeLength(out long computed)
    {
        computed = length ?? 0;
        return length is not null;
    }

    protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context) => SerializeToStreamAsync(stream, context, default);

    protected override async Task SerializeToStreamAsync(Stream stream, TransportContext? context, CancellationToken cancellationToken)
    {
        // A source is read once: a request is never sent again with what is left of it.
        if (_started)
        {
            throw new IOException("The upload cannot be sent twice.");
        }

        _started = true;
        byte[] buffer = ArrayPool<byte>.Shared.Rent(BlockBytes);
        try
        {
            for (bool last = false; ;)
            {
                int read;
                stall.CancelAfter(dataTimeout);
                try
                {
                    read = await source.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
                    if (length is { } expected)
                    {
                        // The end is asked for before the last block goes out: once the server has every byte it was promised it
                        // may store the file, so a source that fails or has grown must be found before then.
                        bool wrong = read == 0 ? Sent != expected
                            : Sent + read > expected
                                || (Sent + read == expected && await source.ReadAsync(new byte[1], cancellationToken).ConfigureAwait(false) != 0);
                        if (wrong)
                        {
                            throw new TransferProtocolException("The source changed while it was being sent.");
                        }

                        if (read > 0 && Sent + read == expected)
                        {
                            last = true;
                        }
                    }
                }
                catch (Exception e)
                {
                    Failure = ExceptionDispatchInfo.Capture(e);
                    throw;
                }

                if (read == 0)
                {
                    break;
                }

                await stream.WriteAsync(buffer.AsMemory(0, read), cancellationToken).ConfigureAwait(false);
                Sent += read;
                progress(Sent);
                if (last)
                {
                    break;
                }
            }

            await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
            Completed = true;
            stall.CancelAfter(replyTimeout);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }
}
