using System.Buffers;

namespace RecursiveAI.OneFileTransfer.Stores;

/// <summary>
/// Whole-file transfers between a stream and a store, for code that owns the store, such as a client saving what it downloads.
/// Servers go through a session instead, which checks permissions and quotas.
/// </summary>
public static class FileStoreExtensions
{
    internal const int CopyBufferBytes = 128 * 1024;

    /// <summary>
    /// Writes a stream to a file, committing only if the stream is read to its end without error, and, when
    /// <paramref name="expectedLength"/> is given, has exactly that many bytes.
    /// </summary>
    /// <exception cref="TransferProtocolException">The length did not match; nothing was stored.</exception>
    public static async Task<FileEntry> UploadAsync(
        this IFileStore store,
        VirtualPath path,
        Stream content,
        long? expectedLength = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(store);
        ArgumentNullException.ThrowIfNull(content);
        IFileUpload upload = await store.BeginWriteAsync(path, new FileWriteOptions { LengthHint = expectedLength }, cancellationToken).ConfigureAwait(false);
        await using (upload.ConfigureAwait(false))
        {
            byte[] buffer = ArrayPool<byte>.Shared.Rent(CopyBufferBytes);
            try
            {
                int read;
                while ((read = await content.ReadAsync(buffer, cancellationToken).ConfigureAwait(false)) > 0)
                {
                    await upload.WriteAsync(buffer.AsMemory(0, read), cancellationToken).ConfigureAwait(false);
                }
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(buffer);
            }

            if (expectedLength is { } expected && upload.Length != expected)
            {
                throw new TransferProtocolException("The content did not have the expected length.");
            }

            return await upload.CommitAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>Copies a file, or part of it, into a stream.</summary>
    public static async Task DownloadAsync(
        this IFileStore store,
        VirtualPath path,
        Stream destination,
        ByteRange range = default,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(store);
        ArgumentNullException.ThrowIfNull(destination);
        Stream source = await store.OpenReadAsync(path, range, cancellationToken).ConfigureAwait(false);
        await using (source.ConfigureAwait(false))
        {
            await source.CopyToAsync(destination, CopyBufferBytes, cancellationToken).ConfigureAwait(false);
        }
    }
}
