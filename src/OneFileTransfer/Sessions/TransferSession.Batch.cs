using RecursiveAI.OneFileTransfer.Auditing;
using RecursiveAI.OneFileTransfer.Stores;

namespace RecursiveAI.OneFileTransfer.Sessions;

public sealed partial class TransferSession
{
    /// <summary>
    /// Completes several uploads that belong together, such as the attachments of one message. The pre-commit hook sees every
    /// one before any is published, and if publishing one fails those already published are removed again and the rest are
    /// discarded. The upload events are raised only once all are in place.
    /// </summary>
    /// <remarks>
    /// This is not a transaction of the store: others can see a file between its publication and its removal, a crash in
    /// between leaves it, and a file that replaced an earlier one is left in place, since the earlier one cannot be restored.
    /// </remarks>
    /// <param name="uploads">Open uploads of this session.</param>
    /// <param name="cancellationToken">Cancels the operation.</param>
    /// <returns>The entries, in the order of <paramref name="uploads"/>.</returns>
    /// <exception cref="UploadRejectedException">The pre-commit hook refused one of them.</exception>
    public async ValueTask<IReadOnlyList<FileEntry>> CompleteAllAsync(IReadOnlyList<FileUpload> uploads, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(uploads);
        foreach (FileUpload upload in uploads)
        {
            if (upload?.Session != this)
            {
                throw new ArgumentException("Every upload has to belong to this session.", nameof(uploads));
            }
        }

        var entries = new List<FileEntry>(uploads.Count);

        // Held over the publishing and the undoing of it, so that ending the session also waits for what a failure removes.
        Publication? publishing = null;
        try
        {
            foreach (FileUpload upload in uploads)
            {
                await upload.CheckAsync(cancellationToken).ConfigureAwait(false);
            }

            publishing = BeginPublishing();
            foreach (FileUpload upload in uploads)
            {
                entries.Add(await upload.CommitCoreAsync(cancellationToken).ConfigureAwait(false));
            }
        }
        catch
        {
            for (int i = 0; i < entries.Count; i++)
            {
                if (!uploads[i].Replaces)
                {
                    await RemovePublishedAsync(entries[i]).ConfigureAwait(false);
                }
            }

            foreach (FileUpload upload in uploads)
            {
                await upload.DisposeAsync().ConfigureAwait(false);
            }

            throw;
        }
        finally
        {
            publishing?.Dispose();
        }

        for (int i = 0; i < entries.Count; i++)
        {
            await uploads[i].PublishedAsync(entries[i]).ConfigureAwait(false);
        }

        return entries;
    }

    // Undoes this session's own upload, so it needs no permission to delete.
    private async ValueTask RemovePublishedAsync(FileEntry entry)
    {
        try
        {
            await ChangeAsync(
                async () =>
                {
                    await AwaitChangeAsync(() => Store.DeleteFileAsync(StorePath(entry.Path), CancellationToken.None), AuditAction.Upload, entry.Path).ConfigureAwait(false);
                    return -entry.Length;
                },
                CancellationToken.None).ConfigureAwait(false);
            Audit(AuditAction.Upload, AuditOutcome.Aborted, entry.Path, "removed with the rest of its set");
        }
        catch (Exception e) when (e is FileTransferException or StoreAbandonedException)
        {
            // The failure that brought us here is the one to report.
            Audit(AuditAction.Upload, AuditOutcome.Failed, entry.Path, "could not be removed: " + e.GetType().Name);
        }
    }
}
