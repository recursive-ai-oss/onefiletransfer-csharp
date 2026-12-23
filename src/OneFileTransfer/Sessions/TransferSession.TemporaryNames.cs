using RecursiveAI.OneFileTransfer.Auditing;
using RecursiveAI.OneFileTransfer.Events;
using RecursiveAI.OneFileTransfer.Stores;

namespace RecursiveAI.OneFileTransfer.Sessions;

// Uploads under a temporary name (TransferHostSettings.TemporaryUploadSuffixes). Everything here is decided from the names
// alone, so that a restart or another connection between the upload and the rename changes nothing.
public sealed partial class TransferSession
{
    // The name a file uploaded here is meant to get, or null when the name is an ordinary one for this session. A peer that
    // cannot rename would never give the file its name: neither S3 nor AS2 has a rename, and renaming needs Delete.
    private VirtualPath? FinalName(VirtualPath path) =>
        Connection.Protocol is "s3" or "as2" || (User.Permissions & Permissions.Delete) == 0 ? null : Host.TemporaryNames.Strip(path);

    // Whether this rename gives a temporary file its name, which stands for the upload of that name.
    private bool Publishes(VirtualPath source, VirtualPath destination) =>
        source != destination && FinalName(source) is not null && FinalName(destination) is null;

    // Runs the pre-commit hook over a temporary file for the name it is about to get, and returns what it saw. It runs
    // whatever the name: without memory there is no knowing that the hook ever saw this content, which could have been
    // renamed or copied to the temporary name.
    private async ValueTask<FileEntry?> CheckPublishAsync(FileEntry from, VirtualPath destination, CancellationToken cancellationToken)
    {
        VirtualPath source = from.Path;
        if (from.IsDirectory)
        {
            return null;
        }

        VirtualPath stored = StorePath(source);
        var pending = new PreCommitEvent(
            User, Connection, destination, from.Length, token => Store.OpenReadAsync(stored, ByteRange.All, token));
        try
        {
            await RunPreCommitAsync(pending, cancellationToken).ConfigureAwait(false);
        }
        catch (UploadRejectedException)
        {
            Audit(AuditAction.Rename, AuditOutcome.Denied, source, destination, "rejected by the pre-commit hook");
            throw;
        }

        return from;
    }

    // For a protocol that replaces a directory, or a file by a directory, by removing what is there and then renaming: asks
    // the pre-commit hook, which may refuse, while the destination is still untouched. Pass the result to RenameAsync.
    internal async ValueTask<FileEntry?> CheckBeforeReplacingAsync(VirtualPath source, VirtualPath destination, CancellationToken cancellationToken)
    {
        if (!Publishes(source, destination))
        {
            return null;
        }

        FileEntry from = await FindAsync(source, AuditAction.Rename, source, cancellationToken).ConfigureAwait(false) ?? throw new PathNotFoundException();
        FileEntry? checkedFile = await CheckPublishAsync(from, destination, cancellationToken).ConfigureAwait(false);
        if (checkedFile is not null
            && !IsSameContent(checkedFile, await FindAsync(source, AuditAction.Rename, source, cancellationToken).ConfigureAwait(false)))
        {
            throw new PathConflictException("The file changed while it was being checked.");
        }

        return checkedFile;
    }

    private static bool IsSameContent(FileEntry before, FileEntry? now) =>
        now is not null && now.Length == before.Length && now.LastModified == before.LastModified && now.ETag == before.ETag;
}
