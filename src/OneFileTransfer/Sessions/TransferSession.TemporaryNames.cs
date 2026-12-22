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
    private async ValueTask<FileEntry?> CheckPublishAsync(VirtualPath source, VirtualPath destination, bool overwrite, CancellationToken cancellationToken)
    {
        (FileEntry from, _) = await CheckPairAsync(source, destination, overwrite, AuditAction.Rename, cancellationToken).ConfigureAwait(false);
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
}
