using RecursiveAI.OneFileTransfer.Clients;
using RecursiveAI.OneFileTransfer.Ftp.Client;

namespace RecursiveAI.OneFileTransfer.Ftp;

// Replies 550 and 553 say only that something was not done. The server is then asked what is at the path, so that a caller
// gets the same class of error as from the other clients: missing, already there or not allowed.
public sealed partial class FtpClient
{
    private enum Refused
    {
        List,
        Download,
        Upload,
        Delete,
        RemoveDirectory,
        Create,
        RenameFrom,
    }

    private async Task<T> ExplainedAsync<T>(FtpConnection connection, Refused what, string path, Func<Task<T>> action, CancellationToken cancellationToken)
    {
        try
        {
            return await action().ConfigureAwait(false);
        }
        catch (FileTransferException refusal) when (refusal.ReplyCode is 550 or 553)
        {
            if (await ExplainAsync(connection, refusal, what, path, cancellationToken).ConfigureAwait(false) is { } better)
            {
                throw better;
            }

            throw;
        }
    }

    // Null when nothing more can be said, for example because the user may not ask either.
    private async Task<FileTransferException?> ExplainAsync(
        FtpConnection connection,
        FileTransferException refusal,
        Refused what,
        string path,
        CancellationToken cancellationToken)
    {
        if (refusal.ReplyCode is not (550 or 553) || connection.IsClosed)
        {
            return null;
        }

        try
        {
            if (await GetEntryCoreAsync(connection, path, cancellationToken).ConfigureAwait(false) is not { } entry)
            {
                // Something new was refused although there is a directory to put it in.
                return what is Refused.Upload or Refused.Create && await HasParentAsync(connection, path, cancellationToken).ConfigureAwait(false)
                    ? Denied()
                    : null;
            }

            return what switch
            {
                Refused.Create => Conflict(),
                Refused.RenameFrom => Denied(),
                Refused.List => entry.IsDirectory ? Denied() : null,
                Refused.RemoveDirectory => !entry.IsDirectory || (await ListCoreAsync(connection, path, cancellationToken).ConfigureAwait(false)).Count > 0
                    ? Conflict()
                    : Denied(),
                _ => entry.IsDirectory ? Conflict() : Denied(),
            };
        }
        catch (FileTransferException)
        {
            return null;
        }

        PermissionDeniedException Denied() => new(refusal.Message, refusal) { ReplyCode = refusal.ReplyCode };

        PathConflictException Conflict() => new(refusal.Message, refusal) { ReplyCode = refusal.ReplyCode };
    }

    private async Task<bool> HasParentAsync(FtpConnection connection, string path, CancellationToken cancellationToken)
    {
        int slash = path.TrimEnd('/').LastIndexOf('/');
        return slash <= 0
            || await GetEntryCoreAsync(connection, path[..slash], cancellationToken).ConfigureAwait(false) is { IsDirectory: true };
    }
}
