using RecursiveAI.OneFileTransfer.Stores;

namespace RecursiveAI.OneFileTransfer.Events;

/// <summary>Turns the plain callbacks the servers' <c>Listen</c> methods take into <see cref="TransferEvents"/>.</summary>
internal static class HandlerEvents
{
    public static TransferEvents Create(
        Func<User, VirtualPath, Stream, Task> onUpload,
        Func<User, VirtualPath, Stream, Task<bool>>? preCommit)
    {
        ArgumentNullException.ThrowIfNull(onUpload);
        return Create(
            async (upload, cancellationToken) =>
            {
                Stream content = await upload.OpenReadAsync(cancellationToken).ConfigureAwait(false);
                await using (content.ConfigureAwait(false))
                {
                    await onUpload(upload.User, upload.Path, content).ConfigureAwait(false);
                }
            },
            preCommit);
    }

    public static TransferEvents Create(
        Action<User, VirtualPath, Stream> onUpload,
        Func<User, VirtualPath, Stream, Task<bool>>? preCommit)
    {
        ArgumentNullException.ThrowIfNull(onUpload);
        return Create(
            (user, path, content) =>
            {
                onUpload(user, path, content);
                return Task.CompletedTask;
            },
            preCommit);
    }

    public static TransferEvents Create(
        Func<UploadEvent, CancellationToken, ValueTask>? onUpload,
        Func<User, VirtualPath, Stream, Task<bool>>? preCommit) => new()
        {
            OnUpload = onUpload,
            PreCommit = preCommit is null
                ? null
                : async (upload, cancellationToken) =>
                {
                    Stream content = await upload.OpenReadAsync(cancellationToken).ConfigureAwait(false);
                    await using (content.ConfigureAwait(false))
                    {
                        return await preCommit(upload.User, upload.Path, content).ConfigureAwait(false);
                    }
                },
        };
}
