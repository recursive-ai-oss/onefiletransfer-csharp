using System.Runtime.CompilerServices;
using System.Linq;
using RecursiveAI.OneFileTransfer.Auditing;
using RecursiveAI.OneFileTransfer.Events;
using RecursiveAI.OneFileTransfer.Stores;

namespace RecursiveAI.OneFileTransfer.Sessions;

/// <summary>The space a user occupies.</summary>
/// <param name="UsedBytes">Bytes in the committed files under the user's root.</param>
/// <param name="QuotaBytes">The quota, or null when there is none.</param>
public readonly record struct SpaceUsage(long UsedBytes, long? QuotaBytes);

/// <summary>
/// One authenticated user's view of their storage, and the only way a protocol front end reaches it. Paths are relative to the
/// user's root. Every operation checks the user's permissions and quota, and reports failures as
/// <see cref="FileTransferException"/> types. Operations may run concurrently. Disposing discards unfinished uploads.
/// </summary>
public sealed partial class TransferSession : IAsyncDisposable
{
    private readonly Lock _lock = new();
    private readonly HashSet<IAsyncDisposable> _transfers = [];
    private bool _disposed;

    // Never disposed: the token may be asked for at any time, and there is no timer to release.
    private readonly CancellationTokenSource _ending = new();
    private bool _ended;
    private int _publishing;
    private TaskCompletionSource? _published;
    private CancellationTokenRegistration _drop;

    internal TransferSession(TransferHost host, User user, TransferConnection connection)
    {
        Host = host;
        User = user;
        Connection = connection;
        Ledger = host.LedgerFor(user);
    }

    /// <summary>The user.</summary>
    public User User { get; }

    /// <summary>The connection.</summary>
    public TransferConnection Connection { get; }

    /// <summary>
    /// Cancelled when <see cref="TransferHost.EndSessionsAsync"/> ends this session. From then on every operation on it
    /// throws <see cref="PermissionDeniedException"/> and nothing more is published; a front end should drop the peer's
    /// connection, as the protocol servers of this library do, and still dispose the session.
    /// </summary>
    public CancellationToken Ended => _ending.Token;

    /// <summary>True when <see cref="ResumeUploadAsync"/> and <see cref="FileUpload.SuspendAsync"/> can work.</summary>
    public bool SupportsResume => User.Store is IResumableFileStore;

    internal TransferHost Host { get; }

    internal UsageLedger Ledger { get; }

    private IFileStore Store => User.Store;

    /// <summary>
    /// Resolves what the peer sent against its working directory, auditing a refused path. See <see cref="VirtualPath.Resolve"/>.
    /// </summary>
    /// <exception cref="PermissionDeniedException">The path is not allowed.</exception>
    public VirtualPath Resolve(VirtualPath currentDirectory, string path)
    {
        ArgumentNullException.ThrowIfNull(path);
        try
        {
            return currentDirectory.Resolve(path);
        }
        catch (PermissionDeniedException e)
        {
            Host.Audit(Connection, AuditAction.ResolvePath, AuditOutcome.Denied, User.Name, path, detail: e.Message);
            throw;
        }
    }

    /// <summary>
    /// Parses a literal relative name from the peer, such as an object key or a received file name, auditing a refused one. See
    /// <see cref="VirtualPath.ParseRelative"/>.
    /// </summary>
    /// <exception cref="PermissionDeniedException">The name is not allowed.</exception>
    public VirtualPath ResolveName(string name)
    {
        ArgumentNullException.ThrowIfNull(name);
        try
        {
            return VirtualPath.ParseRelative(name);
        }
        catch (PermissionDeniedException e)
        {
            Host.Audit(Connection, AuditAction.ResolvePath, AuditOutcome.Denied, User.Name, name, detail: e.Message);
            throw;
        }
    }

    /// <summary>
    /// Records a path a protocol front end refuses by its own rules, such as one with an encoded separator, and returns the
    /// exception to throw.
    /// </summary>
    public PermissionDeniedException RefusePath(string path, string reason)
    {
        ArgumentNullException.ThrowIfNull(path);
        ArgumentNullException.ThrowIfNull(reason);
        Host.Audit(Connection, AuditAction.ResolvePath, AuditOutcome.Denied, User.Name, path, detail: reason);
        return new PermissionDeniedException("The path is not allowed.");
    }

    /// <summary>
    /// Requires permissions before a front end does anything on their behalf, for protocol operations that are not one call
    /// here (such as taking a lock).
    /// </summary>
    /// <exception cref="PermissionDeniedException">The user lacks one of them; the refusal is audited.</exception>
    public void Demand(Permissions required, VirtualPath path, AuditAction action = AuditAction.Access) => Demand(required, action, path);

    /// <summary>The entry at a path, or null. Needs <see cref="Permissions.Read"/> or <see cref="Permissions.List"/>.</summary>
    public async ValueTask<FileEntry?> StatAsync(VirtualPath path, CancellationToken cancellationToken = default)
    {
        DemandAny(Permissions.Read | Permissions.List, AuditAction.Access, path);
        return await FindAsync(path, AuditAction.Access, path, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Whether a directory exists, for changing the working directory. Any permission at all is enough, so that a user who may
    /// only upload can still enter the directory to upload into.
    /// </summary>
    public async ValueTask<bool> DirectoryExistsAsync(VirtualPath path, CancellationToken cancellationToken = default)
    {
        DemandAny(Permissions.All, AuditAction.Access, path);
        return (await FindAsync(path, AuditAction.Access, path, cancellationToken).ConfigureAwait(false))?.IsDirectory == true;
    }

    /// <summary>
    /// One page of a directory, at most <see cref="Limits.TransferLimits.MaxListPageSize"/> entries. Needs
    /// <see cref="Permissions.List"/>.
    /// </summary>
    /// <exception cref="PathNotFoundException">There is no such directory.</exception>
    public async ValueTask<ListPage> ListAsync(VirtualPath directory, ListRequest? request = null, CancellationToken cancellationToken = default)
    {
        Demand(Permissions.List, AuditAction.Access, directory);
        request ??= new ListRequest();
        request = request with { PageSize = Math.Clamp(request.PageSize, 1, Host.Limits.MaxListPageSize) };
        return await ListCoreAsync(directory, request, AuditAction.Access, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>A whole directory, page by page. Needs <see cref="Permissions.List"/>.</summary>
    /// <exception cref="LimitExceededException">There are more than <see cref="Limits.TransferLimits.MaxListEntries"/> entries.</exception>
    public async IAsyncEnumerable<FileEntry> EnumerateAsync(VirtualPath directory, bool recursive = false, [EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        Demand(Permissions.List, AuditAction.Access, directory);
        await foreach (FileEntry entry in WalkAsync(directory, recursive, AuditAction.Access, cancellationToken).ConfigureAwait(false))
        {
            yield return entry;
        }
    }

    /// <summary>Starts a download. Needs <see cref="Permissions.Read"/>.</summary>
    /// <exception cref="PathNotFoundException">There is no such file.</exception>
    public async ValueTask<FileDownload> OpenDownloadAsync(VirtualPath path, CancellationToken cancellationToken = default)
    {
        Demand(Permissions.Read, AuditAction.Download, path);
        FileEntry? entry = await FindAsync(path, AuditAction.Download, path, cancellationToken).ConfigureAwait(false);
        if (entry is null || entry.IsDirectory)
        {
            throw new PathNotFoundException("No such file.");
        }

        var download = new FileDownload(this, entry);
        await TrackAsync(download).ConfigureAwait(false);
        Audit(AuditAction.Download, AuditOutcome.Started, path);
        return download;
    }

    /// <summary>Starts an upload. Needs <see cref="Permissions.Write"/>.</summary>
    /// <exception cref="PathNotFoundException">The parent directory does not exist.</exception>
    /// <exception cref="PathConflictException">A directory has that name, or a file does and overwriting was not asked for.</exception>
    public async ValueTask<FileUpload> OpenUploadAsync(VirtualPath path, UploadOptions? options = null, CancellationToken cancellationToken = default)
    {
        options ??= new UploadOptions();
        Demand(Permissions.Write, AuditAction.Upload, path);
        FileEntry? existing = await CheckDestinationAsync(path, options, cancellationToken).ConfigureAwait(false);
        long keep = options.Append ? existing?.Length ?? 0 : options.RestartAt ?? 0;
        if (keep < 0 || keep > (existing?.Length ?? 0))
        {
            throw new TransferProtocolException("The restart position is beyond the end of the file.");
        }

        if (User.QuotaBytes is not null)
        {
            await CountUsageAsync(cancellationToken).ConfigureAwait(false);
        }

        VirtualPath storePath = StorePath(path);
        if (options.ExpectedLength is { } declared)
        {
            // Refused before the store is asked for anything, and before a kept upload is discarded to make way.
            long kept;
            lock (Ledger.SyncRoot)
            {
                kept = Ledger.Suspended.GetValueOrDefault((storePath, User.Name));
            }

            RefuseDeclared(path, declared, Host.Limits.MaxFileBytes, (existing?.Length ?? 0) + kept);
        }

        using (BeginPublishing())
        {
            await DiscardSuspendedAsync(storePath, cancellationToken).ConfigureAwait(false);
        }

        IFileUpload inner = await StoreCallAsync(
            () => Store.BeginWriteAsync(storePath, WriteOptions(Permitted(options, existing)), cancellationToken),
            AuditAction.Upload,
            path).ConfigureAwait(false);
        var upload = new FileUpload(this, inner, path, existing?.Length ?? 0, 0) 
        {
            ExpectedLength = options.ExpectedLength,
            Replaces = existing is not null,
            Appends = options.Append || keep > 0,
            Exclusive = !options.Overwrite,
            ReplacesEmpty = options.ReplaceEmpty,
        };
        await TrackAsync(upload).ConfigureAwait(false);
        Begun(upload);
        Audit(AuditAction.Upload, AuditOutcome.Started, path);
        if (keep > 0)
        {
            try
            {
                await CopyKeptAsync(storePath, keep, upload, cancellationToken).ConfigureAwait(false);
            }
            catch
            {
                await upload.DisposeAsync().ConfigureAwait(false);
                throw;
            }
        }

        return upload;
    }

    /// <summary>
    /// False when an interrupted upload over a file can be gone while the file stays: the storage target loses suspended
    /// uploads (<see cref="IResumableFileStore.KeepsSuspendedUploads"/>) or cannot keep any. A position a peer asks to carry
    /// on from may then belong to the lost upload and not to the file.
    /// </summary>
    public bool KeepsSuspendedUploads => Store is IResumableFileStore { KeepsSuspendedUploads: true };

    // An upload that starts is the user's latest word on the file: an older one still open may finish, but is no longer kept
    // if it is cut, where it would stand in front of the newer one.
    private void Begun(FileUpload upload)
    {
        VirtualPath storePath = StorePath(upload.Path);
        lock (Ledger.SyncRoot)
        {
            foreach (FileUpload other in Ledger.Live)
            {
                if (other.Session.User.Name == User.Name && other.Session.StorePath(other.Path) == storePath)
                {
                    other.Superseded = true;
                }
            }

            Ledger.Live.Add(upload);
        }
    }

    // Whether this user has an upload of the path open, on any connection to this host.
    internal bool IsBeingUploaded(VirtualPath path, FileUpload? except = null)
    {
        VirtualPath storePath = StorePath(path);
        lock (Ledger.SyncRoot)
        {
            foreach (FileUpload other in Ledger.Live)
            {
                if (other != except && other.Session.User.Name == User.Name && other.Session.StorePath(other.Path) == storePath)
                {
                    return true;
                }
            }

            return false;
        }
    }

    /// <summary>
    /// Whether a peer may add to the file at a path (append to it, or write from a position inside it) without risking that
    /// the data is the rest of a cut upload and gets joined to an older file. False while this user has an upload of the path
    /// open or suspended: one that was cut may not have been noticed yet. Otherwise true when there is no file there or it is
    /// empty, and false if the storage target can lose suspended uploads (<see cref="KeepsSuspendedUploads"/>), or says it has
    /// lost one over this file (<see cref="IResumableFileStore.HasLostUploadAsync"/>). Needs
    /// <see cref="Permissions.Write"/>.
    /// </summary>
    public async ValueTask<bool> CanAddToFileAsync(VirtualPath path, CancellationToken cancellationToken = default)
    {
        Demand(Permissions.Write, AuditAction.Upload, path);

        // In this order: an upload leaves the open ones only after it is recorded as suspended or lost.
        if (IsBeingUploaded(path) || await GetResumeLengthAsync(path, cancellationToken).ConfigureAwait(false) is not null)
        {
            return false;
        }

        FileEntry? file = await FindAsync(path, AuditAction.Upload, path, cancellationToken).ConfigureAwait(false);
        if (file is not { IsDirectory: false, Length: > 0 })
        {
            return true;
        }

        return Store is IResumableFileStore { KeepsSuspendedUploads: true } store
            && !await StoreCallAsync(() => store.HasLostUploadAsync(StorePath(path), cancellationToken), AuditAction.Upload, path).ConfigureAwait(false);
    }

    /// <summary>The length of this user's suspended upload for a path, or null. Needs <see cref="Permissions.Write"/>.</summary>
    public async ValueTask<long?> GetResumeLengthAsync(VirtualPath path, CancellationToken cancellationToken = default)
    {
        Demand(Permissions.Write, AuditAction.Upload, path);
        return Store is IResumableFileStore store
            ? await StoreCallAsync(() => store.GetSuspendedLengthAsync(StorePath(path), User.Name, cancellationToken), AuditAction.Upload, path).ConfigureAwait(false)
            : null;
    }

    /// <summary>
    /// This user's kept uploads of files directly in a directory, by name, with the bytes each holds: what a listing shows a client that
    /// decides from it where to resume. Only uploads kept since this host started are known; <see cref="GetResumeLengthAsync"/>
    /// also finds older ones that the storage target kept. Needs <see cref="Permissions.Write"/>.
    /// </summary>
    public async ValueTask<IReadOnlyDictionary<string, long>> GetPendingResumesAsync(VirtualPath directory, CancellationToken cancellationToken = default)
    {
        Demand(Permissions.Write, AuditAction.Upload, directory);
        var lengths = new Dictionary<string, long>(StringComparer.Ordinal);
        if (Store is not IResumableFileStore store)
        {
            return lengths;
        }

        VirtualPath parent = StorePath(directory);
        VirtualPath[] kept;
        lock (Ledger.SyncRoot)
        {
            kept = System.Linq.Enumerable.ToArray(System.Linq.Enumerable.Select(
                System.Linq.Enumerable.Where(Ledger.Suspended.Keys, key => key.UserName == User.Name && key.StorePath.Parent == parent),
                key => key.StorePath));
        }

        foreach (VirtualPath path in kept)
        {
            if (await StoreCallAsync(() => store.GetSuspendedLengthAsync(path, User.Name, cancellationToken), AuditAction.Upload, directory).ConfigureAwait(false) is { } length)
            {
                lengths.Add(path.Name, length);
            }
        }

        return lengths;
    }

    /// <summary>
    /// Drops this user's kept upload of a path, leaving any committed file as it is; false when there is none. Needs
    /// <see cref="Permissions.Delete"/>.
    /// </summary>
    public async ValueTask<bool> DiscardResumableUploadAsync(VirtualPath path, CancellationToken cancellationToken = default)
    {
        Demand(Permissions.Delete, AuditAction.Delete, path);
        if (Store is not IResumableFileStore store
            || await StoreCallAsync(() => store.GetSuspendedLengthAsync(StorePath(path), User.Name, cancellationToken), AuditAction.Delete, path).ConfigureAwait(false) is null)
        {
            return false;
        }

        using Publication publication = BeginPublishing();
        await DiscardSuspendedAsync(StorePath(path), cancellationToken).ConfigureAwait(false);
        return true;
    }

    /// <summary>
    /// Continues this user's suspended upload, or returns null. Carry on from <see cref="FileUpload.Length"/>. Needs
    /// <see cref="Permissions.Write"/>.
    /// </summary>
    /// <param name="path">The destination.</param>
    /// <param name="expectedLength">As <see cref="UploadOptions.ExpectedLength"/>, counting only the bytes still to come.</param>
    /// <param name="cancellationToken">Cancels the operation.</param>
    public async ValueTask<FileUpload?> ResumeUploadAsync(VirtualPath path, long? expectedLength = null, CancellationToken cancellationToken = default)
    {
        Demand(Permissions.Write, AuditAction.Upload, path);
        if (Store is not IResumableFileStore store)
        {
            return null;
        }

        FileEntry? existing = await FindAsync(path, AuditAction.Upload, path, cancellationToken).ConfigureAwait(false);

        // Carrying on an upload of a new file replaces nothing; finishing one over a file does.
        if (existing is { IsDirectory: false } && !CanOverwrite)
        {
            Deny(AuditAction.Upload, path);
        }

        if (User.QuotaBytes is not null)
        {
            await CountUsageAsync(cancellationToken).ConfigureAwait(false);
        }

        VirtualPath storePath = StorePath(path);
        IResumableUpload? inner = await StoreCallAsync(() => store.ResumeWriteAsync(storePath, User.Name, cancellationToken), AuditAction.Upload, path).ConfigureAwait(false);
        if (inner is null)
        {
            return null;
        }

        long charge = 0;
        lock (Ledger.SyncRoot)
        {
            if (Ledger.Suspended.Remove((storePath, User.Name), out long kept))
            {
                charge = kept;
            }
        }

        var upload = new FileUpload(this, inner, path, existing?.Length ?? 0, charge)
        {
            ExpectedLength = expectedLength,
            Replaces = existing is { IsDirectory: false },
        };
        await TrackAsync(upload).ConfigureAwait(false);
        Begun(upload);
        Audit(AuditAction.Upload, AuditOutcome.Started, path, detail: "resumed");
        return upload;
    }

    /// <summary>Creates a directory. Needs <see cref="Permissions.CreateDirectory"/>.</summary>
    /// <exception cref="PathNotFoundException">The parent does not exist.</exception>
    /// <exception cref="PathConflictException">Something is already there.</exception>
    public async ValueTask CreateDirectoryAsync(VirtualPath path, CancellationToken cancellationToken = default)
    {
        Demand(Permissions.CreateDirectory, AuditAction.CreateDirectory, path);
        if (path.IsRoot)
        {
            throw new PathConflictException("The directory exists.");
        }

        await RequireDirectoryAsync(path.Parent, AuditAction.CreateDirectory, cancellationToken).ConfigureAwait(false);
        await StoreChangeAsync(() => Store.CreateDirectoryAsync(StorePath(path), Connection.Forced), AuditAction.CreateDirectory, path, cancellationToken).ConfigureAwait(false);
        Audit(AuditAction.CreateDirectory, AuditOutcome.Succeeded, path);
    }

    /// <summary>Deletes a file. Needs <see cref="Permissions.Delete"/>.</summary>
    /// <exception cref="PathNotFoundException">There is no such file.</exception>
    public async ValueTask DeleteFileAsync(VirtualPath path, CancellationToken cancellationToken = default)
    {
        Demand(Permissions.Delete, AuditAction.Delete, path);
        await ChangeAsync(
            async () =>
            {
                FileEntry? entry = await FindAsync(path, AuditAction.Delete, path, cancellationToken).ConfigureAwait(false);
                if (entry is null || entry.IsDirectory)
                {
                    throw new PathNotFoundException("No such file.");
                }

                // What is kept of an upload over the file goes with it, as part of the same change.
                using Publication publication = BeginPublishing();
                await StoreChangeAsync(() => Store.DeleteFileAsync(StorePath(path), Connection.Forced), AuditAction.Delete, path, cancellationToken).ConfigureAwait(false);
                await DiscardSuspendedAsync(StorePath(path), CancellationToken.None).ConfigureAwait(false);
                return -entry.Length;
            },
            cancellationToken).ConfigureAwait(false);
        await DeletedAsync(path, isDirectory: false).ConfigureAwait(false);
    }

    /// <summary>Deletes a directory, empty unless <paramref name="recursive"/>. Needs <see cref="Permissions.Delete"/>.</summary>
    /// <exception cref="PathNotFoundException">There is no such directory.</exception>
    /// <exception cref="PathConflictException">It is not empty, or is the root.</exception>
    /// <exception cref="LimitExceededException">It holds too much to delete in one call; nothing was deleted.</exception>
    public async ValueTask DeleteDirectoryAsync(VirtualPath path, bool recursive = false, CancellationToken cancellationToken = default)
    {
        Demand(Permissions.Delete, AuditAction.Delete, path);
        if (path.IsRoot)
        {
            throw new PathConflictException("The root cannot be deleted.");
        }

        await RequireDirectoryAsync(path, AuditAction.Delete, cancellationToken).ConfigureAwait(false);
        await ChangeAsync(
            async () =>
            {
                if (!recursive)
                {
                    await StoreChangeAsync(() => Store.DeleteDirectoryAsync(StorePath(path), Connection.Forced), AuditAction.Delete, path, cancellationToken).ConfigureAwait(false);
                    return 0;
                }

                // Listed in full first, so the limit is met before anything is destroyed.
                List<FileEntry> entries = await CollectAsync(path, AuditAction.Delete, cancellationToken).ConfigureAwait(false);
                long freed = 0;
                foreach (FileEntry entry in entries)
                {
                    if (!entry.IsDirectory)
                    {
                        await StoreChangeAsync(() => Store.DeleteFileAsync(StorePath(entry.Path), Connection.Forced), AuditAction.Delete, entry.Path, cancellationToken).ConfigureAwait(false);
                        freed += entry.Length;
                    }
                }

                // Every directory inside, those that only the names of files imply included: a store that keeps directories of
                // its own holds them until each is removed.
                HashSet<VirtualPath> directories = [];
                foreach (FileEntry entry in entries)
                {
                    for (VirtualPath inside = entry.IsDirectory ? entry.Path : entry.Path.Parent;
                        inside != path && inside.IsWithin(path) && directories.Add(inside);
                        inside = inside.Parent)
                    {
                    }
                }

                // A directory's path is shorter than those of the directories in it.
                foreach (VirtualPath inside in directories.OrderByDescending(static d => d.Value.Length))
                {
                    await DeleteIfPresentAsync(inside, cancellationToken).ConfigureAwait(false);
                }

                await DeleteIfPresentAsync(path, cancellationToken).ConfigureAwait(false);
                return -freed;
            },
            cancellationToken).ConfigureAwait(false);
        await DeletedAsync(path, isDirectory: true).ConfigureAwait(false);
    }

    /// <summary>
    /// Renames or moves a file or directory within the user's root. Needs <see cref="Permissions.Write"/> and
    /// <see cref="Permissions.Delete"/>. A directory is never merged into or replaced. Renaming a file from a temporary name
    /// (<see cref="TransferHostSettings.TemporaryUploadSuffixes"/>) to another runs the pre-commit hook first and raises the
    /// upload event in place of the rename event.
    /// </summary>
    /// <exception cref="UploadRejectedException">The pre-commit hook refused a file leaving its temporary name.</exception>
    /// <exception cref="PathNotFoundException">There is no source, or no parent for the destination.</exception>
    /// <exception cref="PathConflictException">The destination cannot be replaced, or lies inside the source.</exception>
    public ValueTask RenameAsync(VirtualPath source, VirtualPath destination, bool overwrite = false, CancellationToken cancellationToken = default) =>
        RenameAsync(source, destination, overwrite, checkedBefore: null, cancellationToken);

    // checkedBefore: what CheckBeforeReplacingAsync returned, so that the hook is not asked twice.
    internal async ValueTask RenameAsync(
        VirtualPath source,
        VirtualPath destination,
        bool overwrite,
        FileEntry? checkedBefore,
        CancellationToken cancellationToken)
    {
        Demand(Permissions.Write | Permissions.Delete, AuditAction.Rename, source);
        bool isDirectory = false;
        bool moved = false;

        // Outside the change below, so that a slow hook holds up nobody else.
        FileEntry? checkedFile = checkedBefore;
        if (checkedFile is null && Publishes(source, destination))
        {
            (FileEntry from, _) = await CheckPairAsync(source, destination, overwrite, AuditAction.Rename, cancellationToken).ConfigureAwait(false);
            checkedFile = await CheckPublishAsync(from, destination, cancellationToken).ConfigureAwait(false);
        }

        FileEntry? published = null;
        await ChangeAsync(
            async () =>
            {
                (FileEntry from, FileEntry? to) = await CheckPairAsync(source, destination, overwrite, AuditAction.Rename, cancellationToken).ConfigureAwait(false);
                if (source == destination)
                {
                    return 0;
                }

                isDirectory = from.IsDirectory;
                if (!isDirectory && Publishes(source, destination))
                {
                    // Another connection may have written the name again while the hook was reading.
                    if (checkedFile is null || !IsSameContent(checkedFile, from))
                    {
                        throw new PathConflictException("The file changed while it was being checked.");
                    }

                    published = @from with { Path = destination };
                }

                using Publication publication = BeginPublishing();
                await AwaitChangeAsync(
                    () => Store.MoveAsync(StorePath(source), StorePath(destination), overwrite && CanOverwrite, cancellationToken),
                    AuditAction.Rename,
                    source).ConfigureAwait(false);
                moved = true;
                await DiscardSuspendedAsync(StorePath(destination), CancellationToken.None).ConfigureAwait(false);
                return -(to?.Length ?? 0);
            },
            cancellationToken).ConfigureAwait(false);
        if (!moved)
        {
            return;
        }

        Audit(AuditAction.Rename, AuditOutcome.Succeeded, source, destination);
        if (published is not null)
        {
            // The application never heard of the temporary file, so for it this is the upload, not a rename.
            await NotifyUploadAsync(published).ConfigureAwait(false);
            return;
        }

        await Host.NotifyAsync(Host.Events.OnRename, new RenameEvent(User, Connection, source, destination, isDirectory)).ConfigureAwait(false);
    }

    // For a protocol that removes what is at the destination before copying there: fails now for what CopyAsync would fail
    // for afterwards, a tree too large to copy or a quota the copy would pass.
    internal async ValueTask CheckCopyOverAsync(FileEntry from, FileEntry to, CancellationToken cancellationToken)
    {
        long growth = await SizeOfAsync(from, cancellationToken).ConfigureAwait(false) - await SizeOfAsync(to, cancellationToken).ConfigureAwait(false);
        if (User.QuotaBytes is { } quota && growth > 0)
        {
            await CountUsageAsync(cancellationToken).ConfigureAwait(false);
            if (growth > quota - Ledger.Used)
            {
                Audit(AuditAction.Copy, AuditOutcome.Denied, from.Path, to.Path, "quota exceeded");
                throw new QuotaExceededException();
            }
        }
    }

    private async ValueTask<long> SizeOfAsync(FileEntry entry, CancellationToken cancellationToken)
    {
        if (!entry.IsDirectory)
        {
            return entry.Length;
        }

        long size = 0;
        foreach (FileEntry inside in await CollectAsync(entry.Path, AuditAction.Copy, cancellationToken).ConfigureAwait(false))
        {
            size += inside.Length;
        }

        return size;
    }

    /// <summary>
    /// Copies a file, or a directory with its contents, within the user's root. Needs <see cref="Permissions.Read"/> and
    /// <see cref="Permissions.Write"/>, and <see cref="Permissions.CreateDirectory"/> for a directory. No upload event is raised.
    /// </summary>
    /// <exception cref="PathConflictException">The destination cannot be replaced, or lies inside the source.</exception>
    public async ValueTask CopyAsync(VirtualPath source, VirtualPath destination, bool overwrite = false, CancellationToken cancellationToken = default)
    {
        Demand(Permissions.Read | Permissions.Write, AuditAction.Copy, source);
        await ChangeAsync(
            async () =>
            {
                (FileEntry from, FileEntry? to) = await CheckPairAsync(source, destination, overwrite, AuditAction.Copy, cancellationToken).ConfigureAwait(false);
                if (source == destination)
                {
                    throw new PathConflictException("The source and destination are the same.");
                }

                List<FileEntry> entries = [from];
                if (from.IsDirectory)
                {
                    Demand(Permissions.CreateDirectory, AuditAction.Copy, destination);
                    entries = await CollectAsync(source, AuditAction.Copy, cancellationToken).ConfigureAwait(false);
                }

                long growth = -(to?.Length ?? 0);
                foreach (FileEntry entry in entries)
                {
                    growth += entry.Length;
                }

                if (User.QuotaBytes is { } quota && growth > 0 && growth > quota - Ledger.Used)
                {
                    Audit(AuditAction.Copy, AuditOutcome.Denied, source, destination, "quota exceeded");
                    throw new QuotaExceededException();
                }

                if (from.IsDirectory)
                {
                    await StoreChangeAsync(() => Store.CreateDirectoryAsync(StorePath(destination), Connection.Forced), AuditAction.Copy, destination, cancellationToken).ConfigureAwait(false);
                }

                foreach (FileEntry entry in entries)
                {
                    VirtualPath target = destination.Combine(entry.Path.RelativeTo(source));
                    if (!entry.IsDirectory)
                    {
                        using Publication publication = BeginPublishing();
                        await AwaitChangeAsync(
                            () => Store.CopyFileAsync(StorePath(entry.Path), StorePath(target), overwrite && CanOverwrite, cancellationToken),
                            AuditAction.Copy,
                            entry.Path).ConfigureAwait(false);
                    }
                    else if (!(await FindAsync(target, AuditAction.Copy, target, cancellationToken).ConfigureAwait(false) is { IsDirectory: true }))
                    {
                        await StoreChangeAsync(() => Store.CreateDirectoryAsync(StorePath(target), Connection.Forced), AuditAction.Copy, target, cancellationToken).ConfigureAwait(false);
                    }
                }

                return growth;
            },
            cancellationToken).ConfigureAwait(false);
        Audit(AuditAction.Copy, AuditOutcome.Succeeded, source, destination);
    }

    /// <summary>
    /// Copies one file as a key-based protocol does: missing parent directories of the destination are created. Needs
    /// <see cref="Permissions.Read"/> and <see cref="Permissions.Write"/>. No upload event is raised and the pre-commit hook is
    /// not asked, since no new content arrives.
    /// </summary>
    /// <param name="source">The file to copy.</param>
    /// <param name="destination">Where to put it. It may equal the source only when properties are replaced.</param>
    /// <param name="overwrite">Replace an existing file.</param>
    /// <param name="replaceProperties">
    /// When not null, the copy gets this content type and metadata instead of the source's, and is written by reading the source.
    /// Nothing else in it is used.
    /// </param>
    /// <param name="cancellationToken">Cancels the operation.</param>
    /// <exception cref="PathNotFoundException">There is no such source file.</exception>
    /// <exception cref="PathConflictException">The destination cannot be replaced.</exception>
    public async ValueTask<FileEntry> CopyFileAsync(
        VirtualPath source,
        VirtualPath destination,
        bool overwrite,
        UploadOptions? replaceProperties = null,
        CancellationToken cancellationToken = default)
    {
        Demand(Permissions.Read | Permissions.Write, AuditAction.Copy, source);
        FileEntry? result = null;
        await ChangeAsync(
            async () =>
            {
                FileEntry? from = await FindAsync(source, AuditAction.Copy, source, cancellationToken).ConfigureAwait(false);
                if (from is null || from.IsDirectory)
                {
                    throw new PathNotFoundException("No such file.");
                }

                if (destination.IsRoot || (source == destination && replaceProperties is null))
                {
                    throw new PathConflictException("The file cannot be copied there.");
                }

                FileEntry? to = await FindAsync(destination, AuditAction.Copy, destination, cancellationToken).ConfigureAwait(false);
                if (to is not null && (to.IsDirectory || !overwrite))
                {
                    throw new PathConflictException("The destination exists.");
                }

                if (to is not null && !CanOverwrite)
                {
                    Deny(AuditAction.Copy, destination);
                }

                long growth = from.Length - (to?.Length ?? 0);
                if (User.QuotaBytes is { } quota && growth > 0 && growth > quota - Ledger.Used)
                {
                    Audit(AuditAction.Copy, AuditOutcome.Denied, source, destination, "quota exceeded");
                    throw new QuotaExceededException();
                }

                if (replaceProperties is null)
                {
                    using Publication publication = BeginPublishing();
                    await AwaitChangeAsync(
                        () => Store.CopyFileAsync(StorePath(source), StorePath(destination), overwrite && CanOverwrite, cancellationToken),
                        AuditAction.Copy,
                        source).ConfigureAwait(false);
                }
                else
                {
                    await RewriteAsync(from, destination, overwrite && CanOverwrite, replaceProperties, cancellationToken).ConfigureAwait(false);
                }

                result = await FindAsync(destination, AuditAction.Copy, destination, cancellationToken).ConfigureAwait(false)
                    ?? throw new RemoteStorageException("The copy is not there.");
                return growth;
            },
            cancellationToken).ConfigureAwait(false);
        Audit(AuditAction.Copy, AuditOutcome.Succeeded, source, destination);
        return result!;
    }

    /// <summary>Whether the user's storage target can set modification times at all.</summary>
    public bool CanSetLastModified => Store.CanSetLastModified;

    /// <summary>Sets a file's modification time. Needs <see cref="Permissions.Write"/>.</summary>
    /// <exception cref="OperationNotSupportedException">The storage target cannot set times.</exception>
    public async ValueTask SetLastModifiedAsync(VirtualPath path, DateTimeOffset lastModified, CancellationToken cancellationToken = default)
    {
        Demand(Permissions.Write, AuditAction.Access, path);
        await StoreChangeAsync(() => Store.SetLastModifiedAsync(StorePath(path), lastModified, Connection.Forced), AuditAction.Access, path, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>The space used and the quota. Any permission is enough. Counting may list every file.</summary>
    public async ValueTask<SpaceUsage> GetSpaceAsync(CancellationToken cancellationToken = default)
    {
        DemandAny(Permissions.All, AuditAction.Access, VirtualPath.Root);
        await CountUsageAsync(cancellationToken).ConfigureAwait(false);
        return new SpaceUsage(Ledger.Used, User.QuotaBytes);
    }

    /// <inheritdoc/>
    public async ValueTask DisposeAsync()
    {
        IAsyncDisposable[] open;
        lock (_lock)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            open = [.. _transfers];
        }

        // Waits for a drop that is running, so that none comes after whatever it would drop has moved on to other work.
        await _drop.DisposeAsync().ConfigureAwait(false);

        foreach (IAsyncDisposable transfer in open)
        {
            await transfer.DisposeAsync().ConfigureAwait(false);
        }

        Host.CloseSession(this);
    }

    internal void CutOffWhenEnded()
    {
        if (Connection.Drop is { } drop)
        {
            _drop = Ended.Register(drop);
        }
    }

    // Completes when the session stores nothing any more.
    internal Task EndAsync()
    {
        Task published = Task.CompletedTask;
        lock (_lock)
        {
            _ended = true;
            if (_publishing > 0)
            {
                _published ??= new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                published = _published.Task;
            }
        }

        return Task.WhenAll(CancelAsync(), published);

        async Task CancelAsync()
        {
            try
            {
                await _ending.CancelAsync().ConfigureAwait(false);
            }
            catch (AggregateException e)
            {
                Host.ReportHandlerError(e);
            }
        }
    }

    internal bool IsEnded => Volatile.Read(ref _ended);

    internal void ThrowIfEnded()
    {
        if (IsEnded)
        {
            throw Ending();
        }
    }

    private static PermissionDeniedException Ending() => new("The session has been ended.");

    // A short change to what the user has. A client going away does not cancel it once started: whether it happened must be
    // known. Only forcing the server down does, through Connection.Forced.
    private async ValueTask StoreChangeAsync(Func<ValueTask> call, AuditAction action, VirtualPath path, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        using Publication publication = BeginPublishing();
        await AwaitChangeAsync(call, action, path).ConfigureAwait(false);
    }

    // Waits for a change the store is making, but not past the server being forced down: a store that ignores its token must
    // not keep the server, or the user's quota lock, forever. The call still counts as being published until it really ends,
    // so ending the user's sessions waits for it.
    private async ValueTask<T> AwaitChangeAsync<T>(Func<ValueTask<T>> call, AuditAction action, VirtualPath path)
    {
        Task<T> running = StoreCallAsync(call, action, path).AsTask();
        CancellationToken forced = Connection.Forced;
        if (running.IsCompleted || !forced.CanBeCanceled)
        {
            return await running.ConfigureAwait(false);
        }

        lock (_lock)
        {
            _publishing++;
        }

        _ = running.ContinueWith(
            static (finished, state) =>
            {
                _ = finished.Exception;
                new Publication((TransferSession)state!).Dispose();
            },
            this,
            CancellationToken.None,
            TaskContinuationOptions.ExecuteSynchronously,
            TaskScheduler.Default);
        try
        {
            return await running.WaitAsync(forced).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!running.IsCompleted)
        {
            Audit(action, AuditOutcome.Failed, path, "the storage target had not answered when the server was forced to stop");
            throw new StoreAbandonedException(running);
        }
    }

    private async ValueTask AwaitChangeAsync(Func<ValueTask> call, AuditAction action, VirtualPath path) =>
        await AwaitChangeAsync(
            async () =>
            {
                await call().ConfigureAwait(false);
                return true;
            },
            action,
            path).ConfigureAwait(false);

    // For an object the store may still be using: it is disposed once the call has ended.
    private static async Task DisposeAfterAsync(Task running, IAsyncDisposable used)
    {
        await running.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        await used.DisposeAsync().ConfigureAwait(false);
    }

    // Held around every call that changes what a user has: ending the session refuses new ones and waits for these.
    private Publication BeginPublishing()
    {
        lock (_lock)
        {
            if (_ended)
            {
                throw Ending();
            }

            _publishing++;
        }

        return new Publication(this);
    }

    private readonly struct Publication(TransferSession session) : IDisposable
    {
        public void Dispose()
        {
            lock (session._lock)
            {
                if (--session._publishing == 0)
                {
                    session._published?.TrySetResult();
                }
            }
        }
    }

    internal VirtualPath StorePath(VirtualPath path) => User.Root.Combine(path);

    internal void Audit(AuditAction action, AuditOutcome outcome, VirtualPath path, VirtualPath? target = null, string? detail = null, long bytes = 0) =>
        Host.Audit(Connection, action, outcome, User.Name, path.Value, target?.Value, bytes, detail);

    internal void Audit(AuditAction action, AuditOutcome outcome, VirtualPath path, string? detail) =>
        Audit(action, outcome, path, null, detail);

    internal void Untrack(IAsyncDisposable transfer)
    {
        lock (_lock)
        {
            _transfers.Remove(transfer);
        }
    }

    // An interrupted upload that will not be kept although it could be resumed.
    internal async ValueTask RecordLostUploadAsync(VirtualPath path, CancellationToken cancellationToken)
    {
        if (Store is IResumableFileStore store)
        {
            await StoreAsync(() => store.RecordLostUploadAsync(StorePath(path), cancellationToken), AuditAction.Upload, path).ConfigureAwait(false);
        }
    }

    // A peer that says how much it is sending is refused before any of it is read, when it could never be stored. What the
    // upload replaces needs no new room; the rest is checked again as the bytes arrive.
    private void RefuseDeclared(VirtualPath path, long declared, long largest, long replaced)
    {
        if (declared > largest)
        {
            Audit(AuditAction.Upload, AuditOutcome.Denied, path, "file too large");
            throw new LimitExceededException("The file is too large.");
        }

        if (User.QuotaBytes is { } quota && declared > replaced && declared - replaced > quota - Ledger.Used - Ledger.Reserved)
        {
            Audit(AuditAction.Upload, AuditOutcome.Denied, path, "quota exceeded");
            throw new QuotaExceededException();
        }
    }

    internal void KeepSuspended(VirtualPath path, long charge)
    {
        lock (Ledger.SyncRoot)
        {
            if (Ledger.Suspended.Remove((StorePath(path), User.Name), out long previous))
            {
                Ledger.Release(previous);
            }

            Ledger.Suspended.Add((StorePath(path), User.Name), charge);
        }
    }

    // The one way into the store: anything it throws that is not already typed becomes a storage failure.
    internal async ValueTask<T> StoreCallAsync<T>(Func<ValueTask<T>> call, AuditAction action, VirtualPath path)
    {
        try
        {
            return await call().ConfigureAwait(false);
        }
        catch (PermissionDeniedException)
        {
            Audit(action, AuditOutcome.Denied, path, "refused by the storage target");
            throw;
        }
        catch (Exception e) when (e is not (FileTransferException or OperationCanceledException))
        {
            throw new RemoteStorageException(innerException: e);
        }
    }

    internal async ValueTask CheckCommitAsync(IFileUpload upload, VirtualPath path, CancellationToken cancellationToken)
    {
        var pending = new PreCommitEvent(User, Connection, FinalName(path) ?? path, upload.Length, upload.OpenStagedAsync);
        await RunPreCommitAsync(pending, cancellationToken).ConfigureAwait(false);
    }

    private async ValueTask RunPreCommitAsync(PreCommitEvent pending, CancellationToken cancellationToken)
    {
        if (Host.Events.PreCommit is { } hook)
        {
            bool accepted;
            try
            {
                accepted = await hook(pending, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception e) when (e is not UploadRejectedException
                && !(e is OperationCanceledException && cancellationToken.IsCancellationRequested))
            {
                Host.ReportHandlerError(e);

                // Fail closed: an upload the hook could not check is not stored.
                throw new UploadRejectedException("The upload could not be checked.", e);
            }

            if (!accepted)
            {
                throw new UploadRejectedException();
            }
        }
    }

    // isChecked: the caller has already had CheckCommitAsync pass for this upload.
    internal async ValueTask<FileEntry> CommitAsync(
        IFileUpload upload, VirtualPath path, CancellationToken cancellationToken, bool isChecked = false, bool exclusive = false, bool replacesEmpty = false)
    {
        if (!isChecked)
        {
            await CheckCommitAsync(upload, path, cancellationToken).ConfigureAwait(false);
        }

        FileEntry? committed = null;
        long length = upload.Length;
        await ChangeAsync(
            async () =>
            {
                long old = 0;

                // Again here: a file may have arrived since the upload began, and a store need not have been told to refuse.
                if (!CanOverwrite
                    && await FindAsync(path, AuditAction.Upload, path, cancellationToken).ConfigureAwait(false) is { IsDirectory: false } there
                    && !(replacesEmpty && there.Length == 0))
                {
                    if (exclusive)
                    {
                        throw new PathConflictException("The file already exists.");
                    }

                    Deny(AuditAction.Upload, path);
                }

                if (User.QuotaBytes is { } quota)
                {
                    // Authoritative: the reservations made while writing were only early warnings about concurrent changes.
                    old = await FindAsync(path, AuditAction.Upload, path, cancellationToken).ConfigureAwait(false) is { IsDirectory: false } current ? current.Length : 0;
                    if (length > old && length - old > quota - Ledger.Used)
                    {
                        throw new QuotaExceededException();
                    }
                }

                // Not cancellable: once started, whether it happened must be known.
                using Publication publication = BeginPublishing();
                committed = await AwaitChangeAsync(() => upload.CommitAsync(Connection.Forced), AuditAction.Upload, path).ConfigureAwait(false);
                return length - old;
            },
            cancellationToken).ConfigureAwait(false);
        return committed! with { Path = path };
    }

    // A file under a temporary name is not announced; the rename that gives it its name is.
    internal ValueTask NotifyUploadAsync(FileEntry entry) =>
        FinalName(entry.Path) is not null ? ValueTask.CompletedTask : Host.NotifyAsync(Host.Events.OnUpload, new UploadEvent(User, Connection, entry));

    // Runs a change to committed files. With a quota, changes are serialised and the usage figure follows them.
    private async ValueTask ChangeAsync(Func<ValueTask<long>> change, CancellationToken cancellationToken)
    {
        if (User.QuotaBytes is null)
        {
            await change().ConfigureAwait(false);
            return;
        }

        await Ledger.Gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            await CountUnderGateAsync(cancellationToken).ConfigureAwait(false);
            long delta = await change().ConfigureAwait(false);
            Ledger.Set(Ledger.Used + delta);
        }
        catch (Exception e) when (e is not (PathNotFoundException or PathConflictException or QuotaExceededException or LimitExceededException))
        {
            // It may have happened in part.
            Ledger.Invalidate();
            throw;
        }
        finally
        {
            Ledger.Gate.Release();
        }
    }

    private async ValueTask CountUsageAsync(CancellationToken cancellationToken)
    {
        await Ledger.Gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            await CountUnderGateAsync(cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            Ledger.Gate.Release();
        }
    }

    private ValueTask CountUnderGateAsync(CancellationToken cancellationToken) =>
        StoreAsync(
            () => Ledger.EnsureCountedAsync(Store, User.Root, Host.Time, Host.Limits.QuotaRecountInterval, cancellationToken),
            AuditAction.Access,
            VirtualPath.Root);

    private async ValueTask StoreAsync(Func<ValueTask> call, AuditAction action, VirtualPath path) =>
        await StoreCallAsync(
            async () =>
            {
                await call().ConfigureAwait(false);
                return true;
            },
            action,
            path).ConfigureAwait(false);

    private async ValueTask<FileEntry?> FindAsync(VirtualPath path, AuditAction action, VirtualPath audited, CancellationToken cancellationToken)
    {
        // The user's root is there whether or not the store has anything under it yet.
        if (path.IsRoot)
        {
            return new FileEntry(path, FileEntryKind.Directory, 0, null);
        }

        FileEntry? entry = await StoreCallAsync(() => Store.StatAsync(StorePath(path), cancellationToken), action, audited).ConfigureAwait(false);
        return entry is null ? null : entry with { Path = path };
    }

    private async ValueTask<ListPage> ListCoreAsync(VirtualPath directory, ListRequest request, AuditAction action, CancellationToken cancellationToken)
    {
        try
        {
            return await StoreCallAsync(
                async () =>
                {
                    ListPage page = await Store.ListAsync(StorePath(directory), request, cancellationToken).ConfigureAwait(false);
                    FileEntry[] entries = new FileEntry[page.Entries.Count];
                    for (int i = 0; i < entries.Length; i++)
                    {
                        // Throws if a store returns something outside the directory asked for, which must never reach a peer.
                        entries[i] = page.Entries[i] with { Path = page.Entries[i].Path.RelativeTo(User.Root) };
                    }

                    return new ListPage(entries, page.ContinuationToken);
                },
                action,
                directory).ConfigureAwait(false);
        }
        catch (PathNotFoundException) when (directory.IsRoot)
        {
            return new ListPage([], null);
        }
    }

    private async IAsyncEnumerable<FileEntry> WalkAsync(VirtualPath directory, bool recursive, AuditAction action, [EnumeratorCancellation] CancellationToken cancellationToken)
    {
        int count = 0;
        var request = new ListRequest { Recursive = recursive, PageSize = Host.Limits.MaxListPageSize };
        do
        {
            ListPage page = await ListCoreAsync(directory, request, action, cancellationToken).ConfigureAwait(false);
            foreach (FileEntry entry in page.Entries)
            {
                if (++count > Host.Limits.MaxListEntries)
                {
                    Audit(action, AuditOutcome.Denied, directory, "too many entries");
                    throw new LimitExceededException("The directory has too many entries.");
                }

                yield return entry;
            }

            request = request with { ContinuationToken = page.ContinuationToken };
        }
        while (request.ContinuationToken is not null);
    }

    private async ValueTask<List<FileEntry>> CollectAsync(VirtualPath directory, AuditAction action, CancellationToken cancellationToken)
    {
        List<FileEntry> entries = [];
        await foreach (FileEntry entry in WalkAsync(directory, recursive: true, action, cancellationToken).ConfigureAwait(false))
        {
            entries.Add(entry);
        }

        return entries;
    }

    private async ValueTask DeleteIfPresentAsync(VirtualPath directory, CancellationToken cancellationToken)
    {
        try
        {
            await StoreChangeAsync(() => Store.DeleteDirectoryAsync(StorePath(directory), Connection.Forced), AuditAction.Delete, directory, cancellationToken).ConfigureAwait(false);
        }
        catch (PathNotFoundException)
        {
            // A directory that existed only because of its files is already gone.
        }
    }

    private async ValueTask DeletedAsync(VirtualPath path, bool isDirectory)
    {
        Audit(AuditAction.Delete, AuditOutcome.Succeeded, path);
        await Host.NotifyAsync(Host.Events.OnDelete, new DeleteEvent(User, Connection, path, isDirectory)).ConfigureAwait(false);
    }

    private async ValueTask RequireDirectoryAsync(VirtualPath path, AuditAction action, CancellationToken cancellationToken)
    {
        if (await FindAsync(path, action, path, cancellationToken).ConfigureAwait(false) is not { IsDirectory: true })
        {
            throw new PathNotFoundException("No such directory.");
        }
    }

    private async ValueTask<FileEntry?> CheckDestinationAsync(VirtualPath path, UploadOptions options, CancellationToken cancellationToken)
    {
        if (path.IsRoot)
        {
            throw new PathConflictException("A directory has that name.");
        }

        if (!options.CreateParents)
        {
            await RequireDirectoryAsync(path.Parent, AuditAction.Upload, cancellationToken).ConfigureAwait(false);
        }

        FileEntry? existing = await FindAsync(path, AuditAction.Upload, path, cancellationToken).ConfigureAwait(false);
        if (existing is { IsDirectory: true })
        {
            throw new PathConflictException("A directory has that name.");
        }

        if (existing is null)
        {
            return null;
        }

        if (!options.Overwrite)
        {
            throw new PathConflictException("The file already exists.");
        }

        if (!CanOverwrite && !(options.ReplaceEmpty && existing.Length == 0))
        {
            Deny(AuditAction.Upload, path);
        }

        return existing;
    }

    private bool CanOverwrite => (User.Permissions & Permissions.Overwrite) != 0;

    // What a store is told: without the permission it refuses to replace, so that a file appearing meanwhile is safe too.
    private UploadOptions Permitted(UploadOptions options, FileEntry? existing) =>
        options with { Overwrite = options.Overwrite && (CanOverwrite || (options.ReplaceEmpty && existing is not null)) };

    private async ValueTask<(FileEntry Source, FileEntry? Destination)> CheckPairAsync(
        VirtualPath source,
        VirtualPath destination,
        bool overwrite,
        AuditAction action,
        CancellationToken cancellationToken)
    {
        if (source.IsRoot || destination.IsRoot)
        {
            throw new PathConflictException("The root cannot be renamed, copied or replaced.");
        }

        FileEntry from = await FindAsync(source, action, source, cancellationToken).ConfigureAwait(false) ?? throw new PathNotFoundException();
        if (source == destination)
        {
            return (from, null);
        }

        if (destination.IsWithin(source))
        {
            throw new PathConflictException("A directory cannot be put into itself.");
        }

        await RequireDirectoryAsync(destination.Parent, action, cancellationToken).ConfigureAwait(false);
        FileEntry? to = await FindAsync(destination, action, destination, cancellationToken).ConfigureAwait(false);
        if (to is not null && (!overwrite || to.IsDirectory || from.IsDirectory))
        {
            throw new PathConflictException("The destination exists.");
        }

        if (to is not null && !CanOverwrite)
        {
            Deny(action, destination);
        }

        return (from, to);
    }

    private async ValueTask RewriteAsync(FileEntry source, VirtualPath destination, bool overwrite, UploadOptions properties, CancellationToken cancellationToken)
    {
        var options = new FileWriteOptions
        {
            Overwrite = overwrite,
            LengthHint = source.Length,
            ContentType = properties.ContentType,
            Metadata = properties.Metadata,
            Owner = User.Name,
        };
        await AwaitChangeAsync(
            async ValueTask () =>
            {
                Stream content = await Store.OpenReadAsync(StorePath(source.Path), ByteRange.All, cancellationToken).ConfigureAwait(false);
                await using (content.ConfigureAwait(false))
                {
                    IFileUpload upload = await Store.BeginWriteAsync(StorePath(destination), options, cancellationToken).ConfigureAwait(false);
                    await using (upload.ConfigureAwait(false))
                    {
                        byte[] buffer = new byte[FileStoreExtensions.CopyBufferBytes];
                        int read;
                        while ((read = await content.ReadAsync(buffer, cancellationToken).ConfigureAwait(false)) > 0)
                        {
                            await upload.WriteAsync(buffer.AsMemory(0, read), cancellationToken).ConfigureAwait(false);
                        }

                        if (upload.Length != source.Length)
                        {
                            throw new RemoteStorageException("The file changed while it was being copied.");
                        }

                        using Publication publication = BeginPublishing();
                        await upload.CommitAsync(cancellationToken).ConfigureAwait(false);
                    }
                }
            },
            AuditAction.Copy,
            source.Path).ConfigureAwait(false);
    }

    private async ValueTask CopyKeptAsync(VirtualPath storePath, long keep, FileUpload upload, CancellationToken cancellationToken)
    {
        Stream existing = await StoreCallAsync(
            () => Store.OpenReadAsync(storePath, new ByteRange(0, keep), cancellationToken),
            AuditAction.Upload,
            upload.Path).ConfigureAwait(false);
        await using (existing.ConfigureAwait(false))
        {
            byte[] buffer = new byte[FileStoreExtensions.CopyBufferBytes];
            long copied = 0;
            int read;
            while ((read = await StoreCallAsync(() => existing.ReadAsync(buffer, cancellationToken), AuditAction.Upload, upload.Path).ConfigureAwait(false)) > 0)
            {
                await upload.WriteCoreAsync(buffer.AsMemory(0, read), cancellationToken).ConfigureAwait(false);
                copied += read;
            }

            if (copied != keep)
            {
                throw new RemoteStorageException("The existing file changed while it was being read.");
            }
        }
    }

    private async ValueTask DiscardSuspendedAsync(VirtualPath storePath, CancellationToken cancellationToken)
    {
        if (Store is not IResumableFileStore store)
        {
            return;
        }

        await AwaitChangeAsync(
            () => store.DiscardSuspendedAsync(storePath, User.Name, cancellationToken),
            AuditAction.Upload,
            storePath.RelativeTo(User.Root)).ConfigureAwait(false);
        lock (Ledger.SyncRoot)
        {
            if (Ledger.Suspended.Remove((storePath, User.Name), out long kept))
            {
                Ledger.Release(kept);
            }
        }
    }

    private FileWriteOptions WriteOptions(UploadOptions options) => new()
    {
        Overwrite = options.Overwrite,
        Inspectable = Host.Events.PreCommit is not null,
        LengthHint = options.ExpectedLength,
        ContentType = options.ContentType,
        Metadata = options.Metadata,
        Owner = User.Name,
    };

    private async ValueTask TrackAsync(IAsyncDisposable transfer)
    {
        bool tooMany;
        bool disposed;
        lock (_lock)
        {
            disposed = _disposed;
            tooMany = _transfers.Count >= Host.Limits.MaxOpenTransfersPerSession;
            if (!disposed && !tooMany)
            {
                _transfers.Add(transfer);
                return;
            }
        }

        await transfer.DisposeAsync().ConfigureAwait(false);
        ObjectDisposedException.ThrowIf(disposed, this);
        throw new LimitExceededException("Too many transfers are open.");
    }

    private void Demand(Permissions required, AuditAction action, VirtualPath path)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed), this);
        ThrowIfEnded();
        if ((User.Permissions & required) != required)
        {
            Deny(action, path);
        }
    }

    private void DemandAny(Permissions any, AuditAction action, VirtualPath path)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed), this);
        ThrowIfEnded();
        if ((User.Permissions & any) == 0)
        {
            Deny(action, path);
        }
    }

    private void Deny(AuditAction action, VirtualPath path)
    {
        Audit(action, AuditOutcome.Denied, path, "permission");
        throw new PermissionDeniedException();
    }
}

// The server was forced down while the store had not answered. Whether the change will happen is not known.
internal sealed class StoreAbandonedException(Task running)
    : OperationCanceledException("The server stopped before the storage target answered.")
{
    public Task Running => running;
}
