using System.Collections.Concurrent;
using System.Globalization;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using RecursiveAI.OneFileTransfer.Stores;

namespace RecursiveAI.OneFileTransfer.Clients;

/// <summary>
/// The local side of a download: a stream, a local file or a file in a storage target. A protocol client calls
/// <see cref="BeginAsync"/>, then <see cref="WriteAsync"/> for each block, then <see cref="CommitAsync"/> once the whole file
/// has arrived. Disposing without committing discards what was written, unless the sink keeps partial files. A stream has no
/// commit: what was written to it stays.
/// </summary>
public abstract class TransferSink : IAsyncDisposable
{
    private protected TransferSink()
    {
    }

    /// <summary>Writes to a stream, which stays open and belongs to the caller.</summary>
    public static TransferSink ToStream(Stream stream)
    {
        ArgumentNullException.ThrowIfNull(stream);
        return new StreamSink(stream);
    }

    /// <summary>
    /// Writes a local file. The data goes to a temporary file beside it, which replaces <paramref name="path"/> on commit. The
    /// directory must exist.
    /// </summary>
    /// <param name="path">The file.</param>
    /// <param name="keepPartial">
    /// Leave an unfinished download in <c>&lt;path&gt;.partial</c> so that it can be resumed, instead of deleting it.
    /// </param>
    public static TransferSink ToFile(string path, bool keepPartial = false)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);
        return new FileSink(path, keepPartial);
    }

    /// <summary>Writes a file of a storage target, below the location's root. Nothing is visible there before commit.</summary>
    /// <param name="location">The store and the directory in it.</param>
    /// <param name="path">The file, relative to that directory.</param>
    /// <param name="keepPartial">
    /// Suspend an unfinished download so that it can be resumed, instead of discarding it. It has an effect only on stores
    /// that implement <see cref="IResumableFileStore"/>.
    /// </param>
    /// <exception cref="PermissionDeniedException">The path is the root.</exception>
    public static TransferSink ToStorage(StorageLocation location, VirtualPath path, bool keepPartial = false)
    {
        ArgumentNullException.ThrowIfNull(location.Store);
        return path.IsRoot
            ? throw new PermissionDeniedException("A file name is required.")
            : new StorageSink(location.Store, location.Root.Combine(path), keepPartial);
    }

    /// <summary>Prepares writing and returns how many bytes of the file are already there, 0 to take it from the start.</summary>
    /// <param name="continuePartial">Continue an earlier partial download if there is one.</param>
    /// <param name="totalLength">The size of the source file, if known. A partial file longer than that is discarded.</param>
    /// <param name="cancellationToken">Cancels.</param>
    public abstract ValueTask<long> BeginAsync(bool continuePartial, long? totalLength, CancellationToken cancellationToken = default);

    /// <summary>
    /// After <see cref="BeginAsync"/> and before any write: throws away what was there and takes the file from the start.
    /// </summary>
    public abstract ValueTask RestartAsync(CancellationToken cancellationToken = default);

    /// <summary>
    /// What a client recorded about the version of the file a partial copy is the start of, or null. A local file keeps it in
    /// <c>&lt;path&gt;.partial.validator</c>; for a stream or a storage target it is remembered only while the process runs.
    /// </summary>
    public abstract ValueTask<string?> GetValidatorAsync(CancellationToken cancellationToken = default);

    /// <summary>
    /// After <see cref="BeginAsync"/>: records the version of the file now arriving. It is forgotten on commit, and whenever a
    /// copy is begun from the start.
    /// </summary>
    public abstract ValueTask SetValidatorAsync(string validator, CancellationToken cancellationToken = default);

    // Whether an unfinished download stays where a later call can continue it, in this process or another.
    internal virtual bool KeepsPartial => false;

    // Begins a download that may carry on an earlier one. A partial copy is joined to the rest of the remote file only where
    // nothing shows that the two belong to different versions of it: the size and modification time recorded when the copy
    // was begun still stand. Without that proof a partial copy of up to maxUncheckedBytes is fetched again, which compares it
    // in the only way that costs no more than reading it; a longer one is carried on and reported as not compared.
    internal async ValueTask<(long Offset, bool NotCompared)> BeginDownloadAsync(
        bool resume,
        string source,
        long? size,
        DateTimeOffset? modified,
        long maxUncheckedBytes,
        CancellationToken cancellationToken)
    {
        // Read first: beginning from the start forgets it.
        string? recorded = resume ? await GetValidatorAsync(cancellationToken).ConfigureAwait(false) : null;
        long offset = await BeginAsync(resume, size, cancellationToken).ConfigureAwait(false);

        // The first line is the time, the rest names the file and its size. A question mark before the time says that part of
        // the copy was carried on without proof, which no later match of the record can make good.
        string time = size is null || modified is not { } at ? "-" : at.UtcTicks.ToString(CultureInfo.InvariantCulture);
        string file = string.Create(CultureInfo.InvariantCulture, $"{size} {source}");
        bool same = false;
        if (offset > 0)
        {
            string[] was = recorded?.Split('\n', 2) ?? [];
            bool unproven = was.Length == 2 && was[0].StartsWith('?');
            string then = was.Length == 2 ? was[0].TrimStart('?') : "-";
            bool changed = was.Length > 0 && (was.Length != 2 || was[1] != file || (then != time && then != "-" && time != "-"));
            same = !unproven && then == time && time != "-" && !changed && was.Length == 2;
            if (changed || (!same && offset <= maxUncheckedBytes))
            {
                await RestartAsync(cancellationToken).ConfigureAwait(false);
                offset = 0;
            }
            else if (!same)
            {
                // A time once known is kept, so that a later change still shows where the server does not give it now.
                time = "?" + (time == "-" ? then : time);
            }
        }

        await SetValidatorAsync(time + "\n" + file, cancellationToken).ConfigureAwait(false);
        return (offset, offset > 0 && !same);
    }

    /// <summary>Appends data.</summary>
    public abstract ValueTask WriteAsync(ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default);

    /// <summary>Publishes the file. Returns the stored entry for a storage target, otherwise null.</summary>
    public abstract ValueTask<FileEntry?> CommitAsync(CancellationToken cancellationToken = default);

    /// <inheritdoc/>
    public abstract ValueTask DisposeAsync();

    // A sink that stores nothing: it reads the remote file against the start of an upload's source.
    internal sealed class StartCheck(TransferSource source) : TransferSink
    {
        private byte[] _expected = [];

        /// <summary>
        /// What a resume fails with when the server will not carry on and sending the whole file could destroy one that nobody
        /// asked to replace.
        /// </summary>
        public static PathConflictException Refused(Exception refusal) => new(
            "The server cannot carry on this upload, and the file at the path is not known to be the start of the source. "
            + "Upload the whole file to replace it.",
            refusal);

        private long _count;

        /// <summary>
        /// Ends a resume that found nothing to send, the file at the path being as long as the source. A file of up to
        /// <paramref name="maxBytes"/> is downloaded and compared; where that is not done, or cannot be, the result says so.
        /// </summary>
        /// <exception cref="PathConflictException">The contents differ. Nothing is replaced.</exception>
        public static async Task<TransferResult> UnsentAsync(TransferResult result, TransferSource source, long maxBytes, Func<TransferSink, Task> download)
        {
            if (result.Length > maxBytes || !source.CanRewind)
            {
                return result with { ContentNotCompared = true };
            }

            var check = new StartCheck(source);
            try
            {
                await download(check).ConfigureAwait(false);
            }
            catch (FileTransferException e) when (e is PermissionDeniedException or PathNotFoundException or OperationNotSupportedException || e.ReplyCode is 550)
            {
                // The user may upload and not read, for one.
                return result with { ContentNotCompared = true };
            }

            return check.Matches && check._count == result.Length
                ? result
                : throw new PathConflictException(
                    "The file at the path is as long as the source and its content differs. Upload without resuming to replace it.");
        }

        /// <summary>False once the file has differed from the source or gone on past its end.</summary>
        public bool Matches { get; private set; } = true;

        public override async ValueTask<long> BeginAsync(bool continuePartial, long? totalLength, CancellationToken cancellationToken = default)
        {
            await source.OpenAsync(0, cancellationToken).ConfigureAwait(false);
            return 0;
        }

        public override async ValueTask WriteAsync(ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default)
        {
            // The rest of a file that differs is still taken, so that the transfer ends in the ordinary way.
            if (!Matches)
            {
                return;
            }

            if (_expected.Length < data.Length)
            {
                _expected = new byte[data.Length];
            }

            Memory<byte> expected = _expected.AsMemory(0, data.Length);
            int read = 0;
            int more;
            while (read < expected.Length && (more = await source.ReadAsync(expected[read..], cancellationToken).ConfigureAwait(false)) > 0)
            {
                read += more;
            }

            _count += data.Length;
            Matches = read == data.Length && data.Span.SequenceEqual(expected.Span);
        }

        public override ValueTask RestartAsync(CancellationToken cancellationToken = default) => throw new InvalidOperationException();

        public override ValueTask<string?> GetValidatorAsync(CancellationToken cancellationToken = default) => default;

        public override ValueTask SetValidatorAsync(string validator, CancellationToken cancellationToken = default) => default;

        public override ValueTask<FileEntry?> CommitAsync(CancellationToken cancellationToken = default) => default;

        public override ValueTask DisposeAsync() => default;
    }

    private sealed class StreamSink(Stream stream) : TransferSink
    {
        private static readonly ConditionalWeakTable<Stream, string> Validators = [];

        public override ValueTask RestartAsync(CancellationToken cancellationToken = default)
        {
            Validators.Remove(stream);
            if (stream.CanSeek)
            {
                stream.SetLength(0);
                stream.Position = 0;
            }

            return default;
        }

        public override ValueTask<string?> GetValidatorAsync(CancellationToken cancellationToken = default) =>
            new(Validators.TryGetValue(stream, out string? validator) ? validator : null);

        public override ValueTask SetValidatorAsync(string validator, CancellationToken cancellationToken = default)
        {
            Validators.AddOrUpdate(stream, validator);
            return default;
        }

        public override ValueTask<long> BeginAsync(bool continuePartial, long? totalLength, CancellationToken cancellationToken = default)
        {
            if (!continuePartial)
            {
                Validators.Remove(stream);
                return new(0);
            }

            if (!stream.CanSeek)
            {
                throw new OperationNotSupportedException("Resuming needs a stream that can seek.");
            }

            if (totalLength is { } total && stream.Length > total)
            {
                stream.SetLength(0);
            }

            return new(stream.Seek(0, SeekOrigin.End));
        }

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default) =>
            stream.WriteAsync(data, cancellationToken);

        public override async ValueTask<FileEntry?> CommitAsync(CancellationToken cancellationToken = default)
        {
            await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
            Validators.Remove(stream);
            return null;
        }

        public override ValueTask DisposeAsync() => default;
    }

    private sealed class FileSink(string path, bool keepPartial) : TransferSink
    {
        private FileStream? _file;
        private string? _temporary;
        private bool _keep = keepPartial;

        private string ValidatorPath => path + ".partial.validator";

        internal override bool KeepsPartial => _keep;

        public override ValueTask RestartAsync(CancellationToken cancellationToken = default)
        {
            File.Delete(ValidatorPath);
            _file!.SetLength(0);
            _file.Position = 0;
            return default;
        }

        public override async ValueTask<string?> GetValidatorAsync(CancellationToken cancellationToken = default)
        {
            var file = new FileInfo(ValidatorPath);
            return file.Exists && file.LinkTarget is null && file.Length <= 64 * 1024
                ? await File.ReadAllTextAsync(file.FullName, cancellationToken).ConfigureAwait(false)
                : null;
        }

        public override async ValueTask SetValidatorAsync(string validator, CancellationToken cancellationToken = default)
        {
            File.Delete(ValidatorPath); // Never write through a link left at this name.
            if (_keep)
            {
                await File.WriteAllTextAsync(ValidatorPath, validator, cancellationToken).ConfigureAwait(false);
            }
        }

        public override ValueTask<long> BeginAsync(bool continuePartial, long? totalLength, CancellationToken cancellationToken = default)
        {
            _keep |= continuePartial;
            _temporary = _keep ? path + ".partial" : $"{path}.{RandomNumberGenerator.GetHexString(16, lowercase: true)}.partial";
            var existing = new FileInfo(_temporary);
            if (_keep && existing.LinkTarget is not null)
            {
                File.Delete(_temporary); // Never write through a link left at the partial file's name.
                existing.Refresh();
            }

            bool append = continuePartial && existing.Exists && !(existing.Length > totalLength);
            if (_keep && !append)
            {
                File.Delete(ValidatorPath);
            }

            _file = new FileStream(
                _temporary,
                append ? FileMode.Open : _keep ? FileMode.Create : FileMode.CreateNew,
                FileAccess.Write,
                FileShare.None,
                1,
                FileOptions.Asynchronous);
            return new(append ? _file.Seek(0, SeekOrigin.End) : 0);
        }

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default) =>
            _file!.WriteAsync(data, cancellationToken);

        public override async ValueTask<FileEntry?> CommitAsync(CancellationToken cancellationToken = default)
        {
            await _file!.DisposeAsync().ConfigureAwait(false);
            File.Move(_temporary!, path, overwrite: true);
            _temporary = null;
            if (_keep)
            {
                File.Delete(ValidatorPath);
            }

            return null;
        }

        public override async ValueTask DisposeAsync()
        {
            if (_file is not null)
            {
                await _file.DisposeAsync().ConfigureAwait(false);
                if (!_keep && _temporary is not null)
                {
                    File.Delete(_temporary);
                }
            }
        }
    }

    private sealed class StorageSink(IFileStore store, VirtualPath path, bool keepPartial) : TransferSink
    {
        // Under whom a partial download is suspended. No user has an empty name, so a server sharing the store never sees it.
        private const string ClientOwner = "";

        private IFileUpload? _upload;
        private bool _keep = keepPartial;
        private bool _commitTried;
        private long? _length;

        internal override bool KeepsPartial => _keep;

        private static readonly ConditionalWeakTable<IFileStore, ConcurrentDictionary<VirtualPath, string>> Validators = [];

        public override async ValueTask RestartAsync(CancellationToken cancellationToken = default)
        {
            Forget();
            await _upload!.DisposeAsync().ConfigureAwait(false);
            _upload = null;
            if (store is IResumableFileStore resumable)
            {
                await resumable.DiscardSuspendedAsync(path, ClientOwner, cancellationToken).ConfigureAwait(false);
            }

            _upload = await store.BeginWriteAsync(path, new FileWriteOptions { LengthHint = _length }, cancellationToken).ConfigureAwait(false);
        }

        public override ValueTask<string?> GetValidatorAsync(CancellationToken cancellationToken = default) =>
            new(Validators.TryGetValue(store, out var known) && known.TryGetValue(path, out string? validator) ? validator : null);

        public override ValueTask SetValidatorAsync(string validator, CancellationToken cancellationToken = default)
        {
            Validators.GetValue(store, static _ => new())[path] = validator;
            return default;
        }

        private void Forget()
        {
            if (Validators.TryGetValue(store, out var known))
            {
                known.TryRemove(path, out _);
            }
        }

        public override async ValueTask<long> BeginAsync(bool continuePartial, long? totalLength, CancellationToken cancellationToken = default)
        {
            _keep |= continuePartial;
            _length = totalLength;
            if (!continuePartial)
            {
                Forget();
            }

            if (store is IResumableFileStore resumable)
            {
                if (continuePartial && await resumable.ResumeWriteAsync(path, ClientOwner, cancellationToken).ConfigureAwait(false) is { } suspended)
                {
                    if (!(suspended.Length > totalLength))
                    {
                        _upload = suspended;
                        return suspended.Length;
                    }

                    await suspended.DisposeAsync().ConfigureAwait(false);
                }
                else
                {
                    await resumable.DiscardSuspendedAsync(path, ClientOwner, cancellationToken).ConfigureAwait(false);
                }
            }

            _upload = await store.BeginWriteAsync(path, new FileWriteOptions { LengthHint = totalLength }, cancellationToken).ConfigureAwait(false);
            return 0;
        }

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default) =>
            _upload!.WriteAsync(data, cancellationToken);

        public override async ValueTask<FileEntry?> CommitAsync(CancellationToken cancellationToken = default)
        {
            _commitTried = true;
            FileEntry entry = await _upload!.CommitAsync(cancellationToken).ConfigureAwait(false);
            Forget();
            return entry;
        }

        public override async ValueTask DisposeAsync()
        {
            if (_upload is null)
            {
                return;
            }

            if (!_commitTried && _keep && _upload is IResumableUpload { Length: > 0 } resumable)
            {
                await resumable.SuspendAsync(ClientOwner, CancellationToken.None).ConfigureAwait(false);
            }

            await _upload.DisposeAsync().ConfigureAwait(false);
            _upload = null;
        }
    }
}
