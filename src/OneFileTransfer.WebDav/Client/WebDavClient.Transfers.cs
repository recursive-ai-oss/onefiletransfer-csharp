using System.Buffers;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using RecursiveAI.OneFileTransfer.Clients;
using RecursiveAI.OneFileTransfer.Http;
using RecursiveAI.OneFileTransfer.Stores;
using RecursiveAI.OneFileTransfer.WebDav.Client;

namespace RecursiveAI.OneFileTransfer.WebDav;

// Transfers. Files are streamed both ways, a block at a time.
public sealed partial class WebDavClient
{
    private const int BlockBytes = 128 * 1024;

    /// <summary>Downloads a file into a stream. A failed download leaves what had arrived in the stream.</summary>
    public Task<TransferResult> DownloadAsync(string remotePath, Stream destination, CancellationToken cancellationToken = default) =>
        DownloadAsync(remotePath, TransferSink.ToStream(destination), resume: false, cancellationToken);

    /// <summary>Downloads a file to a local path. The path is replaced only once the whole file has arrived.</summary>
    public Task<TransferResult> DownloadAsync(string remotePath, string localPath, CancellationToken cancellationToken = default) =>
        DownloadAsync(remotePath, TransferSink.ToFile(localPath, _settings.KeepPartialDownloads), resume: false, cancellationToken);

    /// <summary>
    /// Downloads a file into a storage location. It appears there only once it has arrived whole.
    /// </summary>
    /// <param name="remotePath">The remote file.</param>
    /// <param name="target">The store and directory.</param>
    /// <param name="targetPath">The path under that directory; the remote file's name when null.</param>
    /// <param name="cancellationToken">Cancels.</param>
    /// <exception cref="PermissionDeniedException">The name is not safe for a storage target.</exception>
    public Task<TransferResult> DownloadAsync(string remotePath, StorageLocation target, string? targetPath = null, CancellationToken cancellationToken = default) =>
        DownloadAsync(remotePath, TransferSink.ToStorage(target, TargetPath(remotePath, targetPath), _settings.KeepPartialDownloads), resume: false, cancellationToken);

    /// <summary>
    /// Downloads a file into storage, in the directory the storage gives <see cref="WebDavClientSettings.UserName"/> (for example
    /// <c>Storage.Memory("partners/{user}")</c>). Use <see cref="Storage.Resolve"/> to choose another name.
    /// </summary>
    public Task<TransferResult> DownloadAsync(string remotePath, Storage target, string? targetPath = null, CancellationToken cancellationToken = default) =>
        DownloadAsync(remotePath, Locate(target), targetPath, cancellationToken);

    /// <summary>Downloads a file into a sink, which this call disposes. The other download methods are shorthands for this one.</summary>
    /// <param name="remotePath">The remote file.</param>
    /// <param name="sink">Where it goes.</param>
    /// <param name="resume">
    /// Continue where the sink's earlier partial download stopped. The file is asked for with <c>If-Range</c> and the entity tag
    /// it had then; if it has changed, or no strong entity tag is known, the download starts again.
    /// </param>
    /// <param name="cancellationToken">Cancels.</param>
    /// <exception cref="TransferProtocolException">The file did not arrive whole.</exception>
    /// <exception cref="LimitExceededException">The file is larger than <see cref="WebDavClientSettings.MaxFileBytes"/>.</exception>
    public async Task<TransferResult> DownloadAsync(string remotePath, TransferSink sink, bool resume = false, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(sink);
        await using (sink.ConfigureAwait(false))
        {
            return await DownloadCoreAsync(Below(remotePath), remotePath, sink, resume, cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>Continues a download into a stream that already holds the start of the file, from its beginning.</summary>
    public Task<TransferResult> ResumeDownloadAsync(string remotePath, Stream destination, CancellationToken cancellationToken = default) =>
        DownloadAsync(remotePath, TransferSink.ToStream(destination), resume: true, cancellationToken);

    /// <summary>Continues a download from <c>&lt;localPath&gt;.partial</c>, or starts one that leaves it there if it breaks.</summary>
    public Task<TransferResult> ResumeDownloadAsync(string remotePath, string localPath, CancellationToken cancellationToken = default) =>
        DownloadAsync(remotePath, TransferSink.ToFile(localPath, keepPartial: true), resume: true, cancellationToken);

    /// <summary>
    /// Continues a suspended download into a storage location, or starts one that is suspended if it breaks. On a store that
    /// cannot resume, it downloads the whole file.
    /// </summary>
    public Task<TransferResult> ResumeDownloadAsync(string remotePath, StorageLocation target, string? targetPath = null, CancellationToken cancellationToken = default) =>
        DownloadAsync(remotePath, TransferSink.ToStorage(target, TargetPath(remotePath, targetPath), keepPartial: true), resume: true, cancellationToken);

    /// <summary>Like the storage location form, in the directory the storage gives <see cref="WebDavClientSettings.UserName"/>.</summary>
    public Task<TransferResult> ResumeDownloadAsync(string remotePath, Storage target, string? targetPath = null, CancellationToken cancellationToken = default) =>
        ResumeDownloadAsync(remotePath, Locate(target), targetPath, cancellationToken);

    /// <summary>
    /// Uploads a stream from its current position with <c>PUT</c>, replacing any file. A server that follows HTTP stores nothing
    /// of a request that breaks off, but nothing obliges it to.
    /// </summary>
    public Task<TransferResult> UploadAsync(Stream source, string remotePath, CancellationToken cancellationToken = default) =>
        UploadAsync(TransferSource.FromStream(source), remotePath, resume: false, cancellationToken);

    /// <summary>Uploads a local file.</summary>
    public Task<TransferResult> UploadAsync(string localPath, string remotePath, CancellationToken cancellationToken = default) =>
        UploadAsync(TransferSource.FromFile(localPath), remotePath, resume: false, cancellationToken);

    /// <summary>Uploads a file from a storage location.</summary>
    public Task<TransferResult> UploadAsync(StorageLocation source, string sourcePath, string remotePath, CancellationToken cancellationToken = default) =>
        UploadAsync(TransferSource.FromStorage(source, VirtualPath.ParseRelative(sourcePath)), remotePath, resume: false, cancellationToken);

    /// <summary>Uploads a file from the directory the storage gives <see cref="WebDavClientSettings.UserName"/>.</summary>
    public Task<TransferResult> UploadAsync(Storage source, string sourcePath, string remotePath, CancellationToken cancellationToken = default) =>
        UploadAsync(Locate(source), sourcePath, remotePath, cancellationToken);

    /// <summary>Uploads from a source, which this call disposes. The other upload methods are shorthands for this one.</summary>
    /// <param name="source">What to send.</param>
    /// <param name="remotePath">The remote file.</param>
    /// <param name="resume">
    /// Send nothing if the server's file already has the source's length, trusting that it is the same file. WebDAV has no way
    /// to add to a file, so otherwise the whole file is sent again.
    /// </param>
    /// <param name="cancellationToken">Cancels.</param>
    /// <exception cref="PathNotFoundException">The parent directory is missing.</exception>
    /// <exception cref="TransferProtocolException">The server did not take the whole file.</exception>
    public Task<TransferResult> UploadAsync(TransferSource source, string remotePath, bool resume = false, CancellationToken cancellationToken = default) =>
        UploadAsync(source, remotePath, resume, overwrite: true, cancellationToken);

    /// <summary>
    /// Uploads from a source, which this call disposes, and may refuse to replace a file. Unlike FTP and SFTP, HTTP can state
    /// that condition in the request itself (<c>If-None-Match: *</c>).
    /// </summary>
    /// <param name="source">What to send.</param>
    /// <param name="remotePath">The remote file.</param>
    /// <param name="resume">As in <see cref="UploadAsync(TransferSource, string, bool, CancellationToken)"/>.</param>
    /// <param name="overwrite">
    /// False to fail if something is at the path. It is looked for first and the condition is sent with the file; a server
    /// that ignores the condition leaves a moment in which a file made by someone else is replaced.
    /// </param>
    /// <param name="cancellationToken">Cancels.</param>
    /// <exception cref="PathConflictException">Something is at the path and was not to be replaced.</exception>
    public async Task<TransferResult> UploadAsync(TransferSource source, string remotePath, bool resume, bool overwrite, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(source);
        await using (source.ConfigureAwait(false))
        {
            return await UploadCoreAsync(source, Below(remotePath), remotePath, resume, overwrite, cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>Completes an upload of a stream whose start the server already has.</summary>
    public Task<TransferResult> ResumeUploadAsync(Stream source, string remotePath, CancellationToken cancellationToken = default) =>
        UploadAsync(TransferSource.FromStream(source), remotePath, resume: true, cancellationToken);

    /// <summary>Completes an upload of a local file.</summary>
    public Task<TransferResult> ResumeUploadAsync(string localPath, string remotePath, CancellationToken cancellationToken = default) =>
        UploadAsync(TransferSource.FromFile(localPath), remotePath, resume: true, cancellationToken);

    /// <summary>Completes an upload of a file from a storage location.</summary>
    public Task<TransferResult> ResumeUploadAsync(StorageLocation source, string sourcePath, string remotePath, CancellationToken cancellationToken = default) =>
        UploadAsync(TransferSource.FromStorage(source, VirtualPath.ParseRelative(sourcePath)), remotePath, resume: true, cancellationToken);

    /// <summary>Completes an upload of a file from the directory the storage gives <see cref="WebDavClientSettings.UserName"/>.</summary>
    public Task<TransferResult> ResumeUploadAsync(Storage source, string sourcePath, string remotePath, CancellationToken cancellationToken = default) =>
        ResumeUploadAsync(Locate(source), sourcePath, remotePath, cancellationToken);

    private static VirtualPath TargetPath(string remotePath, string? targetPath)
    {
        ArgumentNullException.ThrowIfNull(remotePath);
        return targetPath is null
            ? VirtualPath.Root.Append(remotePath[(remotePath.LastIndexOf('/') + 1)..])
            : VirtualPath.ParseRelative(targetPath);
    }

    private StorageLocation Locate(Storage storage)
    {
        ArgumentNullException.ThrowIfNull(storage);
        return _settings.UserName.Length > 0
            ? storage.Resolve(_settings.UserName)
            : throw new InvalidOperationException("Set WebDavClientSettings.UserName, or pass storage.Resolve(name).");
    }

    private async Task<TransferResult> DownloadCoreAsync(
        string[] names,
        string remotePath,
        TransferSink sink,
        bool resume,
        CancellationToken cancellationToken,
        RemoteEntry? listed = null)
    {
        // Looked at first: many servers answer a GET of a directory with a page about it, which is not the file asked for.
        long? size = listed?.Length;
        if (listed is null)
        {
            DavResource resource = await OneAsync(names, Properties, cancellationToken).ConfigureAwait(false)
                ?? throw new PathNotFoundException { ReplyCode = 404 };
            size = resource.Kind == RemoteEntryKind.Directory
                ? throw new PathConflictException("That is a directory.")
                : resource.Length;
        }

        if (size > _settings.MaxFileBytes)
        {
            throw new LimitExceededException("The file is larger than the client accepts.");
        }

        Uri url = UrlOf(names, collection: false);

        // The partial copy is only worth continuing if it is known which version of which file it is the start of.
        HttpEntityTag? known = null;
        if (resume && await sink.GetValidatorAsync(cancellationToken).ConfigureAwait(false) is { } validator
            && validator.StartsWith(url.AbsoluteUri + " ", StringComparison.Ordinal)
            && HttpEntityTag.TryParseList(validator[(url.AbsoluteUri.Length + 1)..], out IReadOnlyList<HttpEntityTag> tags)
            && tags is [{ IsWeak: false } tag])
        {
            known = tag;
        }

        long offset = await sink.BeginAsync(known is not null, size, cancellationToken).ConfigureAwait(false);
        if (resume && known is null)
        {
            // A stream still holds whatever the caller had in it, which may be another version or another file.
            await sink.RestartAsync(cancellationToken).ConfigureAwait(false);
        }
        HttpResponseMessage response = await GetAsync(url, offset, known, cancellationToken).ConfigureAwait(false);
        try
        {
            if (offset > 0)
            {
                // RFC 9110 section 13.1.5 has a changed file sent whole. The reply is also checked here, for a server that
                // ignores the condition.
                bool continues = response.StatusCode == HttpStatusCode.PartialContent
                    && response.Content.Headers.ContentRange is { From: { } from } && from == offset
                    && known is { } expected && response.Headers.ETag?.ToString() == expected.ToString();
                if (!continues)
                {
                    if (response.StatusCode is HttpStatusCode.PartialContent or HttpStatusCode.RequestedRangeNotSatisfiable)
                    {
                        response.Dispose();
                        response = await GetAsync(url, 0, null, cancellationToken).ConfigureAwait(false);
                    }

                    Expect(response, "GET", HttpStatusCode.OK);
                    await sink.RestartAsync(cancellationToken).ConfigureAwait(false);
                    offset = 0;
                }
            }
            else
            {
                Expect(response, "GET", HttpStatusCode.OK);
            }

            if ((resume || _settings.KeepPartialDownloads) && response.Headers.ETag is { IsWeak: false } now)
            {
                await sink.SetValidatorAsync($"{url.AbsoluteUri} {now}", cancellationToken).ConfigureAwait(false);
            }

            long received = await CopyBodyAsync(response, remotePath, sink, offset, size, cancellationToken).ConfigureAwait(false);
            cancellationToken.ThrowIfCancellationRequested();
            FileEntry? stored = await sink.CommitAsync(cancellationToken).ConfigureAwait(false);
            return new TransferResult(remotePath, received, offset) { Stored = stored };
        }
        finally
        {
            response.Dispose();
        }
    }

    private Task<HttpResponseMessage> GetAsync(Uri url, long offset, HttpEntityTag? known, CancellationToken cancellationToken) =>
        SendAsync(
            "GET",
            url,
            r =>
            {
                r.Headers.AcceptEncoding.Add(new StringWithQualityHeaderValue("identity"));
                if (offset > 0 && known is { } tag)
                {
                    r.Headers.Range = new RangeHeaderValue(offset, null);
                    r.Headers.TryAddWithoutValidation("If-Range", tag.ToString());
                }
            },
            null,
            cancellationToken);

    private async Task<long> CopyBodyAsync(
        HttpResponseMessage response,
        string remotePath,
        TransferSink sink,
        long offset,
        long? listedSize,
        CancellationToken cancellationToken)
    {
        long? body = response.Content.Headers.ContentLength;
        long? total = body is { } length ? offset + length : listedSize;

        // With neither a length nor chunks, a cut connection looks like the end of the file; only the listed size can tell.
        bool framed = body is not null || response.Headers.TransferEncodingChunked == true || response.Version.Major >= 2;
        if (!framed && listedSize is null)
        {
            throw new TransferProtocolException("The server gives no way to tell whether the file arrived whole.");
        }

        if (total > _settings.MaxFileBytes)
        {
            throw new LimitExceededException("The file is larger than the client accepts.");
        }

        using var stall = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        Stream content = await response.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
        byte[] buffer = ArrayPool<byte>.Shared.Rent(BlockBytes);
        long received = 0;
        try
        {
            int read;
            while ((read = await ReadBodyAsync(content, buffer, stall, cancellationToken).ConfigureAwait(false)) > 0)
            {
                received += read;
                if (offset + received > _settings.MaxFileBytes)
                {
                    throw new LimitExceededException("The file is larger than the client accepts.");
                }

                // The time the sink takes is not the server's silence.
                stall.CancelAfter(System.Threading.Timeout.InfiniteTimeSpan);
                await sink.WriteAsync(buffer.AsMemory(0, read), cancellationToken).ConfigureAwait(false);
                _settings.Progress?.Report(new TransferProgress(remotePath, offset + received, total));
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }

        if ((body is { } expected && received != expected) || (!framed && offset + received != listedSize))
        {
            throw new TransferProtocolException("The file did not arrive whole.");
        }

        return received;
    }

    private async Task<TransferResult> UploadCoreAsync(
        TransferSource source,
        string[] names,
        string remotePath,
        bool resume,
        bool overwrite,
        CancellationToken cancellationToken)
    {
        // The source is looked at first, so that a missing one costs nothing on the server.
        long? length = await source.GetLengthAsync(cancellationToken).ConfigureAwait(false);
        if (resume || !overwrite)
        {
            DavResource? there = await OneAsync(names, Properties, cancellationToken).ConfigureAwait(false);
            if (there is not null && !overwrite)
            {
                throw new PathConflictException("The file already exists.");
            }

            if (resume && there is { Kind: RemoteEntryKind.File } && length is not null && there.Length == length)
            {
                return new TransferResult(remotePath, 0, length.Value);
            }
        }

        await source.OpenAsync(0, cancellationToken).ConfigureAwait(false);
        using var stall = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        stall.CancelAfter(_settings.ReplyTimeout);
        using var content = new SourceContent(
            source,
            length,
            sent => _settings.Progress?.Report(new TransferProgress(remotePath, sent, length)),
            stall,
            _settings.DataTimeout,
            _settings.ReplyTimeout);
        using var request = new HttpRequestMessage(HttpMethod.Put, UrlOf(names, collection: false)) { Content = content };
        request.Headers.Authorization = _authorization;

        // Lets the server refuse a login, a lock, a condition or a quota before the file is sent.
        request.Headers.ExpectContinue = length != 0;
        if (!overwrite)
        {
            request.Headers.TryAddWithoutValidation("If-None-Match", "*");
        }

        AddLockTokens(request, names);
        HttpResponseMessage response;
        try
        {
            response = await ExchangeAsync(request, stall.Token, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception) when (content.Failure is not null && !cancellationToken.IsCancellationRequested)
        {
            content.Failure.Throw();
            throw;
        }

        using (response)
        {
            Expect(response, "PUT", HttpStatusCode.Created, HttpStatusCode.OK, HttpStatusCode.NoContent);
        }

        // A success given before the body was taken says nothing about the file.
        if (!content.Completed && length != 0)
        {
            throw new TransferProtocolException("The server did not take the whole file.");
        }

        return new TransferResult(remotePath, content.Sent, 0);
    }
}
