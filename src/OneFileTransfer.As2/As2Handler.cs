using System.Collections.Concurrent;
using System.Globalization;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using RecursiveAI.OneFileTransfer.Http;
using RecursiveAI.OneFileTransfer.Sessions;
using RecursiveAI.OneFileTransfer.Users;

namespace RecursiveAI.OneFileTransfer.As2;

/// <summary>
/// Serves AS2 over any <see cref="HttpExchange"/>: messages from partners, whose files go to the mapped user's storage through
/// a session, and delayed receipts for messages sent to them. Give <see cref="HandleAsync"/> every request of the URL partners
/// post to, and dispose the handler to finish the receipts still being posted.
/// </summary>
public sealed class As2Handler : IAsyncDisposable
{
    private const int SniffBytes = 8 * 1024;
    private const int MaxNameVariants = 1000;
    private static readonly TimeSpan DisposeGrace = TimeSpan.FromSeconds(10);

    private readonly As2ServerSettings _settings;
    private readonly As2Settings _processing;
    private readonly Dictionary<string, As2Partner> _partners = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<(string, string), bool> _inFlight = new();
    private readonly ConcurrentDictionary<(string, string), bool> _inFlightSigned = new();
    private readonly ConcurrentDictionary<Task, bool> _deliveries = new();
    private readonly SemaphoreSlim _slots;
    private readonly CancellationTokenSource _stopping = new();
    private readonly HttpClient _client;
    private readonly UnverifiedSpace _unverified;

    /// <summary>Creates a handler.</summary>
    /// <param name="settings">The settings; the listening address and TLS are not used.</param>
    /// <exception cref="ArgumentException">Two partners share a name, or a setting is out of range.</exception>
    public As2Handler(As2ServerSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);
        ArgumentNullException.ThrowIfNull(settings.Host);
        ArgumentNullException.ThrowIfNull(settings.Identity);
        ArgumentNullException.ThrowIfNull(settings.Partners);
        ArgumentNullException.ThrowIfNull(settings.Store);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(settings.ReceiptDeliveryAttempts);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(settings.MaxPendingReceipts);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(settings.Processing.Limits.MaxUnverifiedBytes);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(settings.Processing.Limits.MaxUnverifiedBytesPerAddress);
        _settings = settings;
        _unverified = new UnverifiedSpace(
            settings.Processing.Limits.MaxUnverifiedBytes, settings.Processing.Limits.MaxUnverifiedBytesPerAddress);
        foreach (As2Partner partner in settings.Partners)
        {
            if (!_partners.TryAdd(partner.Name, partner))
            {
                throw new ArgumentException("Two partners have the same AS2 name.", nameof(settings));
            }
        }

        // The shared file size limit holds for what a message carries; a message itself may be that much again in base64 and
        // wrapping.
        long file = settings.Host.Limits.MaxFileBytes;
        As2Limits limits = settings.Processing.Limits;
        _processing = settings.Processing with
        {
            Limits = limits with
            {
                MaxContentBytes = Math.Min(limits.MaxContentBytes, file > long.MaxValue / 4 ? file : file + (1024 * 1024)),
                MaxMessageBytes = Math.Min(limits.MaxMessageBytes, file > long.MaxValue / 4 ? file : (file * 2) + (1024 * 1024)),
            },
        };
        _slots = new SemaphoreSlim(settings.MaxPendingReceipts);
        _client = As2Http.Client(settings.ReceiptDeliveryHandler);
    }

    /// <summary>Serves one request.</summary>
    /// <param name="exchange">The request and its response.</param>
    public async Task HandleAsync(HttpExchange exchange)
    {
        ArgumentNullException.ThrowIfNull(exchange);
        if (exchange.Method != "POST")
        {
            exchange.ResponseHeaders["Allow"] = "POST";
            Reply(exchange, 405);
            return;
        }

        TransferHost host = _settings.Host;
        TransferConnection connection = exchange.CreateTransferConnection("as2");
        As2Headers headers;
        try
        {
            headers = new As2Headers();
            foreach ((string name, string value) in exchange.RequestHeaders)
            {
                headers.Add(name, value);
            }
        }
        catch (ArgumentException)
        {
            Reply(exchange, 400);
            return;
        }

        if (!As2Name.TryParse(headers["AS2-From"], out string from) || !As2Name.TryParse(headers["AS2-To"], out string to))
        {
            Reply(exchange, 400);
            return;
        }

        As2Partner? partner = to == _settings.Identity.Name ? _partners.GetValueOrDefault(from) : null;
        string? userName = partner?.UserName ?? partner?.Name;
        try
        {
            host.ThrowIfBlocked(connection, userName ?? string.Empty);
        }
        catch (AuthenticationFailedException e)
        {
            ReplyBackingOff(exchange, e);
            return;
        }

        if (partner is null)
        {
            host.ReportRefusal(connection, null, "unknown AS2 names", isAuthenticationFailure: true);
            Reply(exchange, 403);
            return;
        }

        // Judged on the headers alone, before anything is read or opened, so that the answer can depend on nothing else.
        if (headers["Receipt-Delivery-Option"] is { } option && headers["Disposition-Notification-To"] is not null
            && !IsAllowedReceiptUrl(partner, option))
        {
            host.ReportRefusal(connection, userName, "receipt delivery URL not allowed by the partner profile", isAuthenticationFailure: false);
            Reply(exchange, 403);
            return;
        }

        if (exchange.RequestContentLength > _processing.Limits.MaxMessageBytes)
        {
            Reply(exchange, 413);
            return;
        }

        // The whole request has to arrive within this; what follows its arrival does not count.
        using var receiving = CancellationTokenSource.CreateLinkedTokenSource(exchange.Aborted);
        receiving.CancelAfter(_processing.Limits.MaxReceiveTime);
        try
        {
            byte[] prefix = new byte[SniffBytes];
            int length = await exchange.RequestBody.ReadAtLeastAsync(prefix, prefix.Length, throwOnEndOfStream: false, receiving.Token).ConfigureAwait(false);
            var body = new PrefixedStream(prefix.AsMemory(0, length), exchange.RequestBody);
            if (IsReceipt(headers, prefix.AsSpan(0, length)))
            {
                await ReceiptAsync(exchange, connection, partner, headers, body, receiving.Token).ConfigureAwait(false);
            }
            else
            {
                await MessageAsync(exchange, connection, partner, headers, body, receiving).ConfigureAwait(false);
            }
        }
        catch (AuthenticationFailedException e) when (e.RetryAfter is not null && !exchange.ResponseStarted)
        {
            // The wait began while this request waited its turn.
            ReplyBackingOff(exchange, e);
        }
        catch (NoRoomException) when (!exchange.ResponseStarted)
        {
            host.ReportRefusal(connection, userName, "no room for another unverified message", isAuthenticationFailure: false);
            exchange.ResponseHeaders["Retry-After"] = "60";
            Reply(exchange, 503);
        }
        catch (OperationCanceledException) when (receiving.IsCancellationRequested && !exchange.ResponseStarted)
        {
            // Where the server gave the connection up with the read, nothing of this answer is sent.
            host.ReportRefusal(connection, userName, "the request took too long to arrive", isAuthenticationFailure: false);
            Reply(exchange, 408);
        }
        catch (NoTurnException) when (!exchange.ResponseStarted)
        {
            exchange.ResponseHeaders["Retry-After"] = "5";
            Reply(exchange, 503);
        }
        catch (FileTransferException e) when (!exchange.ResponseStarted)
        {
            if (e.Kind == FailureKind.RemoteStorage)
            {
                Report(e);
            }

            Reply(exchange, HttpStatus.FromException(e));
        }
    }

    /// <summary>
    /// Waits for the delayed receipts still being posted until <paramref name="cancellationToken"/> is cancelled, then gives
    /// them up, each reported through <see cref="As2ServerSettings.OnError"/>. Call it once no more requests are being
    /// served: a receipt queued afterwards is not delivered.
    /// </summary>
    /// <param name="cancellationToken">When to stop waiting. Without one the wait lasts as long as the delivery attempts.</param>
    /// <returns>The number of receipts given up.</returns>
    public async Task<int> StopAsync(CancellationToken cancellationToken = default)
    {
        int abandoned = 0;
        while (Pending() is { Length: > 0 } pending)
        {
            try
            {
                await Task.WhenAll(pending).WaitAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                abandoned = Pending().Length;
                await _stopping.CancelAsync().ConfigureAwait(false);
                await Task.WhenAll(Pending()).ConfigureAwait(false);
                break;
            }
        }

        _client.Dispose();
        return abandoned;

        Task[] Pending() => [.. _deliveries.Keys.Where(static delivery => !delivery.IsCompleted)];
    }

    /// <summary><see cref="StopAsync"/>, giving the receipts being posted 10 seconds.</summary>
    public async ValueTask DisposeAsync()
    {
        using var grace = new CancellationTokenSource(DisposeGrace);
        await StopAsync(grace.Token).ConfigureAwait(false);
    }

    private static void Reply(HttpExchange exchange, int status)
    {
        exchange.StatusCode = status;
        exchange.ResponseContentLength = 0;
    }

    private static void ReplyBackingOff(HttpExchange exchange, AuthenticationFailedException refusal)
    {
        exchange.ResponseHeaders["Retry-After"] =
            Math.Ceiling((refusal.RetryAfter ?? TimeSpan.FromSeconds(1)).TotalSeconds).ToString(CultureInfo.InvariantCulture);
        Reply(exchange, 429);
    }

    // Checking a signature is this server's password check: only so many from one address are in progress at once, fewer after
    // a failure, and the rest wait.
    private async Task<LoginThrottle.Attempt> TurnAsync(TransferConnection connection, string userName, CancellationToken cancellationToken) =>
        await _settings.Host.WaitForAttemptAsync(connection, userName, cancellationToken).ConfigureAwait(false) ?? throw new NoTurnException();

    private static bool IsAllowedReceiptUrl(As2Partner partner, string option) =>
        Uri.TryCreate(option.Trim(), UriKind.Absolute, out Uri? url)
        && (url.Scheme == Uri.UriSchemeHttp || url.Scheme == Uri.UriSchemeHttps)
        && url.UserInfo.Length == 0
        && partner.ReceiptDeliveryUrls.Any(allowed => string.Equals(allowed.AbsoluteUri, url.AbsoluteUri, StringComparison.Ordinal));

    // A receipt is a multipart/report, bare or as the signed part of a multipart/signed. A message's payload is neither.
    private static bool IsReceipt(As2Headers headers, ReadOnlySpan<byte> prefix)
    {
        try
        {
            MimeValue type = MimeValue.Parse(headers["Content-Type"] ?? string.Empty);
            if (type.Value == "multipart/report")
            {
                return true;
            }

            if (type.Value != "multipart/signed" || type["boundary"] is not { Length: > 0 } boundary)
            {
                return false;
            }

            string text = Encoding.Latin1.GetString(prefix);
            int start = text.IndexOf("--" + boundary, StringComparison.Ordinal);
            if (start < 0 || (start = text.IndexOf('\n', start)) < 0)
            {
                return false;
            }

            string? contentType = null;
            bool inContentType = false;
            foreach (string raw in text[(start + 1)..].Split('\n'))
            {
                string line = raw.TrimEnd('\r');
                if (line.Length == 0)
                {
                    break;
                }

                if (line[0] is ' ' or '\t')
                {
                    contentType += inContentType ? line : null;
                    continue;
                }

                inContentType = line.StartsWith("Content-Type:", StringComparison.OrdinalIgnoreCase);
                if (inContentType)
                {
                    contentType = line[13..];
                }
            }

            return contentType is not null && MimeValue.Parse(contentType.Trim()).Value == "multipart/report";
        }
        catch (Exception e) when (e is FormatException or TransferProtocolException)
        {
            return false;
        }
    }

    private async Task MessageAsync(
        HttpExchange exchange, TransferConnection connection, As2Partner partner, As2Headers headers, Stream body,
        CancellationTokenSource receiving)
    {
        TransferHost host = _settings.Host;
        string userName = partner.UserName ?? partner.Name;
        CancellationToken cancellationToken = exchange.Aborted;
        LoginThrottle.Attempt? turn = null;
        As2IncomingMessage read;
        try
        {
            read = await As2MessageReader.ReadAsync(
                _settings.Identity,
                _ => partner,
                headers,
                body,
                _processing,
                async () =>
                {
                    // It is all here: what comes next takes this server's time, not the sender's.
                    receiving.CancelAfter(Timeout.InfiniteTimeSpan);
                    turn = await TurnAsync(connection, userName, cancellationToken).ConfigureAwait(false);
                },
                _unverified.Open(exchange.RemoteEndPoint),
                receiving,
                cancellationToken).ConfigureAwait(false);
        }
        catch
        {
            turn?.Release();
            throw;
        }

        // A message that proves to be its partner's keeps the turn until it has logged in. A turn given back stays given back.
        using LoginThrottle.Attempt? held = turn;
        using As2IncomingMessage message = read;

        // A receipt we could not sign must be found out before anything is stored, or the partner never learns that it was.
        DateTimeOffset now = _processing.TimeProvider.GetUtcNow();
        if (message.ReceiptRequest is { IsSigned: true } && !_settings.Identity.Keys.Any(k => k.IsValidAt(now)))
        {
            turn!.Release();
            Report(new AuthenticationFailedException("None of our certificates is valid now, so no receipt can be signed."));
            Reply(exchange, 503);
            return;
        }

        As2StoredReceipt receipt;
        if (!message.IsAccepted)
        {
            // Judged by the disposition, which the partner sees anyway, never by the reason behind it: whether back-off grows
            // must not tell apart what the receipt does not.
            bool unauthenticated = message.Disposition == As2Disposition.AuthenticationFailed
                || message.Disposition == As2Disposition.IntegrityCheckFailed
                || message.Disposition == As2Disposition.InsufficientMessageSecurity
                || message.Disposition == As2Disposition.DecryptionFailed
                // Expanding costs far more than sending, so a sender who has proved nothing backs off.
                || (message.Disposition == As2Disposition.DecompressionFailed && !message.IsSignatureVerified);
            if (unauthenticated)
            {
                host.RefuseAttempt(turn!, connection, userName, message.Failure!.Message);
            }
            else
            {
                turn!.Release();
                host.ReportRefusal(connection, userName, message.Failure!.Message, isAuthenticationFailure: false);
            }

            receipt = await ReceiptForAsync(message, cancellationToken).ConfigureAwait(false);
        }
        else
        {
            string id = As2Http.Key(message.MessageId);
            if (!TryReserve(partner.Name, id, message.SignatureDigests))
            {
                exchange.ResponseHeaders["Retry-After"] = "5";
                Reply(exchange, 503);
                return;
            }

            try
            {
                As2StoredReceipt? earlier = await StoreCallAsync(
                    () => _settings.Store.FindReceivedAsync(partner.Name, id, cancellationToken)).ConfigureAwait(false);
                if (earlier is not null)
                {
                    turn!.Release();
                    // RFC 4130 §5.5: the reply sent before is sent again.
                    receipt = earlier;
                }
                else if (await IsRepeatAsync(partner.Name, message.SignatureDigests, cancellationToken).ConfigureAwait(false))
                {
                    turn!.Release();

                    // RFC 4130 §7.5.5 and §7.5.6: the same signed content under another Message-ID is not delivered again, and
                    // the receipt says "processed/warning: duplicate-document".
                    message.Disposition = As2Disposition.Duplicate;
                    host.ReportRefusal(connection, userName, "signed message received before; not stored again", isAuthenticationFailure: false);
                    receipt = await ReceiptForAsync(message, cancellationToken).ConfigureAwait(false);
                }
                else
                {
                    TransferSession? session = null;
                    try
                    {
                        session = await host.LoginProvenAsync(turn!, new PartnerCredential(userName), connection, cancellationToken).ConfigureAwait(false);
                        await using (session.ConfigureAwait(false))
                        {
                            await DeliverAsync(session, message, cancellationToken).ConfigureAwait(false);
                        }
                    }
                    catch (LimitExceededException) when (session is null)
                    {
                        // Too many of the partner's messages at once: nothing is wrong with this one.
                        exchange.ResponseHeaders["Retry-After"] = "5";
                        Reply(exchange, 503);
                        return;
                    }
                    catch (FileTransferException e)
                    {
                        message.Disposition = e is AuthenticationFailedException
                            ? As2Disposition.AuthenticationFailed
                            : As2Disposition.UnexpectedProcessingError;
                        message.Failure = e;
                        host.ReportRefusal(connection, userName, e.Message, isAuthenticationFailure: false);
                        if (e is RemoteStorageException)
                        {
                            Report(e);
                        }
                    }

                    // Once the files are in place the partner has to hear of it, whether or not it is still listening.
                    receipt = await ReceiptForAsync(message, CancellationToken.None).ConfigureAwait(false);
                    if (message.IsAccepted)
                    {
                        try
                        {
                            await _settings.Store
                                .AddReceivedAsync(partner.Name, id, receipt, message.SignatureDigests, CancellationToken.None).ConfigureAwait(false);
                        }
                        catch (Exception e)
                        {
                            // The files are stored; only the memory against a repeat is lost.
                            Report(e);
                        }
                    }
                }
            }
            finally
            {
                Release(partner.Name, id, message.SignatureDigests, message.SignatureDigests.Count);
            }
        }

        if (message.ReceiptRequest is not { } request)
        {
            Reply(exchange, message.IsAccepted ? 200 : message.Failure is RemoteStorageException ? 503 : 400);
        }
        else if (request.DeliveryUrl is not { } url)
        {
            await RespondAsync(exchange, receipt).ConfigureAwait(false);
        }
        else
        {
            // RFC 4130 §7.2: the response goes back before the receipt goes out.
            Reply(exchange, 200);
            await exchange.ResponseBody.FlushAsync(CancellationToken.None).ConfigureAwait(false);
            await ScheduleAsync(url, receipt).ConfigureAwait(false);
        }
    }

    // One delivery at a time of a Message-ID, and of a signed content under whatever Message-IDs.
    private bool TryReserve(string partnerName, string messageId, IReadOnlyList<string> digests)
    {
        if (!_inFlight.TryAdd((partnerName, messageId), true))
        {
            return false;
        }

        for (int i = 0; i < digests.Count; i++)
        {
            if (!_inFlightSigned.TryAdd((partnerName, digests[i]), true))
            {
                Release(partnerName, messageId, digests, i);
                return false;
            }
        }

        return true;
    }

    private void Release(string partnerName, string messageId, IReadOnlyList<string> digests, int reserved)
    {
        for (int i = 0; i < reserved; i++)
        {
            _inFlightSigned.TryRemove((partnerName, digests[i]), out _);
        }

        _inFlight.TryRemove((partnerName, messageId), out _);
    }

    private async Task<bool> IsRepeatAsync(string partnerName, IReadOnlyList<string> digests, CancellationToken cancellationToken)
    {
        foreach (string digest in digests)
        {
            if (await StoreCallAsync(() => _settings.Store.HasReceivedSignedAsync(partnerName, digest, cancellationToken)).ConfigureAwait(false))
            {
                return true;
            }
        }

        return false;
    }

    private static async Task<As2StoredReceipt> ReceiptForAsync(As2IncomingMessage message, CancellationToken cancellationToken)
    {
        using As2OutgoingMessage built = await message.CreateReceiptAsync(cancellationToken).ConfigureAwait(false);
        var headers = new As2Headers();
        foreach ((string name, string value) in built.Headers)
        {
            if (!name.Equals("Content-Length", StringComparison.OrdinalIgnoreCase))
            {
                headers.Add(name, value);
            }
        }

        var body = new MemoryStream();
        await built.Content.CopyToAsync(body, cancellationToken).ConfigureAwait(false);
        return new As2StoredReceipt(headers, body.ToArray());
    }

    private static async Task RespondAsync(HttpExchange exchange, As2StoredReceipt receipt)
    {
        foreach ((string name, string value) in receipt.Headers)
        {
            exchange.ResponseHeaders.Add(name, value);
        }

        exchange.StatusCode = 200;
        exchange.ResponseContentLength = receipt.Body.Length;
        await exchange.ResponseBody.WriteAsync(receipt.Body, exchange.Aborted).ConfigureAwait(false);
    }

    // Stores every attachment as the partner's user, or none of them.
    private async Task DeliverAsync(TransferSession session, As2IncomingMessage message, CancellationToken cancellationToken)
    {
        VirtualPath directory = session.Resolve(VirtualPath.Root, _settings.InboundDirectory);

        // Every name is checked before anything is written.
        var names = new List<string>(message.Attachments.Count);
        for (int i = 0; i < message.Attachments.Count; i++)
        {
            string name = message.Attachments[i].FileName is { Length: > 0 } given ? given : DefaultName(message.MessageId, i);
            if (name.AsSpan().ContainsAny('/', '\\') || name is "." or "..")
            {
                throw new PermissionDeniedException("An attachment's file name holds a path.");
            }

            session.ResolveName(name);
            names.Add(name);
        }

        // A name taken between opening and committing shows up only at the end; the whole set is then tried again.
        for (int attempt = 1; ; attempt++)
        {
            try
            {
                await StoreAttachmentsAsync(session, directory, message.Attachments, names, cancellationToken).ConfigureAwait(false);
                return;
            }
            catch (PathConflictException) when (!Replaces(session) && attempt < 3)
            {
            }
        }
    }

    private async Task StoreAttachmentsAsync(
        TransferSession session,
        VirtualPath directory,
        IReadOnlyList<As2ReceivedAttachment> attachments,
        List<string> names,
        CancellationToken cancellationToken)
    {
        // Compared without case, so that two attachments stay apart on a file system that does not tell it.
        var used = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var uploads = new List<FileUpload>(attachments.Count);
        try
        {
            for (int i = 0; i < attachments.Count; i++)
            {
                As2ReceivedAttachment attachment = attachments[i];
                attachment.Content.Position = 0;
                FileUpload upload = await OpenAsync(session, directory, names[i], used, attachment, cancellationToken).ConfigureAwait(false);
                uploads.Add(upload);
                await upload.CopyFromAsync(attachment.Content, cancellationToken).ConfigureAwait(false);
            }

            await session.CompleteAllAsync(uploads, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            foreach (FileUpload upload in uploads)
            {
                await upload.DisposeAsync().ConfigureAwait(false);
            }
        }
    }

    // A user who may not replace files keeps both, as when the server is not set to replace.
    private bool Replaces(TransferSession session) =>
        _settings.OverwriteExisting && (session.User.Permissions & Permissions.Overwrite) != 0;

    private async Task<FileUpload> OpenAsync(
        TransferSession session,
        VirtualPath directory,
        string name,
        HashSet<string> used,
        As2ReceivedAttachment attachment,
        CancellationToken cancellationToken)
    {
        var options = new UploadOptions
        {
            Overwrite = Replaces(session),
            CreateParents = true,
            ExpectedLength = attachment.Content.Length,
            ContentType = attachment.ContentType,
        };
        int dot = name.LastIndexOf('.');
        (string stem, string extension) = dot > 0 ? (name[..dot], name[dot..]) : (name, string.Empty);
        for (int n = 1; n <= MaxNameVariants; n++)
        {
            string candidate = n == 1 ? name : string.Create(CultureInfo.InvariantCulture, $"{stem} ({n}){extension}");
            if (!used.Add(candidate))
            {
                continue;
            }

            try
            {
                return await session.OpenUploadAsync(directory.Combine(session.ResolveName(candidate)), options, cancellationToken).ConfigureAwait(false);
            }
            catch (PathConflictException) when (!options.Overwrite)
            {
            }
        }

        throw new PathConflictException("Too many files of the same name.");
    }

    // For an attachment sent without a name: the Message-ID, cut down to characters every store takes.
    private static string DefaultName(string messageId, int index)
    {
        var name = new StringBuilder("as2-");
        foreach (char c in As2Http.Key(messageId))
        {
            if (name.Length < 100 && (char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.' or '@'))
            {
                name.Append(c);
            }
        }

        if (name.Length == 4)
        {
            name.Append(Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(8)));
        }

        if (index > 0)
        {
            name.Append(CultureInfo.InvariantCulture, $"-{index + 1}");
        }

        return name.ToString().TrimEnd('.');
    }

    private async Task ReceiptAsync(
        HttpExchange exchange, TransferConnection connection, As2Partner partner, As2Headers headers, Stream body,
        CancellationToken receiving)
    {
        TransferHost host = _settings.Host;
        string userName = partner.UserName ?? partner.Name;
        CancellationToken cancellationToken = exchange.Aborted;
        var content = new MemoryStream();
        byte[] buffer = new byte[16 * 1024];
        int read;
        while ((read = await body.ReadAsync(buffer, receiving).ConfigureAwait(false)) > 0)
        {
            if (content.Length + read > _processing.Limits.MaxReceiptBytes)
            {
                Reply(exchange, 413);
                return;
            }

            content.Write(buffer, 0, read);
        }

        string? original = await MessageDispositionNotification.PeekOriginalMessageIdAsync(
            headers, content.GetBuffer().AsMemory(0, (int)content.Length), _processing, cancellationToken).ConfigureAwait(false);
        string id = As2Http.Key(original ?? string.Empty);
        As2SentMessage? sent = id.Length == 0 ? null
            : await StoreCallAsync(() => _settings.Store.FindSentAsync(partner.Name, id, cancellationToken)).ConfigureAwait(false);
        if (sent is null)
        {
            host.ReportRefusal(connection, userName, "receipt matches no waiting message", isAuthenticationFailure: false);
            Reply(exchange, 404);
            return;
        }

        content.Position = 0;
        LoginThrottle.Attempt turn = await TurnAsync(connection, userName, cancellationToken).ConfigureAwait(false);
        MessageDispositionNotification receipt;
        try
        {
            receipt = await MessageDispositionNotification.ReadAsync(
                _settings.Identity, partner, sent, headers, content, _processing, cancellationToken).ConfigureAwait(false);
        }
        catch
        {
            turn.Release();
            throw;
        }

        // Only a receipt that could be the partner's may use up the waiting message; anything else would let a stranger
        // answer in its place.
        bool authentic = receipt.Disposition is not null && receipt.OriginalMessageId is { } answered && As2Http.Key(answered) == id
            && (receipt.IsSigned || sent.Receipt != As2ReceiptRequest.SignedReceipt);
        if (!authentic)
        {
            host.RefuseAttempt(turn, connection, userName, receipt.Failure?.Message ?? "receipt refused");
            Reply(exchange, 400);
            return;
        }

        turn.Release();

        if (!await StoreCallAsync(() => _settings.Store.RemoveSentAsync(partner.Name, id, cancellationToken)).ConfigureAwait(false))
        {
            Reply(exchange, 404);
            return;
        }

        if (_settings.OnReceipt is { } handler)
        {
            try
            {
                await handler(new As2ReceiptEvent(partner, sent, receipt), CancellationToken.None).ConfigureAwait(false);
            }
            catch (Exception e)
            {
                Report(e);
                await _settings.Store.AddSentAsync(partner.Name, id, sent, CancellationToken.None).ConfigureAwait(false);
                Reply(exchange, 500);
                return;
            }
        }

        Reply(exchange, 200);
    }

    private static async ValueTask<T> StoreCallAsync<T>(Func<ValueTask<T>> call)
    {
        try
        {
            return await call().ConfigureAwait(false);
        }
        catch (Exception e) when (e is not (FileTransferException or OperationCanceledException))
        {
            throw new RemoteStorageException("The AS2 store failed.", e) { ReplyCode = 503 };
        }
    }

    private async Task ScheduleAsync(Uri url, As2StoredReceipt receipt)
    {
        if (!await _slots.WaitAsync(0).ConfigureAwait(false))
        {
            await PostReceiptAsync(url, receipt).ConfigureAwait(false);
            return;
        }

        Task delivery = Task.Run(async () =>
        {
            try
            {
                await PostReceiptAsync(url, receipt).ConfigureAwait(false);
            }
            finally
            {
                _slots.Release();
            }
        });
        _deliveries[delivery] = true;
        _ = delivery.ContinueWith(done => _deliveries.TryRemove(done, out _), TaskScheduler.Default);
    }

    private async Task PostReceiptAsync(Uri url, As2StoredReceipt receipt)
    {
        Exception? last = null;
        try
        {
            for (int attempt = 1; attempt <= _settings.ReceiptDeliveryAttempts; attempt++)
            {
                if (attempt > 1)
                {
                    await Task.Delay(As2Http.Delay(attempt - 1, _settings.ReceiptRetryDelay, TimeSpan.FromMinutes(1)), _stopping.Token).ConfigureAwait(false);
                }

                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(_stopping.Token);
                timeout.CancelAfter(_settings.ReceiptDeliveryTimeout);
                try
                {
                    using var body = new MemoryStream(receipt.Body.ToArray(), writable: false);
                    using HttpResponseMessage response = await As2Http.PostAsync(_client, url, receipt.Headers, body, timeout.Token).ConfigureAwait(false);
                    if (response.IsSuccessStatusCode)
                    {
                        return;
                    }

                    last = new TransferProtocolException($"The receipt was answered with HTTP status {(int)response.StatusCode}.");
                    if (!As2Http.IsTransient(response.StatusCode))
                    {
                        break;
                    }
                }
                catch (Exception e) when (As2Http.IsTransient(e, _stopping.Token))
                {
                    last = e;
                }
            }
        }
        catch (Exception e)
        {
            last = e;
        }

        Report(new TransferProtocolException("A receipt could not be delivered.", last));
    }

    private void Report(Exception error)
    {
        try
        {
            _settings.OnError?.Invoke(error);
        }
        catch (Exception)
        {
            // There is nowhere left to report to.
        }
    }

    // The bytes already read to tell a receipt from a message, then the rest.
    // No turn came free in time: nothing is wrong with the message, so the sender is asked to come back.
    private sealed class NoTurnException : Exception;

    private sealed class PrefixedStream(ReadOnlyMemory<byte> prefix, Stream rest) : Stream
    {
        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => false;

        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (prefix.IsEmpty)
            {
                return rest.ReadAsync(buffer, cancellationToken);
            }

            int n = Math.Min(buffer.Length, prefix.Length);
            prefix[..n].CopyTo(buffer);
            prefix = prefix[n..];
            return new(n);
        }

        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override void Flush()
        {
        }
    }
}
