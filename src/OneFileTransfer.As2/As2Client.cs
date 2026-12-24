using System.Net.Http;
using RecursiveAI.OneFileTransfer.Limits;

namespace RecursiveAI.OneFileTransfer.As2;

/// <summary>What an <see cref="As2Client"/> is made of.</summary>
public sealed record As2ClientSettings
{
    /// <summary>Our name and keys.</summary>
    public required As2Identity Identity { get; init; }

    /// <summary>The partner to send to; its <see cref="As2Partner.Url"/> is where.</summary>
    public required As2Partner Partner { get; init; }

    /// <summary>
    /// Where messages waiting for a receipt are kept. When delayed receipts are asked for, give the server that takes them the
    /// same store. The default is in memory and forgotten on a restart; an <see cref="As2FileStore"/> keeps them on disk.
    /// The client does not dispose it.
    /// </summary>
    public IAs2Store Store { get; init; } = new As2MemoryStore();

    /// <summary>Message limits, temporary storage and clock.</summary>
    public As2Settings Processing { get; init; } = new();

    /// <summary>
    /// How requests are sent, for a proxy, a client certificate or another trust setup. Null, the default, validates server
    /// certificates against the system's roots and follows no redirect. It stays the caller's to dispose.
    /// </summary>
    public HttpMessageHandler? HttpHandler { get; init; }

    /// <summary>
    /// How often a message is posted when the transfer itself fails: the partner cannot be reached, its answer cannot be read, or
    /// it answers 408, 429 or 5xx. 3. Every attempt sends the same bytes under the same Message-ID. A receipt that reports a
    /// failure is never a reason to send again.
    /// </summary>
    public int MaxAttempts { get; init; } = 3;

    /// <summary>The wait before the second attempt, doubling after that; 2 seconds.</summary>
    public TimeSpan RetryDelay { get; init => field = Durations.Wait(value); } = TimeSpan.FromSeconds(2);

    /// <summary>The longest wait between attempts; 1 minute.</summary>
    public TimeSpan MaxRetryDelay { get; init => field = Durations.Wait(value); } = TimeSpan.FromMinutes(1);

    /// <summary>The time one attempt may take, the synchronous receipt included; 10 minutes.</summary>
    public TimeSpan Timeout { get; init => field = Durations.Wait(value); } = TimeSpan.FromMinutes(10);
}

/// <summary>How a send ended, once the partner had the message.</summary>
public sealed class As2SendResult
{
    internal As2SendResult(As2SentMessage sent, MessageDispositionNotification? receipt, bool pending, int attempts)
    {
        Sent = sent;
        Receipt = receipt;
        IsReceiptPending = pending;
        Attempts = attempts;
    }

    /// <summary>The Message-ID.</summary>
    public string MessageId => Sent.MessageId;

    /// <summary>What checking a receipt needs.</summary>
    public As2SentMessage Sent { get; }

    /// <summary>The checked receipt from the response; null when none was asked for, or it comes later.</summary>
    public MessageDispositionNotification? Receipt { get; }

    /// <summary>Whether a delayed receipt is still to come to the server.</summary>
    public bool IsReceiptPending { get; }

    /// <summary>
    /// True only when a checked receipt proves the partner took the message as sent. Without one, a finished send says no more
    /// than that the request was answered with success.
    /// </summary>
    public bool IsDelivered => Receipt?.IsDelivered == true;

    /// <summary>How often the message was posted.</summary>
    public int Attempts { get; }
}

/// <summary>Sends files to one partner and checks the receipts. Safe to use from several threads.</summary>
public sealed class As2Client : IDisposable
{
    private readonly As2ClientSettings _settings;
    private readonly HttpClient _client;
    private readonly Uri _url;

    /// <summary>Creates a client.</summary>
    /// <exception cref="ArgumentException">The partner has no http or https URL, or a setting is out of range.</exception>
    public As2Client(As2ClientSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);
        ArgumentNullException.ThrowIfNull(settings.Identity);
        ArgumentNullException.ThrowIfNull(settings.Partner);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(settings.MaxAttempts);
        if (settings.Partner.Url is not { IsAbsoluteUri: true } url || (url.Scheme != Uri.UriSchemeHttp && url.Scheme != Uri.UriSchemeHttps))
        {
            throw new ArgumentException("The partner profile needs an http or https URL to send to.", nameof(settings));
        }

        _settings = settings;
        _url = url;
        _client = As2Http.Client(settings.HttpHandler);
    }

    /// <summary>Sends one local file, signed, encrypted and receipted as the profile says.</summary>
    /// <param name="identity">Our name and keys.</param>
    /// <param name="partner">The partner, with its URL.</param>
    /// <param name="path">The file; its name travels with it.</param>
    /// <param name="cancellationToken">Cancels the send.</param>
    /// <returns>The result; see <see cref="As2SendResult.IsDelivered"/>.</returns>
    public static async Task<As2SendResult> SendFileAsync(
        As2Identity identity, As2Partner partner, string path, CancellationToken cancellationToken = default)
    {
        using var client = new As2Client(new As2ClientSettings { Identity = identity, Partner = partner });
        return await client.SendAsync(path, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Sends a local file under its own name.</summary>
    public async Task<As2SendResult> SendAsync(string path, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);
        var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 64 * 1024, FileOptions.Asynchronous);
        await using (file.ConfigureAwait(false))
        {
            return await SendAsync(file, Path.GetFileName(path), cancellationToken: cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>Sends a stream from its current position.</summary>
    /// <param name="content">The content; it stays the caller's.</param>
    /// <param name="fileName">The file name to send with it, or null.</param>
    /// <param name="contentType">Its media type.</param>
    /// <param name="cancellationToken">Cancels the send.</param>
    public Task<As2SendResult> SendAsync(
        Stream content, string? fileName = null, string contentType = "application/octet-stream", CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(content);
        return SendAsync([new As2Attachment { Content = content, FileName = fileName, ContentType = contentType }], null, cancellationToken);
    }

    /// <summary>Sends a file from a storage location under its own name.</summary>
    /// <param name="source">The store and the directory in it.</param>
    /// <param name="sourcePath">The file, relative to that directory.</param>
    /// <param name="cancellationToken">Cancels the send.</param>
    /// <exception cref="PathNotFoundException">There is no such file.</exception>
    public async Task<As2SendResult> SendAsync(StorageLocation source, string sourcePath, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(source.Store);
        ArgumentNullException.ThrowIfNull(sourcePath);
        VirtualPath path = VirtualPath.ParseRelative(sourcePath);
        Stream content = await source.Store.OpenReadAsync(source.Root.Combine(path), default, cancellationToken).ConfigureAwait(false);
        await using (content.ConfigureAwait(false))
        {
            return await SendAsync(content, path.Name, cancellationToken: cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>
    /// Sends a file from a storage target: <c>Storage.Local("outbox")</c> is that directory itself, and <c>{user}</c> in a
    /// template stands for our AS2 name.
    /// </summary>
    public Task<As2SendResult> SendAsync(Storage source, string sourcePath, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(source);
        return SendAsync(source.ResolveForClient(_settings.Identity.Name), sourcePath, cancellationToken);
    }

    /// <summary>Sends one message of one or several files.</summary>
    /// <param name="attachments">The files.</param>
    /// <param name="options">The Subject and Message-ID.</param>
    /// <param name="cancellationToken">Cancels the send.</param>
    /// <returns>The result. A receipt that reports a failure is returned, not thrown.</returns>
    /// <exception cref="TransferProtocolException">
    /// The partner refused the request, or every attempt to reach it failed; the reply code is the last HTTP status, when there
    /// was one.
    /// </exception>
    public async Task<As2SendResult> SendAsync(
        IReadOnlyList<As2Attachment> attachments, As2MessageOptions? options = null, CancellationToken cancellationToken = default)
    {
        As2Partner partner = _settings.Partner;
        using As2OutgoingMessage message = await As2MessageBuilder.BuildAsync(
            _settings.Identity, partner, attachments, options, _settings.Processing, cancellationToken).ConfigureAwait(false);
        As2SentMessage sent = message.Sent!;
        string id = As2Http.Key(sent.MessageId);
        bool wanted = partner.Receipt != As2ReceiptRequest.None;
        bool delayed = wanted && partner.AsynchronousReceiptUrl is not null;
        if (wanted)
        {
            // Before posting: a delayed receipt can arrive before the response to the request does.
            await _settings.Store.AddSentAsync(partner.Name, id, sent, cancellationToken).ConfigureAwait(false);
        }

        Exception? last = null;
        int status = 0;
        for (int attempt = 1; attempt <= _settings.MaxAttempts; attempt++)
        {
            if (attempt > 1)
            {
                await Task.Delay(
                    As2Http.Delay(attempt - 1, _settings.RetryDelay, _settings.MaxRetryDelay),
                    _settings.Processing.TimeProvider,
                    cancellationToken).ConfigureAwait(false);
            }

            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(_settings.Timeout);
            try
            {
                using HttpResponseMessage response = await As2Http.PostAsync(
                    _client, _url, message.Headers, message.Content, timeout.Token).ConfigureAwait(false);
                status = (int)response.StatusCode;
                if (!response.IsSuccessStatusCode)
                {
                    last = null;
                    if (As2Http.IsTransient(response.StatusCode))
                    {
                        continue;
                    }

                    break;
                }

                // A partner may answer at once although asked to answer later.
                bool answered = response.Content.Headers.ContentType?.MediaType?.StartsWith("multipart/", StringComparison.OrdinalIgnoreCase) == true;
                if (!wanted || (delayed && !answered))
                {
                    return new As2SendResult(sent, null, delayed, attempt);
                }

                var body = new MemoryStream();
                Stream received = await response.Content.ReadAsStreamAsync(timeout.Token).ConfigureAwait(false);
                byte[] buffer = new byte[16 * 1024];
                int read;
                while (body.Length <= _settings.Processing.Limits.MaxReceiptBytes
                    && (read = await received.ReadAsync(buffer, timeout.Token).ConfigureAwait(false)) > 0)
                {
                    body.Write(buffer, 0, read);
                }

                body.Position = 0;
                MessageDispositionNotification receipt = await MessageDispositionNotification.ReadAsync(
                    _settings.Identity, partner, sent, As2Http.Headers(response), body, _settings.Processing, cancellationToken).ConfigureAwait(false);
                // Answered at once although a delayed receipt was asked for: a doubtful answer leaves the message waiting for it.
                if (!delayed || receipt.IsDelivered)
                {
                    await _settings.Store.RemoveSentAsync(partner.Name, id, CancellationToken.None).ConfigureAwait(false);
                }

                return new As2SendResult(sent, receipt, delayed && !receipt.IsDelivered, attempt);
            }
            catch (Exception e) when (As2Http.IsTransient(e, cancellationToken))
            {
                last = e;
                status = 0;
            }
        }

        // A partner that may have had the message can still send a delayed receipt; one that refused it will not.
        bool refused = status != 0 && !As2Http.IsTransient((System.Net.HttpStatusCode)status);
        if (wanted && (!delayed || refused))
        {
            await _settings.Store.RemoveSentAsync(partner.Name, id, CancellationToken.None).ConfigureAwait(false);
        }

        if (refused)
        {
            throw new TransferProtocolException($"The partner answered with HTTP status {status}.") { ReplyCode = status };
        }

        throw new TransferProtocolException($"The message {sent.MessageId} could not be delivered to the partner.", last)
        {
            ReplyCode = status == 0 ? null : status,
        };
    }

    /// <inheritdoc/>
    public void Dispose() => _client.Dispose();
}
