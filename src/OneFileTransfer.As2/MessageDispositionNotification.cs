using System.Text;

namespace RecursiveAI.OneFileTransfer.As2;

/// <summary>A receipt (RFC 4130 §7, RFC 8098): what the partner says happened to a message we sent, after checking it.</summary>
public sealed class MessageDispositionNotification
{
    private MessageDispositionNotification()
    {
    }

    /// <summary>The disposition the partner reports, or null when the receipt could not be read that far.</summary>
    public As2Disposition? Disposition { get; private set; }

    /// <summary>The Original-Message-ID field.</summary>
    public string? OriginalMessageId { get; private set; }

    /// <summary>The Received-content-MIC field.</summary>
    public MessageIntegrityCheck? ReceivedContentMic { get; private set; }

    /// <summary>Whether it carried a signature that verified with the partner's certificate.</summary>
    public bool IsSigned { get; private set; }

    /// <summary>The human-readable part, the partner's text.</summary>
    public string? Text { get; private set; }

    /// <summary>
    /// Why the receipt does not prove delivery: it is not authentic, is for another message, reports a failure, or returns a
    /// different integrity check. Null when it does.
    /// </summary>
    public FileTransferException? Failure { get; private set; }

    /// <summary>Whether the message was delivered as sent.</summary>
    public bool IsDelivered => Failure is null;

    /// <summary>Reads and checks a receipt, whether it came in the response or later.</summary>
    /// <param name="identity">Our side.</param>
    /// <param name="partner">The partner the message went to.</param>
    /// <param name="sent">What was kept when the message was built.</param>
    /// <param name="headers">The HTTP headers of the receipt.</param>
    /// <param name="body">The HTTP body.</param>
    /// <param name="settings">Limits and clock.</param>
    /// <param name="cancellationToken">Cancels reading.</param>
    /// <returns>The receipt; a bad one has <see cref="Failure"/> set and is not thrown.</returns>
    public static async Task<MessageDispositionNotification> ReadAsync(
        As2Identity identity,
        As2Partner partner,
        As2SentMessage sent,
        As2Headers headers,
        Stream body,
        As2Settings? settings = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(identity);
        ArgumentNullException.ThrowIfNull(partner);
        ArgumentNullException.ThrowIfNull(sent);
        ArgumentNullException.ThrowIfNull(headers);
        ArgumentNullException.ThrowIfNull(body);
        settings ??= As2Settings.Default;
        var receipt = new MessageDispositionNotification();
        using var spools = new Spools(settings);
        try
        {
            if (!As2Name.TryParse(headers["AS2-From"], out string from) || !As2Name.TryParse(headers["AS2-To"], out string to)
                || from != partner.Name || to != identity.Name || sent.PartnerName != partner.Name)
            {
                throw Refusal.Authentication("The receipt is not from this partner to us.");
            }

            SpoolStream received = await spools.CopyAsync(body, settings.Limits.MaxReceiptBytes, cancellationToken).ConfigureAwait(false);
            var entity = new MimeEntity(headers, received, 0, 0, received.Length);
            if (entity.ContentType.Value == "multipart/signed")
            {
                (entity, _, Refusal? refusal, _) =
                    await As2Signatures.VerifyDetachedAsync(entity, partner, spools, cancellationToken).ConfigureAwait(false);
                if (refusal is not null)
                {
                    throw refusal;
                }

                receipt.IsSigned = true;
            }

            await receipt.ReadReportAsync(entity, spools, cancellationToken).ConfigureAwait(false);
            receipt.Check(sent);
        }
        catch (Exception e) when (e is Refusal or FileTransferException or FormatException)
        {
            receipt.Failure = e switch
            {
                Refusal r => r.Failure,
                FileTransferException f => f,
                _ => new TransferProtocolException("The receipt is malformed.", e),
            };
        }

        return receipt;
    }

    // Which message a delayed receipt claims to be for, so that what was kept can be found. Nothing is verified here: the
    // answer only selects what ReadAsync then checks the receipt against.
    internal static async Task<string?> PeekOriginalMessageIdAsync(
        As2Headers headers, ReadOnlyMemory<byte> body, As2Settings settings, CancellationToken cancellationToken)
    {
        using var spools = new Spools(settings);
        try
        {
            SpoolStream received = spools.New(settings.Limits.MaxReceiptBytes);
            await received.WriteAsync(body, cancellationToken).ConfigureAwait(false);
            var entity = new MimeEntity(headers, received, 0, 0, received.Length);
            if (entity.ContentType.Value == "multipart/signed")
            {
                entity = (await Multipart.SplitAsync(entity, entity.ContentType["boundary"], settings.Limits, cancellationToken).ConfigureAwait(false))[0];
            }

            var receipt = new MessageDispositionNotification();
            await receipt.ReadReportAsync(entity, spools, cancellationToken).ConfigureAwait(false);
            return receipt.OriginalMessageId;
        }
        catch (Exception e) when (e is Refusal or FileTransferException or FormatException or ArgumentOutOfRangeException)
        {
            return null;
        }
    }

    private async Task ReadReportAsync(MimeEntity entity, Spools spools, CancellationToken cancellationToken)
    {
        MimeValue type = entity.ContentType;
        if (type.Value != "multipart/report")
        {
            throw new TransferProtocolException("The reply is not a disposition notification.");
        }

        As2Limits limits = spools.Settings.Limits;
        foreach (MimeEntity part in await Multipart.SplitAsync(entity, type["boundary"], limits, cancellationToken).ConfigureAwait(false))
        {
            string partType = part.ContentType.Value;
            if (partType is not ("text/plain" or "message/disposition-notification"))
            {
                continue;
            }

            // The fields are read like a header block, which may or may not end with an empty line.
            SpoolStream decoded = spools.New(limits.MaxReceiptBytes);
            await TransferEncoding.DecodeAsync(part.Headers["Content-Transfer-Encoding"], part.Body(), decoded, cancellationToken).ConfigureAwait(false);
            if (partType == "text/plain")
            {
                Text ??= Encoding.UTF8.GetString(Bytes(decoded));
                continue;
            }

            decoded.Write("\r\n\r\n"u8);
            As2Headers fields = MimeEntity.Read(decoded, 0, decoded.Length, limits).Headers;
            OriginalMessageId = fields["Original-Message-ID"];
            Disposition = fields["Disposition"] is { } d ? As2Disposition.Parse(d) : null;
            if (MessageIntegrityCheck.TryParse(fields["Received-content-MIC"], out MessageIntegrityCheck? mic))
            {
                ReceivedContentMic = mic;
            }
        }
    }

    private static byte[] Bytes(Stream stream)
    {
        stream.Position = 0;
        byte[] bytes = new byte[stream.Length];
        stream.ReadExactly(bytes);
        return bytes;
    }

    private void Check(As2SentMessage sent)
    {
        if (Disposition is null)
        {
            throw new TransferProtocolException("The receipt has no readable disposition.");
        }

        // RFC 4130 §5.3.3: angle brackets are not part of the value.
        if (OriginalMessageId is null || OriginalMessageId.Trim().Trim('<', '>') != sent.MessageId.Trim().Trim('<', '>'))
        {
            throw new TransferProtocolException("The receipt is for another message.");
        }

        if (sent.Receipt == As2ReceiptRequest.SignedReceipt && !IsSigned)
        {
            throw new PermissionDeniedException("A signed receipt was required and this one is not signed.");
        }

        if (!Disposition.IsSuccess)
        {
            throw new UploadRejectedException("The partner did not accept the message: " + Disposition.Description);
        }

        if (ReceivedContentMic is null ? sent.Receipt == As2ReceiptRequest.SignedReceipt : !ReceivedContentMic.Matches(sent.Mic))
        {
            throw new TransferProtocolException("The receipt's integrity check does not match what was sent.");
        }
    }

    internal static async Task<As2OutgoingMessage> BuildAsync(
        As2IncomingMessage message, As2Identity identity, As2Settings settings, CancellationToken cancellationToken)
    {
        var spools = new Spools(settings);
        try
        {
            string boundary = "as2-report-" + As2MessageBuilder.NewMessageId().AsSpan(1, 32).ToString();
            string recipient = "rfc822; " + As2Name.Format(identity.Name);
            var text = new StringBuilder()
                .Append("--").Append(boundary).Append("\r\n")
                .Append("Content-Type: text/plain; charset=us-ascii\r\nContent-Transfer-Encoding: 7bit\r\n\r\n")
                .Append(message.IsAccepted ? "The message was received and processed." : "The message was received but could not be processed.")
                .Append("\r\n--").Append(boundary).Append("\r\n")
                .Append("Content-Type: message/disposition-notification\r\nContent-Transfer-Encoding: 7bit\r\n\r\n")
                .Append("Reporting-UA: RecursiveAI.OneFileTransfer\r\n")
                .Append("Original-Recipient: ").Append(recipient).Append("\r\n")
                .Append("Final-Recipient: ").Append(recipient).Append("\r\n")
                .Append("Original-Message-ID: ").Append(message.MessageId).Append("\r\n")
                .Append("Disposition: ").Append(message.Disposition).Append("\r\n");
            if (message.Mic is { } mic)
            {
                text.Append("Received-content-MIC: ").Append(mic).Append("\r\n");
            }

            text.Append("\r\n--").Append(boundary).Append("--\r\n");
            var headers = new As2Headers();
            headers.Add("Content-Type", $"multipart/report; report-type=disposition-notification; boundary=\"{boundary}\"");
            var entity = new Composed(headers, new MemoryStream(Encoding.UTF8.GetBytes(text.ToString()), writable: false));

            // RFC 4130 §7.3.1: a signed receipt that was asked for is signed even when it reports a failure.
            if (message.ReceiptRequest is { IsSigned: true } request)
            {
                As2DigestAlgorithm digest = request.Digest ?? As2DigestAlgorithm.Sha256;
                (entity, _) = await As2MessageBuilder.SignAsync(entity, identity, digest, settings, cancellationToken).ConfigureAwait(false);
            }

            string messageId = As2MessageBuilder.NewMessageId();
            As2Headers envelope = As2MessageBuilder.Envelope(
                identity.Name, message.Partner.Name, messageId, "Message disposition notification", settings.TimeProvider.GetUtcNow());
            return As2MessageBuilder.Finish(envelope, entity, messageId, spools);
        }
        catch
        {
            spools.Dispose();
            throw;
        }
    }
}
