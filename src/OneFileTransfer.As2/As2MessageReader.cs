using System.Text;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.Wire.Cms;

namespace RecursiveAI.OneFileTransfer.As2;

/// <summary>One file received.</summary>
public sealed class As2ReceivedAttachment
{
    internal As2ReceivedAttachment(As2Headers headers, string contentType, string? fileName, Stream content)
    {
        Headers = headers;
        ContentType = contentType;
        FileName = fileName;
        Content = content;
    }

    /// <summary>The headers of the entity or part.</summary>
    public As2Headers Headers { get; }

    /// <summary>The media type, without parameters.</summary>
    public string ContentType { get; }

    /// <summary>
    /// The file name the sender gave, exactly as given, or null. It is the peer's text: it can hold directory separators or
    /// <c>..</c>, so resolve it through the user's session before it names anything.
    /// </summary>
    public string? FileName { get; }

    /// <summary>
    /// The content with any transfer encoding removed: seekable, valid until the message is disposed. Attachments share storage,
    /// so read them one at a time.
    /// </summary>
    public Stream Content { get; }
}

/// <summary>What a sender asked for in the way of a receipt.</summary>
public sealed class As2IncomingReceiptRequest
{
    internal As2IncomingReceiptRequest(bool signed, As2DigestAlgorithm? digest, Uri? deliveryUrl, As2Disposition? unsupported)
    {
        IsSigned = signed;
        Digest = digest;
        DeliveryUrl = deliveryUrl;
        Unsupported = unsupported;
    }

    /// <summary>Whether a signed receipt was asked for.</summary>
    public bool IsSigned { get; }

    /// <summary>The first requested MIC algorithm the partner profile allows, or null.</summary>
    public As2DigestAlgorithm? Digest { get; }

    /// <summary>
    /// Where to post the receipt, when not in the response. It comes from the message, which may not be authentic: compare it
    /// with what the partner agreed to before connecting to it.
    /// </summary>
    public Uri? DeliveryUrl { get; }

    internal As2Disposition? Unsupported { get; }

    internal static As2IncomingReceiptRequest? Read(As2Headers headers, As2Partner partner)
    {
        if (headers["Disposition-Notification-To"] is null)
        {
            return null;
        }

        bool signed = false;
        As2DigestAlgorithm? digest = null;
        As2Disposition? unsupported = null;
        foreach (string parameter in (headers["Disposition-Notification-Options"] ?? string.Empty).Split(';', StringSplitOptions.TrimEntries))
        {
            int equals = parameter.IndexOf('=', StringComparison.Ordinal);
            if (equals < 0)
            {
                continue;
            }

            string name = parameter[..equals].Trim().ToUpperInvariant();
            string[] values = parameter[(equals + 1)..].Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);
            if (values.Length < 2)
            {
                continue;
            }

            bool required = values[0].Equals("required", StringComparison.OrdinalIgnoreCase);
            if (name == "SIGNED-RECEIPT-PROTOCOL")
            {
                signed = values.Skip(1).Any(static v => v.Equals("pkcs7-signature", StringComparison.OrdinalIgnoreCase));
                if (!signed && required)
                {
                    unsupported ??= As2Disposition.UnsupportedFormat;
                }
            }
            else if (name == "SIGNED-RECEIPT-MICALG")
            {
                foreach (string value in values.Skip(1))
                {
                    if (As2Algorithms.FromName(value) is { } d && partner.AllowedDigests.Contains(d))
                    {
                        digest = d;
                        break;
                    }
                }

                if (digest is null && required)
                {
                    unsupported ??= As2Disposition.UnsupportedMicAlgorithms;
                }
            }
        }

        Uri? url = null;
        if (headers["Receipt-Delivery-Option"] is { } option)
        {
            _ = Uri.TryCreate(option.Trim(), UriKind.Absolute, out url);
        }

        return new As2IncomingReceiptRequest(signed, digest, url, unsupported);
    }
}

/// <summary>
/// An incoming message after every layer has been opened and checked. When it is refused there are no attachments, and
/// <see cref="CreateReceiptAsync"/> says why. Disposing it removes its temporary content.
/// </summary>
public sealed class As2IncomingMessage : IDisposable
{
    private readonly As2Identity _identity;
    private readonly Spools _spools;

    internal As2IncomingMessage(As2Identity identity, As2Partner partner, string messageId, Spools spools)
    {
        _identity = identity;
        _spools = spools;
        Partner = partner;
        MessageId = messageId;
    }

    /// <summary>The sender's profile, chosen by AS2-From. Only an accepted signed message proves the sender is that partner.</summary>
    public As2Partner Partner { get; }

    /// <summary>The Message-ID exactly as received. Duplicate detection keys on it together with the partner.</summary>
    public string MessageId { get; }

    /// <summary>The disposition to report.</summary>
    public As2Disposition Disposition { get; internal set; } = As2Disposition.Processed;

    /// <summary>Why the message was refused; null when it was accepted.</summary>
    public FileTransferException? Failure { get; internal set; }

    /// <summary>Whether every check passed. Nothing has been received otherwise.</summary>
    public bool IsAccepted => Failure is null;

    /// <summary>The files; empty when the message is refused.</summary>
    public IReadOnlyList<As2ReceivedAttachment> Attachments { get; internal set; } = [];

    /// <summary>The integrity check of what arrived, when it could be computed.</summary>
    public MessageIntegrityCheck? Mic { get; internal set; }

    /// <summary>Whether a signature was verified or refused.</summary>
    public bool WasSigned { get; internal set; }

    /// <summary>
    /// A SHA-256 digest, in lower-case hexadecimal, of the bytes each verified signature covers: the signed attributes, which
    /// normally hold the content's digest and the signing time, or the content itself when there are none. Empty for an unsigned
    /// message. The Message-ID is covered by no signature, so this is what recognises a signed message received before under
    /// any Message-ID. A signer that sends no signing time gives identical content the same digest every time.
    /// </summary>
    public IReadOnlyList<string> SignatureDigests { get; internal set; } = [];

    internal bool IsSignatureVerified { get; set; }

    internal bool IsCbc { get; set; }

    internal bool IsSignedEntityWhole { get; set; }

    internal bool IsDecrypted { get; set; }

    internal bool IsUnvouchedCbc => IsCbc && !IsSignatureVerified;

    /// <summary>Whether it arrived encrypted.</summary>
    public bool WasEncrypted { get; internal set; }

    /// <summary>Whether it arrived compressed.</summary>
    public bool WasCompressed { get; internal set; }

    /// <summary>The receipt asked for, or null.</summary>
    public As2IncomingReceiptRequest? ReceiptRequest { get; internal set; }

    /// <summary>
    /// Builds the receipt (RFC 4130 §7): signed when the sender asked for that, a failure included. It can be called when none
    /// was asked for, and then it is unsigned.
    /// </summary>
    /// <param name="cancellationToken">Cancels the build.</param>
    /// <exception cref="AuthenticationFailedException">A signed receipt is wanted and none of our certificates is valid now.</exception>
    public Task<As2OutgoingMessage> CreateReceiptAsync(CancellationToken cancellationToken = default) =>
        MessageDispositionNotification.BuildAsync(this, _identity, _spools.Settings, cancellationToken);

    /// <inheritdoc/>
    public void Dispose() => _spools.Dispose();
}

/// <summary>
/// Opens AS2 messages: decrypts, decompresses and verifies in whatever order they were applied, and holds the content back until
/// the whole message has passed.
/// </summary>
public static class As2MessageReader
{
    /// <summary>
    /// Reads one message. A message that can be attributed to a partner is returned even when it is refused, so that a receipt
    /// can be sent; see <see cref="As2IncomingMessage.IsAccepted"/>.
    /// </summary>
    /// <param name="identity">Our side.</param>
    /// <param name="partners">Finds the profile for an AS2-From name (case-sensitive), or returns null.</param>
    /// <param name="headers">The HTTP headers.</param>
    /// <param name="body">The HTTP body, read to its end.</param>
    /// <param name="settings">Limits, temporary storage and clock.</param>
    /// <param name="cancellationToken">Cancels reading.</param>
    /// <returns>The message, which the caller disposes.</returns>
    /// <exception cref="TransferProtocolException">AS2-From, AS2-To or Message-ID is missing or malformed.</exception>
    /// <exception cref="AuthenticationFailedException">The partner is unknown, or the message is not addressed to us.</exception>
    /// <exception cref="LimitExceededException">The body is larger than <see cref="As2Limits.MaxMessageBytes"/>.</exception>
    public static Task<As2IncomingMessage> ReadAsync(
        As2Identity identity,
        Func<string, As2Partner?> partners,
        As2Headers headers,
        Stream body,
        As2Settings? settings = null,
        CancellationToken cancellationToken = default) =>
        ReadAsync(identity, partners, headers, body, settings, null, null, null, cancellationToken);

    // The server's own entry: beforeOpening runs once the message has arrived and before any of it is decrypted or verified,
    // so that a sender who is slow to send holds up nobody's turn.
    internal static async Task<As2IncomingMessage> ReadAsync(
        As2Identity identity,
        Func<string, As2Partner?> partners,
        As2Headers headers,
        Stream body,
        As2Settings? settings,
        Func<Task>? beforeOpening,
        UnverifiedSpace.Share? share,
        CancellationTokenSource? receiving,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(identity);
        ArgumentNullException.ThrowIfNull(partners);
        ArgumentNullException.ThrowIfNull(headers);
        ArgumentNullException.ThrowIfNull(body);
        settings ??= As2Settings.Default;
        if (!As2Name.TryParse(headers["AS2-From"], out string from) || !As2Name.TryParse(headers["AS2-To"], out string to))
        {
            throw new TransferProtocolException("The AS2-From or AS2-To header is missing or malformed.");
        }

        string? messageId = headers["Message-ID"]?.Trim();
        if (string.IsNullOrEmpty(messageId) || messageId.Length > 998)
        {
            throw new TransferProtocolException("The Message-ID header is missing or too long.");
        }

        if (to != identity.Name || partners(from) is not { } partner || partner.Name != from)
        {
            throw new AuthenticationFailedException("No trading relationship exists for these AS2 names.");
        }

        var spools = new Spools(settings, share);
        try
        {
            var message = new As2IncomingMessage(identity, partner, messageId, spools)
            {
                ReceiptRequest = As2IncomingReceiptRequest.Read(headers, partner),
            };
            SpoolStream received;
            try
            {
                received = await spools.CopyAsync(
                    body, settings.Limits.MaxMessageBytes, receiving?.Token ?? cancellationToken).ConfigureAwait(false);
            }
            catch (LimitExceededException e) when (share is { IsFull: true })
            {
                throw new NoRoomException(e);
            }

            if (beforeOpening is not null)
            {
                await beforeOpening().ConfigureAwait(false);
            }

            try
            {
                await OpenAsync(message, identity, new MimeEntity(headers, received, 0, 0, received.Length), received.Length, spools, cancellationToken).ConfigureAwait(false);
            }
            // No room is no verdict on the message. Once it has been decrypted under unvouched CBC, though, running out of room
            // says that the padding was good, and is answered like anything else.
            catch (Exception e) when (e is not OperationCanceledException
                && share is { IsFull: true } && !(message.IsUnvouchedCbc && message.IsDecrypted))
            {
                throw new NoRoomException(e);
            }
            // Under unvouched CBC nothing may escape: a server's error response would tell bad padding from good as well as a receipt.
            catch (Exception e) when (e is not OperationCanceledException
                && (message.IsUnvouchedCbc || e is Refusal or TransferProtocolException or LimitExceededException or FormatException))
            {
                Refusal refusal = e switch
                {
                    Refusal r => r,
                    LimitExceededException limit => new Refusal(As2Disposition.UnexpectedProcessingError, limit),
                    TransferProtocolException protocol => new Refusal(As2Disposition.UnexpectedProcessingError, protocol),
                    IOException or UnauthorizedAccessException =>
                        new Refusal(As2Disposition.UnexpectedProcessingError, new RemoteStorageException("Temporary storage failed.", e)),
                    _ => Refusal.Malformed("The message is malformed.", e),
                };
                message.Disposition = refusal.Disposition;

                // CBC has no integrity of its own. Until a signature has vouched for the plaintext, a receipt must not tell bad
                // padding from anything that can go wrong once the padding was good, or it would decrypt captured messages one
                // probe at a time. Failure keeps the true reason.
                if (message.IsUnvouchedCbc)
                {
                    message.Mic = null;
                    bool aboutSignature = refusal.Disposition == As2Disposition.IntegrityCheckFailed
                        || refusal.Disposition == As2Disposition.AuthenticationFailed;
                    if (!(aboutSignature && message.IsSignedEntityWhole))
                    {
                        message.Disposition = As2Disposition.DecryptionFailed;
                    }
                }

                message.Failure = refusal.Failure;
                message.Attachments = [];
            }

            return message;
        }
        catch
        {
            spools.Dispose();
            throw;
        }
    }

    private static async Task OpenAsync(
        As2IncomingMessage message, As2Identity identity, MimeEntity entity, long received, Spools spools, CancellationToken cancellationToken)
    {
        As2Partner partner = message.Partner;
        As2Settings settings = spools.Settings;
        bool outermost = true;

        // Each kind of layer may appear once, which also bounds the nesting.
        while (true)
        {
            string type = entity.ContentType.Value;

            // An outer layer that is not encryption already breaks a profile that requires it: refused before anything is
            // verified or expanded.
            if (outermost && partner.RequireEncrypted && type is not ("application/pkcs7-mime" or "application/x-pkcs7-mime"))
            {
                throw Refusal.Insufficient("The partner profile requires encryption.");
            }

            if (type == "multipart/signed")
            {
                Once(message.WasSigned);
                message.WasSigned = true;
                (entity, message.Mic, Refusal? signature, message.SignatureDigests) =
                    await As2Signatures.VerifyDetachedAsync(entity, partner, spools, cancellationToken).ConfigureAwait(false);
                // The closing boundary of this entity is the last thing in the decrypted data, so no choice of padding leaves it
                // whole by accident. A CMS wrapper in between states its own length, which whoever forged it chose.
                message.IsSignedEntityWhole = !message.WasCompressed;
                Verified(message, signature, spools);
            }
            else if (type is "application/pkcs7-mime" or "application/x-pkcs7-mime")
            {
                Stream cms = await DecodedAsync(entity, spools, cancellationToken).ConfigureAwait(false);
                SpoolStream content = spools.New(settings.Limits.MaxContentBytes);
                string contentType = CmsLayers.ContentType(cms);
                if (outermost && partner.RequireEncrypted && contentType is not (CmsOids.EnvelopedData or CmsOids.AuthEnvelopedData))
                {
                    throw Refusal.Insufficient("The partner profile requires encryption.");
                }

                switch (contentType)
                {
                    case CmsOids.EnvelopedData or CmsOids.AuthEnvelopedData:
                        // RFC 4130 §4.2 and RFC 5402 §3: encryption is always the last thing applied.
                        if (!outermost)
                        {
                            throw Refusal.Malformed("Encryption is not the outermost layer.");
                        }

                        message.WasEncrypted = true;
                        await DecryptAsync(message, cms, content, identity, settings, cancellationToken).ConfigureAwait(false);
                        message.IsDecrypted = true;
                        break;
                    case CmsOids.CompressedData:
                        Once(message.WasCompressed);
                        message.WasCompressed = true;
                        // Only a verified signature lets a message write much more than it brought.
                        As2Limits limits = settings.Limits;
                        long bound = message.IsSignatureVerified
                            ? limits.MaxContentBytes
                            : Math.Min(limits.MaxContentBytes, Math.Max(
                                limits.UnverifiedExpansionAllowanceBytes,
                                received > long.MaxValue / Math.Max(1, limits.MaxUnverifiedExpansionRatio)
                                    ? long.MaxValue
                                    : received * limits.MaxUnverifiedExpansionRatio));
                        await DecompressAsync(cms, content, bound, cancellationToken).ConfigureAwait(false);
                        CmsLayers.RequireWhole(cms);
                        break;
                    case CmsOids.SignedData:
                        Once(message.WasSigned);
                        message.WasSigned = true;
                        SignedDataReport report = SignedData.VerifyStream(cms, content, As2Signatures.Options(partner));
                        As2DigestAlgorithm digest = As2Signatures.DigestOf([.. report.Signers.Select(static s => s.Signer)]);
                        content.Position = 0;
                        message.Mic = new MessageIntegrityCheck(digest, await As2Algorithms.HashAsync(digest, content, cancellationToken).ConfigureAwait(false));
                        CmsLayers.RequireWhole(cms);
                        Verified(message, As2Signatures.Judge(report, partner, settings), spools);
                        content.Position = 0;
                        message.SignatureDigests = await As2Signatures.CoveredDigestsAsync(
                            report.Signers.Select(static s => s.Signer), content, cancellationToken).ConfigureAwait(false);
                        break;
                    default:
                        throw Refusal.Malformed("The CMS content type is not one AS2 uses.");
                }

                entity = MimeEntity.Read(content, 0, content.Length, settings.Limits);
            }
            else
            {
                break;
            }

            outermost = false;
        }

        if (!message.WasSigned)
        {
            // RFC 4130 §7.3.1 and RFC 5402 §4: with headers when encrypted or compressed, the content alone when neither.
            As2DigestAlgorithm digest = message.ReceiptRequest?.Digest ?? partner.Digest;
            Stream covered = message.WasEncrypted || message.WasCompressed ? entity.Whole() : entity.Body();
            message.Mic = new MessageIntegrityCheck(digest, await As2Algorithms.HashAsync(digest, covered, cancellationToken).ConfigureAwait(false));
        }

        if (partner.RequireEncrypted && !message.WasEncrypted)
        {
            throw Refusal.Insufficient("The partner profile requires encryption.");
        }

        if (partner.RequireSigned && !message.WasSigned)
        {
            throw Refusal.Insufficient("The partner profile requires a signature.");
        }

        if (message.ReceiptRequest?.Unsupported is { } unsupported)
        {
            throw new Refusal(unsupported, new OperationNotSupportedException("The requested signed receipt cannot be produced."));
        }

        message.Attachments = await AttachmentsAsync(entity, spools, cancellationToken).ConfigureAwait(false);
    }

    private static void Verified(As2IncomingMessage message, Refusal? signature, Spools spools)
    {
        // Nothing more of a message is read once its signature has been refused.
        // A digest the profile does not allow is only reported for a signature that did verify.
        message.IsSignatureVerified = signature is null || signature.Disposition == As2Disposition.InsufficientMessageSecurity;
        if (message.IsSignatureVerified)
        {
            spools.Share?.Dispose();
        }

        if (signature is not null)
        {
            throw signature;
        }
    }

    private static void Once(bool already)
    {
        if (already)
        {
            throw Refusal.Malformed("A signature or compression layer appears twice.");
        }
    }

    private static async Task<Stream> DecodedAsync(MimeEntity entity, Spools spools, CancellationToken cancellationToken)
    {
        string? encoding = entity.Headers["Content-Transfer-Encoding"];
        if (TransferEncoding.IsIdentity(encoding))
        {
            return entity.Body();
        }

        SpoolStream decoded = spools.New(spools.Settings.Limits.MaxContentBytes);
        await TransferEncoding.DecodeAsync(encoding, entity.Body(), decoded, cancellationToken).ConfigureAwait(false);
        decoded.Position = 0;
        return decoded;
    }

    private static async Task DecryptAsync(
        As2IncomingMessage message, Stream cms, Stream output, As2Identity identity, As2Settings settings, CancellationToken cancellationToken)
    {
        As2Partner partner = message.Partner;
        bool authenticated = CmsLayers.ContentType(cms) == CmsOids.AuthEnvelopedData;
        if (As2Algorithms.CipherFromOid(CmsLayers.ContentCipher(cms)) is not { } cipher || !partner.AllowedCiphers.Contains(cipher))
        {
            throw Refusal.Insufficient("The message is encrypted with a cipher the partner profile does not allow.");
        }

        var options = new CmsDecryptOptions
        {
            AllowLegacyCiphers = partner.AllowedCiphers.Contains(As2ContentCipher.TripleDesCbc),
            Limits = authenticated ? new CmsLimits { MaxContentBytes = settings.Limits.MaxAuthenticatedEncryptionBytes } : CmsLimits.Default,
        };
        // From here a key is used on the data. This is set before decrypting, not after: the size limit on the output is
        // applied once the padding has been removed, so even that failure depends on the padding.
        message.IsCbc = !As2Algorithms.IsAuthenticated(cipher);
        foreach (As2KeyPair pair in identity.Keys)
        {
            cms.Position = 0;
            output.SetLength(0);
            CmsDecryptionKey decryption = pair.DecryptionKey(out IDisposable key);
            using (key)
            using (decryption)
            {
                try
                {
                    if (authenticated)
                    {
                        await AuthEnvelopedData.DecryptStreamAsync(cms, output, decryption, options, cancellationToken).ConfigureAwait(false);
                    }
                    else
                    {
                        await EnvelopedData.DecryptStreamAsync(cms, output, decryption, options, cancellationToken).ConfigureAwait(false);
                    }

                    output.Position = 0;
                    return;
                }
                catch (CmsParseException e) when (e.Error == CmsError.NoMatchingRecipient)
                {
                    // Encrypted to another of our certificates, perhaps.
                }
                catch (CmsParseException e)
                {
                    throw new Refusal(As2Disposition.DecryptionFailed, new TransferProtocolException("The message could not be decrypted.", e));
                }
                catch (OneCrypto.Policy.PolicyViolationException e)
                {
                    // The policy is applied before any key is.
                    message.IsCbc = false;
                    throw new Refusal(As2Disposition.InsufficientMessageSecurity, new PermissionDeniedException("The encryption is too weak to accept.", e));
                }
            }
        }

        throw new Refusal(As2Disposition.DecryptionFailed, new TransferProtocolException("The message is not encrypted to any of our certificates."));
    }

    private static async Task DecompressAsync(Stream cms, Stream output, long maxBytes, CancellationToken cancellationToken)
    {
        try
        {
            await CompressedData.DecompressStreamAsync(
                cms, output, new CmsLimits { MaxDecompressedBytes = maxBytes }, cancellationToken).ConfigureAwait(false);
            output.Position = 0;
        }
        catch (CmsParseException e)
        {
            FileTransferException failure = e.Error == CmsError.LimitExceeded
                ? new LimitExceededException("The decompressed content is over the limit.", e)
                : new TransferProtocolException("The content could not be decompressed.", e);
            throw new Refusal(As2Disposition.DecompressionFailed, failure);
        }
        catch (LimitExceededException e)
        {
            throw new Refusal(As2Disposition.DecompressionFailed, e);
        }
    }

    private static async Task<IReadOnlyList<As2ReceivedAttachment>> AttachmentsAsync(
        MimeEntity entity, Spools spools, CancellationToken cancellationToken)
    {
        MimeValue type = entity.ContentType;
        if (type.Value == "multipart/report")
        {
            throw Refusal.Malformed("The message is a receipt, not a payload.");
        }

        // RFC 6362 §2: several documents travel as multipart/related; older senders use multipart/mixed.
        List<MimeEntity> parts = type.Value is "multipart/related" or "multipart/mixed"
            ? await Multipart.SplitAsync(entity, type["boundary"], spools.Settings.Limits, cancellationToken).ConfigureAwait(false)
            : [entity];
        var attachments = new List<As2ReceivedAttachment>(parts.Count);
        foreach (MimeEntity part in parts)
        {
            Stream content = await DecodedAsync(part, spools, cancellationToken).ConfigureAwait(false);
            MimeValue partType = part.ContentType;
            string? fileName = part.Headers["Content-Disposition"] is { } disposition ? MimeValue.Parse(disposition)["filename"] : null;
            attachments.Add(new As2ReceivedAttachment(part.Headers, partType.Value, fileName ?? partType["name"], content));
        }

        return attachments;
    }
}
