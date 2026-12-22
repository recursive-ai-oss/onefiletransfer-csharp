using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.Wire.Cms;

namespace RecursiveAI.OneFileTransfer.As2;

/// <summary>One file to send.</summary>
public sealed class As2Attachment
{
    /// <summary>The content, read once from its current position while the message is built. It stays the caller's to dispose.</summary>
    public required Stream Content { get; init; }

    /// <summary>The file name to preserve, or null. It travels in Content-Disposition.</summary>
    public string? FileName { get; init; }

    /// <summary>The media type, such as <c>application/edi-x12</c>. Text is sent as it is: supply it with CRLF line ends.</summary>
    public string ContentType { get; init; } = "application/octet-stream";
}

/// <summary>Per-message choices.</summary>
public sealed record As2MessageOptions
{
    /// <summary>The Subject header.</summary>
    public string Subject { get; init; } = "AS2 message";

    /// <summary>
    /// The Message-ID, angle brackets included, for resending a message under its first ID. Null makes a new random one.
    /// </summary>
    public string? MessageId { get; init; }
}

/// <summary>What a sender keeps to check the receipt, also when it arrives much later.</summary>
/// <param name="MessageId">The Message-ID as sent.</param>
/// <param name="PartnerName">The partner's AS2 name.</param>
/// <param name="Receipt">The receipt that was asked for.</param>
/// <param name="Mic">The integrity check the receipt has to return.</param>
public sealed record As2SentMessage(string MessageId, string PartnerName, As2ReceiptRequest Receipt, MessageIntegrityCheck Mic);

/// <summary>A message or receipt ready to post: HTTP headers and body. Disposing it removes its temporary content.</summary>
public sealed class As2OutgoingMessage : IDisposable
{
    private readonly Spools _spools;

    internal As2OutgoingMessage(As2Headers headers, Stream content, string messageId, Spools spools)
    {
        Headers = headers;
        Content = content;
        MessageId = messageId;
        _spools = spools;
    }

    /// <summary>The HTTP headers. Content-Length is that of <see cref="Content"/>.</summary>
    public As2Headers Headers { get; }

    /// <summary>The body: seekable, positioned at the start. Rewind it to send again.</summary>
    public Stream Content { get; }

    /// <summary>The Message-ID.</summary>
    public string MessageId { get; }

    /// <summary>What to keep for checking the receipt; null when this is itself a receipt.</summary>
    public As2SentMessage? Sent { get; internal init; }

    /// <inheritdoc/>
    public void Dispose() => _spools.Dispose();
}

/// <summary>A MIME entity being composed: its headers and its body.</summary>
internal sealed record Composed(As2Headers Headers, Stream Body)
{
    public Stream Serialize() => new ConcatStream(new MemoryStream(Headers.ToMimeBytes(), writable: false), Body);
}

/// <summary>
/// Builds AS2 messages: payload, then compression, signature and encryption as the partner profile says (RFC 4130 §4,
/// RFC 5402 §3).
/// </summary>
public static class As2MessageBuilder
{
    /// <summary>
    /// Builds a message. Content is streamed through temporary storage, so memory does not grow with it, except with AES-GCM
    /// (bounded by <see cref="As2Limits.MaxAuthenticatedEncryptionBytes"/>). Temporary disk use is a few times the content.
    /// </summary>
    /// <param name="identity">Our side.</param>
    /// <param name="partner">The receiver's profile.</param>
    /// <param name="attachments">One file, or several sent as multipart/related (RFC 6362).</param>
    /// <param name="options">Subject and Message-ID.</param>
    /// <param name="settings">Limits, temporary storage and clock.</param>
    /// <param name="cancellationToken">Cancels the build.</param>
    /// <returns>The message, which the caller disposes.</returns>
    /// <exception cref="AuthenticationFailedException">No certificate of ours, or of the partner, is valid now.</exception>
    /// <exception cref="OperationNotSupportedException">The profile asks to encrypt with Triple DES.</exception>
    /// <exception cref="LimitExceededException">The content is over a limit.</exception>
    public static async Task<As2OutgoingMessage> BuildAsync(
        As2Identity identity,
        As2Partner partner,
        IReadOnlyList<As2Attachment> attachments,
        As2MessageOptions? options = null,
        As2Settings? settings = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(identity);
        ArgumentNullException.ThrowIfNull(partner);
        ArgumentNullException.ThrowIfNull(attachments);
        options ??= new As2MessageOptions();
        settings ??= As2Settings.Default;
        if (attachments.Count == 0 || attachments.Count > settings.Limits.MaxParts)
        {
            throw new ArgumentException("A message carries at least one attachment and no more than the part limit.", nameof(attachments));
        }

        if (partner.Encrypt && partner.Cipher == As2ContentCipher.TripleDesCbc)
        {
            throw new OperationNotSupportedException("Triple DES is only read; choose an AES cipher to send.");
        }

        var spools = new Spools(settings);
        try
        {
            Composed payload = await PayloadAsync(attachments, spools, cancellationToken).ConfigureAwait(false);
            Composed entity = payload;
            if (partner.Compression == As2Compression.BeforeSigning)
            {
                entity = await CompressAsync(entity, spools, cancellationToken).ConfigureAwait(false);
            }

            MessageIntegrityCheck? mic = null;
            if (partner.Sign)
            {
                (entity, mic) = await SignAsync(entity, identity, partner.Digest, settings, cancellationToken).ConfigureAwait(false);
            }

            if (partner.Compression == As2Compression.AfterSigning)
            {
                entity = await CompressAsync(entity, spools, cancellationToken).ConfigureAwait(false);
            }

            if (mic is null)
            {
                // Unsigned: over headers and content when encrypted or compressed (RFC 4130 §7.3.1, RFC 5402 §4.2 and §4.3);
                // over the content alone when neither (RFC 4130 §7.3.1).
                Stream covered = partner.Encrypt || partner.Compression != As2Compression.None ? payload.Serialize() : payload.Body;
                covered.Position = 0;
                mic = new MessageIntegrityCheck(partner.Digest, await As2Algorithms.HashAsync(partner.Digest, covered, cancellationToken).ConfigureAwait(false));
            }

            if (partner.Encrypt)
            {
                entity = await EncryptAsync(entity, partner, spools, cancellationToken).ConfigureAwait(false);
            }

            DateTimeOffset now = settings.TimeProvider.GetUtcNow();
            string messageId = options.MessageId ?? NewMessageId();
            As2Headers headers = Envelope(identity.Name, partner.Name, messageId, options.Subject, now);
            if (attachments.Count > 1)
            {
                headers.Add("EDIINT-Features", "multiple-attachments");
            }

            if (partner.Receipt != As2ReceiptRequest.None)
            {
                headers.Add("Disposition-Notification-To", identity.MailAddress);
                if (partner.Receipt == As2ReceiptRequest.SignedReceipt)
                {
                    headers.Add(
                        "Disposition-Notification-Options",
                        "signed-receipt-protocol=required,pkcs7-signature; signed-receipt-micalg=optional," + As2Algorithms.Name(partner.Digest));
                }

                if (partner.AsynchronousReceiptUrl is { } url)
                {
                    headers.Add("Receipt-Delivery-Option", url.AbsoluteUri);
                }
            }

            (As2Headers all, Stream body) = Outer(headers, entity);
            return new As2OutgoingMessage(all, body, messageId, spools) { Sent = new As2SentMessage(messageId, partner.Name, partner.Receipt, mic) };
        }
        catch
        {
            spools.Dispose();
            throw;
        }
    }

    internal static string NewMessageId() => "<" + Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16)) + "@onefiletransfer.invalid>";

    internal static As2Headers Envelope(string from, string to, string messageId, string subject, DateTimeOffset now)
    {
        var headers = new As2Headers();
        headers.Add("AS2-Version", "1.2");
        headers.Add("AS2-From", As2Name.Format(from));
        headers.Add("AS2-To", As2Name.Format(to));
        headers.Add("Message-ID", messageId);
        headers.Add("Subject", subject);
        headers.Add("Date", now.UtcDateTime.ToString("r", CultureInfo.InvariantCulture));
        headers.Add("MIME-Version", "1.0");
        return headers;
    }

    internal static (As2Headers Headers, Stream Content) Outer(As2Headers headers, Composed entity)
    {
        foreach ((string name, string value) in entity.Headers)
        {
            // HTTP carries binary, so the outermost entity needs no transfer encoding (RFC 4130 §5.2.1).
            if (!name.Equals("Content-Transfer-Encoding", StringComparison.OrdinalIgnoreCase))
            {
                headers.Add(name, value);
            }
        }

        entity.Body.Position = 0;
        headers.Add("Content-Length", entity.Body.Length.ToString(CultureInfo.InvariantCulture));
        return (headers, entity.Body);
    }

    private static Composed Leaf(string contentType, string? fileName, Stream body, string? contentId = null)
    {
        var headers = new As2Headers();
        headers.Add("Content-Type", contentType);
        headers.Add("Content-Transfer-Encoding", "binary");
        if (contentId is not null)
        {
            headers.Add("Content-ID", contentId);
        }

        if (fileName is not null)
        {
            headers.Add("Content-Disposition", "attachment; " + MimeValue.Parameter("filename", fileName));
        }

        return new Composed(headers, body);
    }

    private static async Task<Composed> PayloadAsync(IReadOnlyList<As2Attachment> attachments, Spools spools, CancellationToken cancellationToken)
    {
        long limit = spools.Settings.Limits.MaxContentBytes;
        if (attachments.Count == 1)
        {
            As2Attachment only = attachments[0];
            SpoolStream content = await spools.CopyAsync(only.Content, limit, cancellationToken).ConfigureAwait(false);
            return Leaf(only.ContentType, only.FileName, content);
        }

        // RFC 6362 §2: multipart/related, the first attachment being the root.
        string boundary = NewBoundary();
        SpoolStream body = spools.New(limit);
        for (int i = 0; i < attachments.Count; i++)
        {
            As2Attachment a = attachments[i];
            Composed part = Leaf(a.ContentType, a.FileName, Stream.Null, $"<part{i + 1}@onefiletransfer.invalid>");
            await body.WriteAsync(Encoding.ASCII.GetBytes((i == 0 ? "--" : "\r\n--") + boundary + "\r\n"), cancellationToken).ConfigureAwait(false);
            await body.WriteAsync(part.Headers.ToMimeBytes(), cancellationToken).ConfigureAwait(false);
            await a.Content.CopyToAsync(body, cancellationToken).ConfigureAwait(false);
        }

        await body.WriteAsync(Encoding.ASCII.GetBytes("\r\n--" + boundary + "--\r\n"), cancellationToken).ConfigureAwait(false);
        var headers = new As2Headers();
        string type = MimeValue.Parse(attachments[0].ContentType).Value;
        headers.Add("Content-Type", $"multipart/related; boundary=\"{boundary}\"; type=\"{type}\"; start=\"<part1@onefiletransfer.invalid>\"");
        return new Composed(headers, body);
    }

    private static string NewBoundary() => "as2-" + Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(18));

    private static async Task<Composed> CompressAsync(Composed entity, Spools spools, CancellationToken cancellationToken)
    {
        SpoolStream output = spools.New();
        Stream input = entity.Serialize();
        await CmsLayers.CompressAsync(input, output, cancellationToken).ConfigureAwait(false);
        return Pkcs7("compressed-data", "smime.p7z", output);
    }

    private static Composed Pkcs7(string smimeType, string fileName, Stream body)
    {
        var headers = new As2Headers();
        headers.Add("Content-Type", $"application/pkcs7-mime; smime-type={smimeType}; name={fileName}");
        headers.Add("Content-Transfer-Encoding", "binary");
        headers.Add("Content-Disposition", $"attachment; filename={fileName}");
        return new Composed(headers, body);
    }

    /// <summary>multipart/signed with a detached signature (RFC 1847 §2.1, RFC 8551 §3.5.3).</summary>
    internal static async Task<(Composed Entity, MessageIntegrityCheck Mic)> SignAsync(
        Composed entity, As2Identity identity, As2DigestAlgorithm digest, As2Settings settings, CancellationToken cancellationToken)
    {
        DateTimeOffset now = settings.TimeProvider.GetUtcNow();
        As2KeyPair pair = identity.Keys.FirstOrDefault(k => k.IsValidAt(now))
            ?? throw new AuthenticationFailedException("None of our certificates is valid now.");
        Stream content = entity.Serialize();
        byte[] hash = await As2Algorithms.HashAsync(digest, content, cancellationToken).ConfigureAwait(false);
        CmsSignerSpec signer = pair.Signer(digest, out IDisposable key);
        byte[] signature;
        using (key)
        {
            signature = SignedData.CreateDetachedFromDigest(
                hash,
                As2Algorithms.Oid(digest),
                [signer.With(now, [])],
                new SignedDataOptions { Detached = true, Policy = As2Algorithms.SigningPolicy(digest) }).Encoded.ToArray();
        }

        string boundary = NewBoundary();
        string tail = "\r\n--" + boundary + "\r\n"
            + "Content-Type: application/pkcs7-signature; name=smime.p7s; smime-type=signed-data\r\n"
            + "Content-Transfer-Encoding: base64\r\n"
            + "Content-Disposition: attachment; filename=smime.p7s\r\n\r\n"
            + Convert.ToBase64String(signature, Base64FormattingOptions.InsertLineBreaks)
            + "\r\n--" + boundary + "--\r\n";
        var body = new ConcatStream(
            new MemoryStream(Encoding.ASCII.GetBytes("--" + boundary + "\r\n"), writable: false),
            content,
            new MemoryStream(Encoding.ASCII.GetBytes(tail), writable: false));
        var headers = new As2Headers();
        headers.Add("Content-Type", $"multipart/signed; protocol=\"application/pkcs7-signature\"; micalg={As2Algorithms.Name(digest)}; boundary=\"{boundary}\"");
        return (new Composed(headers, body), new MessageIntegrityCheck(digest, hash));
    }

    private static async Task<Composed> EncryptAsync(Composed entity, As2Partner partner, Spools spools, CancellationToken cancellationToken)
    {
        As2Settings settings = spools.Settings;
        DateTimeOffset now = settings.TimeProvider.GetUtcNow();
        IReadOnlyList<System.Security.Cryptography.X509Certificates.X509Certificate2> candidates =
            partner.EncryptionCertificates.Count > 0 ? partner.EncryptionCertificates : partner.SigningCertificates;
        Certificate certificate = candidates.Select(c => Certificate.Parse(c.RawData)).FirstOrDefault(c => now >= c.NotBefore && now <= c.NotAfter)
            ?? throw new AuthenticationFailedException("None of the partner's encryption certificates is valid now.");
        bool rsa = certificate.PublicKey.Algorithm.Oid is "1.2.840.113549.1.1.1" or "1.2.840.113549.1.1.10";
        CmsRecipient recipient = rsa
            ? CmsRecipient.KeyTransport(certificate, partner.KeyTransport == As2KeyTransport.Pkcs1V15 ? KeyTransportScheme.Pkcs1V15 : KeyTransportScheme.OaepSha256)
            : CmsRecipient.KeyAgreement(certificate);
        var options = new CmsEncryptOptions
        {
            ContentEncryption = As2Algorithms.Oid(partner.Cipher),
            AllowLegacy = partner.KeyTransport == As2KeyTransport.Pkcs1V15,
        };
        SpoolStream output = spools.New();
        Stream input = entity.Serialize();
        if (As2Algorithms.IsAuthenticated(partner.Cipher))
        {
            await AuthEnvelopedData.EncryptStreamAsync(
                input, output, [recipient], options, new CmsLimits { MaxContentBytes = settings.Limits.MaxAuthenticatedEncryptionBytes }, cancellationToken).ConfigureAwait(false);
            return Pkcs7("authEnveloped-data", "smime.p7m", output);
        }

        await EnvelopedData.EncryptStreamAsync(input, output, [recipient], options, cancellationToken).ConfigureAwait(false);
        return Pkcs7("enveloped-data", "smime.p7m", output);
    }

    internal static As2OutgoingMessage Finish(As2Headers headers, Composed entity, string messageId, Spools spools)
    {
        (As2Headers all, Stream content) = Outer(headers, entity);
        return new As2OutgoingMessage(all, content, messageId, spools);
    }
}
