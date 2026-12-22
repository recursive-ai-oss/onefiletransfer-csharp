using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.As2;
using static OneFileTransfer.Tests.As2.As2TestPartners;

namespace OneFileTransfer.Tests.As2;

internal static class As2Exchange
{
    public static readonly byte[] Edi = Encoding.ASCII.GetBytes(
        string.Concat(Enumerable.Repeat("ISA*00*          *00*          *ZZ*TEST~\r\n", 2000)));

    public static As2Attachment File(byte[] content, string? name = "order.edi", string type = "application/edi-x12") =>
        new() { Content = new MemoryStream(content), FileName = name, ContentType = type };

    public static byte[] Bytes(Stream stream)
    {
        var copy = new MemoryStream();
        stream.Position = 0;
        stream.CopyTo(copy);
        return copy.ToArray();
    }

    public static Task<As2OutgoingMessage> Build(As2Partner bob, As2Settings? settings = null, params As2Attachment[] files) =>
        As2MessageBuilder.BuildAsync(AliceIdentity, bob, files.Length == 0 ? [File(Edi)] : files, settings: settings);

    public static Task<As2IncomingMessage> Receive(
        As2Headers headers, byte[] body, As2Partner? alice = null, As2Settings? settings = null, As2Identity? bob = null)
    {
        alice ??= AlicePartner;
        return As2MessageReader.ReadAsync(bob ?? BobIdentity, n => n == alice.Name ? alice : null, headers, new MemoryStream(body), settings);
    }

    public static Task<MessageDispositionNotification> ReadReceipt(
        As2SentMessage sent, As2Headers headers, byte[] body, As2Partner? bob = null, As2Settings? settings = null) =>
        MessageDispositionNotification.ReadAsync(AliceIdentity, bob ?? BobPartner, sent, headers, new MemoryStream(body), settings);
}

public sealed class As2RoundTripTests
{
    public static TheoryData<bool, bool, As2Compression> Combinations()
    {
        var data = new TheoryData<bool, bool, As2Compression>();
        foreach (bool sign in new[] { false, true })
        {
            foreach (bool encrypt in new[] { false, true })
            {
                foreach (As2Compression compression in Enum.GetValues<As2Compression>())
                {
                    data.Add(sign, encrypt, compression);
                }
            }
        }

        return data;
    }

    [Theory]
    [MemberData(nameof(Combinations))]
    public async Task RoundTripsWithAMatchingMic(bool sign, bool encrypt, As2Compression compression)
    {
        As2Partner bob = BobPartner with { Sign = sign, Encrypt = encrypt, Compression = compression };
        As2Partner alice = AlicePartner with { RequireSigned = sign, RequireEncrypted = encrypt };
        using As2OutgoingMessage sent = await As2Exchange.Build(bob);
        using As2IncomingMessage received = await As2Exchange.Receive(sent.Headers, As2Exchange.Bytes(sent.Content), alice);

        Assert.Null(received.Failure);
        Assert.Equal(sign, received.WasSigned);
        Assert.Equal(encrypt, received.WasEncrypted);
        Assert.Equal(compression != As2Compression.None, received.WasCompressed);
        As2ReceivedAttachment file = Assert.Single(received.Attachments);
        Assert.Equal("order.edi", file.FileName);
        Assert.Equal("application/edi-x12", file.ContentType);
        Assert.Equal(As2Exchange.Edi, As2Exchange.Bytes(file.Content));
        Assert.True(sent.Sent!.Mic.Matches(received.Mic), $"{sent.Sent.Mic} != {received.Mic}");

        using As2OutgoingMessage receipt = await received.CreateReceiptAsync();
        MessageDispositionNotification mdn = await As2Exchange.ReadReceipt(sent.Sent, receipt.Headers, As2Exchange.Bytes(receipt.Content), bob);
        Assert.Null(mdn.Failure);
        Assert.True(mdn.IsSigned);
        Assert.True(mdn.ReceivedContentMic!.Matches(sent.Sent.Mic));
    }

    [Theory]
    [InlineData(As2ContentCipher.Aes128Cbc, As2DigestAlgorithm.Sha384, As2KeyTransport.OaepSha256, false)]
    [InlineData(As2ContentCipher.Aes256Gcm, As2DigestAlgorithm.Sha512, As2KeyTransport.OaepSha256, false)]
    [InlineData(As2ContentCipher.Aes192Cbc, As2DigestAlgorithm.Sha256, As2KeyTransport.Pkcs1V15, false)]
    [InlineData(As2ContentCipher.Aes256Cbc, As2DigestAlgorithm.Sha1, As2KeyTransport.Pkcs1V15, false)]
    [InlineData(As2ContentCipher.Aes256Cbc, As2DigestAlgorithm.Sha256, As2KeyTransport.OaepSha256, true)]
    public async Task RoundTripsEachAlgorithm(As2ContentCipher cipher, As2DigestAlgorithm digest, As2KeyTransport transport, bool elliptic)
    {
        var aliceCertificate = elliptic ? Certificate("alice-ec", elliptic: true) : AliceCertificate;
        var bobCertificate = elliptic ? Certificate("bob-ec", elliptic: true) : BobCertificate;
        As2Identity aliceIdentity = Identity(Alice, aliceCertificate);
        As2Partner bob = BobPartner with
        {
            SigningCertificates = [bobCertificate], Cipher = cipher, Digest = digest, KeyTransport = transport,
            AllowedDigests = [digest],
        };
        As2Partner alice = AlicePartner with { SigningCertificates = [aliceCertificate], AllowedDigests = [digest] };
        using As2OutgoingMessage sent = await As2MessageBuilder.BuildAsync(aliceIdentity, bob, [As2Exchange.File(As2Exchange.Edi)]);
        using As2IncomingMessage received = await As2Exchange.Receive(
            sent.Headers, As2Exchange.Bytes(sent.Content), alice, bob: Identity(Bob, bobCertificate));
        Assert.Null(received.Failure);
        Assert.True(sent.Sent!.Mic.Matches(received.Mic));

        using As2OutgoingMessage receipt = await received.CreateReceiptAsync();
        MessageDispositionNotification mdn = await MessageDispositionNotification.ReadAsync(
            aliceIdentity, bob, sent.Sent, receipt.Headers, new MemoryStream(As2Exchange.Bytes(receipt.Content)));
        Assert.Null(mdn.Failure);
    }

    // How users come by an elliptic-curve certificate and its key. Windows gives each a different kind of key handle.
    [Theory]
    [InlineData("made", null)]
    [InlineData("made", X509KeyUsageFlags.DigitalSignature)]
    [InlineData("pkcs12", X509KeyUsageFlags.DigitalSignature)]
    [InlineData("pkcs12-exportable", null)]
    [InlineData("pkcs12-exportable", X509KeyUsageFlags.DigitalSignature)]
    [InlineData("pem", null)]
    [InlineData("pem", X509KeyUsageFlags.DigitalSignature)]
    public async Task AnEllipticCurveKeyOpensWhatIsEncryptedToIt(string source, X509KeyUsageFlags? usage)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=bob-ec test certificate", key, HashAlgorithmName.SHA256);
        if (usage is { } flags)
        {
            request.CertificateExtensions.Add(new X509KeyUsageExtension(flags, true));
        }

        using X509Certificate2 made = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        using X509Certificate2 bobCertificate = source switch
        {
            "pkcs12" => X509CertificateLoader.LoadPkcs12(made.Export(X509ContentType.Pkcs12), null),
            "pkcs12-exportable" => X509CertificateLoader.LoadPkcs12(made.Export(X509ContentType.Pkcs12), null, X509KeyStorageFlags.Exportable),
            "pem" => X509Certificate2.CreateFromPem(made.ExportCertificatePem(), key.ExportPkcs8PrivateKeyPem()),
            _ => X509CertificateLoader.LoadCertificate(made.RawData).CopyWithPrivateKey(key),
        };

        As2Identity bobIdentity;
        try
        {
            bobIdentity = Identity(Bob, bobCertificate);
        }
        catch (ArgumentException refusal) when (source == "pkcs12" && !KeyCanBeExported(bobCertificate))
        {
            // Only a key that may not leave its store can be refused, and the refusal says what to do about it.
            Assert.Contains("X509KeyStorageFlags.Exportable", refusal.Message);
            return;
        }

        As2Partner bob = BobPartner with { SigningCertificates = [bobCertificate] };
        using As2OutgoingMessage sent = await As2MessageBuilder.BuildAsync(AliceIdentity, bob, [As2Exchange.File(As2Exchange.Edi)]);
        using As2IncomingMessage received = await As2Exchange.Receive(
            sent.Headers, As2Exchange.Bytes(sent.Content), AlicePartner, bob: bobIdentity);
        Assert.Null(received.Failure);
        Assert.Equal(As2Exchange.Edi, As2Exchange.Bytes(received.Attachments[0].Content));
    }

    private static bool KeyCanBeExported(X509Certificate2 certificate)
    {
        using ECDsa key = certificate.GetECDsaPrivateKey()!;
        try
        {
            CryptographicOperations.ZeroMemory(key.ExportParameters(includePrivateParameters: true).D);
            return true;
        }
        catch (CryptographicException)
        {
            return false;
        }
    }

    [Fact]
    public async Task CarriesSeveralAttachmentsAndTheirNames()
    {
        byte[] binary = [.. Enumerable.Range(0, 200_000).Select(i => (byte)(i * 31))];
        using As2OutgoingMessage sent = await As2Exchange.Build(
            BobPartner,
            null,
            As2Exchange.File(As2Exchange.Edi, "a \"quoted\" name.edi"),
            As2Exchange.File(binary, "r\u00e9sum\u00e9 \u65e5.pdf", "application/pdf"),
            As2Exchange.File([], null, "text/plain"));
        Assert.Equal("multiple-attachments", sent.Headers["EDIINT-Features"]);
        using As2IncomingMessage received = await As2Exchange.Receive(sent.Headers, As2Exchange.Bytes(sent.Content));
        Assert.Null(received.Failure);
        Assert.Equal(["a \"quoted\" name.edi", "r\u00e9sum\u00e9 \u65e5.pdf", null], received.Attachments.Select(a => a.FileName));
        Assert.Equal(As2Exchange.Edi, As2Exchange.Bytes(received.Attachments[0].Content));
        Assert.Equal(binary, As2Exchange.Bytes(received.Attachments[1].Content));
        Assert.Empty(As2Exchange.Bytes(received.Attachments[2].Content));
        Assert.True(sent.Sent!.Mic.Matches(received.Mic));
    }

    [Fact]
    public async Task AsksForNoReceiptAnUnsignedOneOrALaterOne()
    {
        using (As2OutgoingMessage none = await As2Exchange.Build(BobPartner with { Receipt = As2ReceiptRequest.None }))
        {
            using As2IncomingMessage received = await As2Exchange.Receive(none.Headers, As2Exchange.Bytes(none.Content));
            Assert.Null(received.ReceiptRequest);
        }

        As2Partner unsigned = BobPartner with { Receipt = As2ReceiptRequest.UnsignedReceipt, AsynchronousReceiptUrl = new Uri("https://alice.example/mdn") };
        using As2OutgoingMessage sent = await As2Exchange.Build(unsigned);
        using As2IncomingMessage message = await As2Exchange.Receive(sent.Headers, As2Exchange.Bytes(sent.Content));
        Assert.False(message.ReceiptRequest!.IsSigned);
        Assert.Equal("https://alice.example/mdn", message.ReceiptRequest.DeliveryUrl!.AbsoluteUri);
        using As2OutgoingMessage receipt = await message.CreateReceiptAsync();
        Assert.StartsWith("multipart/report", receipt.Headers["Content-Type"]);
        MessageDispositionNotification mdn = await As2Exchange.ReadReceipt(sent.Sent!, receipt.Headers, As2Exchange.Bytes(receipt.Content), unsigned);
        Assert.Null(mdn.Failure);
        Assert.False(mdn.IsSigned);
        Assert.Contains("processed", mdn.Text);
    }

    [Fact]
    public async Task OpensAMessageForARolledOverCertificate()
    {
        var replacement = Certificate("bob-new");
        var bob = new As2Identity { Name = Bob, Keys = [new As2KeyPair(replacement), new As2KeyPair(BobCertificate)] };
        using As2OutgoingMessage sent = await As2Exchange.Build(BobPartner);
        using As2IncomingMessage received = await As2Exchange.Receive(sent.Headers, As2Exchange.Bytes(sent.Content), bob: bob);
        Assert.Null(received.Failure);
    }

    [Theory]
    [InlineData("plain")]
    [InlineData("two words")]
    [InlineData("a\"b\\c")]
    public void QuotesAs2Names(string name)
    {
        Assert.True(As2Name.TryParse(As2Name.Format(name), out string back));
        Assert.Equal(name, back);
    }

    [Fact]
    public void RefusesIllegalNamesAndHeaderInjection()
    {
        Assert.False(As2Name.IsValid("a\r\nb"));
        Assert.False(As2Name.IsValid(new string('a', 129)));
        Assert.False(As2Name.TryParse("\"a\"b\"", out _));
        Assert.Throws<ArgumentException>(() => new As2Headers { ["Subject"] = "x\r\nAS2-From: mallory" });
    }
}

public sealed class As2RefusalTests
{
    private static async Task<As2IncomingMessage> Refused(
        As2Headers headers, byte[] body, As2Disposition disposition, As2Partner? alice = null, As2Settings? settings = null, As2Identity? bob = null)
    {
        As2IncomingMessage received = await As2Exchange.Receive(headers, body, alice, settings, bob);
        Assert.False(received.IsAccepted);
        Assert.NotNull(received.Failure);
        Assert.Equal(disposition, received.Disposition);
        Assert.Empty(received.Attachments);
        return received;
    }

    private static int IndexOf(byte[] haystack, string needle) => haystack.AsSpan().IndexOf(Encoding.ASCII.GetBytes(needle));

    [Fact]
    public async Task ChangedPayloadFailsTheIntegrityCheckAndTheSignedReceiptSaysSo()
    {
        As2Partner bob = BobPartner with { Encrypt = false };
        using As2OutgoingMessage sent = await As2Exchange.Build(bob);
        byte[] body = As2Exchange.Bytes(sent.Content);
        body[IndexOf(body, "TEST~")] = (byte)'B';
        using As2IncomingMessage received = await Refused(
            sent.Headers, body, As2Disposition.IntegrityCheckFailed, AlicePartner with { RequireEncrypted = false });

        using As2OutgoingMessage receipt = await received.CreateReceiptAsync();
        MessageDispositionNotification mdn = await As2Exchange.ReadReceipt(sent.Sent!, receipt.Headers, As2Exchange.Bytes(receipt.Content), bob);
        Assert.True(mdn.IsSigned);
        Assert.Equal(As2Disposition.IntegrityCheckFailed, mdn.Disposition);
        Assert.IsType<UploadRejectedException>(mdn.Failure);
    }

    [Fact]
    public async Task ChangedCiphertextIsNotDelivered()
    {
        using As2OutgoingMessage sent = await As2Exchange.Build(BobPartner);
        byte[] body = As2Exchange.Bytes(sent.Content);
        body[^200] ^= 1;
        using As2IncomingMessage received = await As2Exchange.Receive(sent.Headers, body);
        Assert.False(received.IsAccepted);
        Assert.Empty(received.Attachments);
    }

    [Fact]
    public async Task WrongDecryptionKey()
    {
        using As2OutgoingMessage sent = await As2Exchange.Build(BobPartner);
        using As2IncomingMessage received = await Refused(
            sent.Headers, As2Exchange.Bytes(sent.Content), As2Disposition.DecryptionFailed, bob: Identity(Bob, StrangerCertificate));
    }

    [Fact]
    public async Task SignerIsNotThePartner()
    {
        using As2OutgoingMessage sent = await As2MessageBuilder.BuildAsync(
            Identity(Alice, StrangerCertificate), BobPartner, [As2Exchange.File(As2Exchange.Edi)]);
        using As2IncomingMessage received = await Refused(sent.Headers, As2Exchange.Bytes(sent.Content), As2Disposition.AuthenticationFailed);
        Assert.IsType<AuthenticationFailedException>(received.Failure);
    }

    [Fact]
    public async Task ExpiredSigningCertificate()
    {
        var shortLived = Certificate("alice-short", DateTimeOffset.UtcNow.AddDays(1));
        using As2OutgoingMessage sent = await As2MessageBuilder.BuildAsync(
            Identity(Alice, shortLived), BobPartner, [As2Exchange.File(As2Exchange.Edi)]);
        var later = new As2Settings { TimeProvider = new ManualTime { Now = DateTimeOffset.UtcNow.AddDays(10) } };
        using As2IncomingMessage received = await Refused(
            sent.Headers, As2Exchange.Bytes(sent.Content), As2Disposition.AuthenticationFailed,
            AlicePartner with { SigningCertificates = [shortLived] }, later);
    }

    [Fact]
    public async Task SendingNeedsCurrentCertificates()
    {
        var expired = Certificate("expired", DateTimeOffset.UtcNow.AddDays(-1));
        await Assert.ThrowsAsync<AuthenticationFailedException>(() => As2Exchange.Build(BobPartner with { SigningCertificates = [expired] }));
        await Assert.ThrowsAsync<AuthenticationFailedException>(() => As2MessageBuilder.BuildAsync(
            Identity(Alice, expired), BobPartner, [As2Exchange.File(As2Exchange.Edi)]));
        await Assert.ThrowsAsync<OperationNotSupportedException>(() => As2Exchange.Build(BobPartner with { Cipher = As2ContentCipher.TripleDesCbc }));
    }

    [Theory]
    [InlineData(false, true)]
    [InlineData(true, false)]
    public async Task MissingSignatureOrEncryption(bool sign, bool encrypt)
    {
        // Unsigned under CBC is reported as a decryption failure; see As2PaddingOracleTests.
        As2Disposition expected = encrypt ? As2Disposition.DecryptionFailed : As2Disposition.InsufficientMessageSecurity;
        using As2OutgoingMessage sent = await As2Exchange.Build(BobPartner with { Sign = sign, Encrypt = encrypt });
        using As2IncomingMessage received = await Refused(
            sent.Headers, As2Exchange.Bytes(sent.Content), expected);
        Assert.IsType<PermissionDeniedException>(received.Failure);
    }

    [Fact]
    public async Task WeakDigestOrCipherTheProfileDoesNotAllow()
    {
        using As2OutgoingMessage sha1 = await As2Exchange.Build(BobPartner with { Digest = As2DigestAlgorithm.Sha1 });
        using As2IncomingMessage first = await Refused(sha1.Headers, As2Exchange.Bytes(sha1.Content), As2Disposition.InsufficientMessageSecurity);

        using As2OutgoingMessage aes = await As2Exchange.Build(BobPartner with { Cipher = As2ContentCipher.Aes128Cbc });
        using As2IncomingMessage second = await Refused(
            aes.Headers, As2Exchange.Bytes(aes.Content), As2Disposition.InsufficientMessageSecurity,
            AlicePartner with { AllowedCiphers = [As2ContentCipher.Aes256Cbc] });
    }

    [Fact]
    public async Task RequiredReceiptAlgorithmWeDoNotHave()
    {
        using As2OutgoingMessage sent = await As2Exchange.Build(BobPartner);
        sent.Headers["Disposition-Notification-Options"] = "signed-receipt-protocol=required,pkcs7-signature; signed-receipt-micalg=required,md5";
        using As2IncomingMessage received = await Refused(
            sent.Headers, As2Exchange.Bytes(sent.Content), As2Disposition.UnsupportedMicAlgorithms);
    }

    [Fact]
    public async Task ChangedWrongOrUnsignedReceiptsDoNotProveDelivery()
    {
        using As2OutgoingMessage sent = await As2Exchange.Build(BobPartner);
        using As2OutgoingMessage other = await As2Exchange.Build(BobPartner);
        using As2IncomingMessage received = await As2Exchange.Receive(sent.Headers, As2Exchange.Bytes(sent.Content));
        using As2OutgoingMessage receipt = await received.CreateReceiptAsync();
        byte[] body = As2Exchange.Bytes(receipt.Content);

        byte[] changed = [.. body];
        changed[IndexOf(changed, "Received-content-MIC: ") + 22] ^= 1;
        MessageDispositionNotification mdn = await As2Exchange.ReadReceipt(sent.Sent!, receipt.Headers, changed);
        Assert.False(mdn.IsDelivered);
        Assert.IsType<TransferProtocolException>(mdn.Failure);

        mdn = await As2Exchange.ReadReceipt(other.Sent!, receipt.Headers, body);
        Assert.Contains("another message", mdn.Failure!.Message);

        mdn = await As2Exchange.ReadReceipt(sent.Sent! with { Mic = other.Sent!.Mic, Receipt = As2ReceiptRequest.SignedReceipt }, receipt.Headers, body);
        if (!sent.Sent.Mic.Matches(other.Sent.Mic))
        {
            Assert.Contains("integrity check", mdn.Failure!.Message);
        }

        var wrong = new As2SentMessage(sent.MessageId, Bob, As2ReceiptRequest.SignedReceipt, await Mic([1, 2, 3]));
        mdn = await As2Exchange.ReadReceipt(wrong, receipt.Headers, body);
        Assert.Contains("integrity check", mdn.Failure!.Message);

        mdn = await As2Exchange.ReadReceipt(sent.Sent, receipt.Headers, body, BobPartner with { SigningCertificates = [StrangerCertificate] });
        Assert.IsType<AuthenticationFailedException>(mdn.Failure);

        using As2OutgoingMessage quiet = await As2Exchange.Build(BobPartner with { Receipt = As2ReceiptRequest.UnsignedReceipt });
        using As2IncomingMessage quietReceived = await As2Exchange.Receive(quiet.Headers, As2Exchange.Bytes(quiet.Content));
        using As2OutgoingMessage unsigned = await quietReceived.CreateReceiptAsync();
        mdn = await As2Exchange.ReadReceipt(
            quiet.Sent! with { Receipt = As2ReceiptRequest.SignedReceipt }, unsigned.Headers, As2Exchange.Bytes(unsigned.Content));
        Assert.IsType<PermissionDeniedException>(mdn.Failure);
    }

    private static async Task<MessageIntegrityCheck> Mic(byte[] content)
    {
        using As2OutgoingMessage sent = await As2Exchange.Build(BobPartner, null, As2Exchange.File(content));
        return sent.Sent!.Mic;
    }

    private static As2Headers Headers(string contentType)
    {
        var headers = new As2Headers();
        headers.Add("AS2-From", Alice);
        headers.Add("AS2-To", As2Name.Format(Bob));
        headers.Add("Message-ID", "<1@test>");
        headers.Add("Content-Type", contentType);
        return headers;
    }

    private static As2Partner Lenient => AlicePartner with { RequireSigned = false, RequireEncrypted = false };

    [Theory]
    [InlineData("multipart/signed; boundary=x", "no boundary at all")]
    [InlineData("multipart/signed", "--x\r\n\r\na\r\n--x--\r\n")]
    [InlineData("multipart/signed; boundary=x", "--x\r\n\r\nunterminated")]
    [InlineData("multipart/signed; boundary=x", "--x\r\n\r\nonly one part\r\n--x--\r\n")]
    [InlineData("multipart/signed; boundary=x", "--x\r\n\r\na\r\n--x\r\nContent-Type: application/pkcs7-signature\r\n\r\nnot cms\r\n--x--\r\n")]
    [InlineData("multipart/related; boundary=x", "--x\r\nno header end\r\n--x--\r\n")]
    [InlineData("multipart/related; boundary=x", "--x\r\nContent-Transfer-Encoding: base64\r\n\r\n!!!!\r\n--x--\r\n")]
    [InlineData("application/pkcs7-mime", "junk")]
    [InlineData("application/pkcs7-mime", "")]
    [InlineData("multipart/report; boundary=x", "--x\r\n\r\na\r\n--x--\r\n")]
    public async Task MalformedInputEndsInATypedError(string contentType, string body)
    {
        using As2IncomingMessage received = await Refused(
            Headers(contentType), Encoding.ASCII.GetBytes(body), As2Disposition.UnexpectedProcessingError, Lenient);
        Assert.IsType<TransferProtocolException>(received.Failure);
    }

    [Theory]
    [InlineData("text/plain", "delivered, honest")]
    [InlineData("multipart/report; boundary=x", "--x\r\nContent-Type: message/disposition-notification\r\n\r\njunk\r\n--x--\r\n")]
    [InlineData("multipart/report; boundary=x", "--x\r\ntruncated")]
    [InlineData("multipart/signed; boundary=x", "--x\r\n\r\na\r\n--x\r\nContent-Type: application/pkcs7-signature\r\n\r\njunk\r\n--x--\r\n")]
    public async Task MalformedReceiptsEndInATypedFailure(string contentType, string body)
    {
        var sent = new As2SentMessage("<1@test>", Bob, As2ReceiptRequest.UnsignedReceipt, await Mic([1]));
        As2Headers headers = Headers(contentType);
        headers["AS2-From"] = As2Name.Format(Bob);
        headers["AS2-To"] = Alice;
        MessageDispositionNotification mdn = await As2Exchange.ReadReceipt(sent, headers, Encoding.ASCII.GetBytes(body));
        Assert.IsType<TransferProtocolException>(mdn.Failure);
    }

    [Fact]
    public async Task OversizedHeadersTooManyPartsAndRepeatedLayers()
    {
        string huge = "--x\r\nX-Long: " + new string('a', 100_000) + "\r\n\r\na\r\n--x--\r\n";
        using As2IncomingMessage first = await Refused(
            Headers("multipart/related; boundary=x"), Encoding.ASCII.GetBytes(huge), As2Disposition.UnexpectedProcessingError, Lenient);
        Assert.IsType<LimitExceededException>(first.Failure);

        string many = string.Concat(Enumerable.Repeat("--x\r\n\r\na\r\n", 200)) + "--x--\r\n";
        using As2IncomingMessage second = await Refused(
            Headers("multipart/related; boundary=x"), Encoding.ASCII.GetBytes(many), As2Disposition.UnexpectedProcessingError, Lenient);
        Assert.IsType<LimitExceededException>(second.Failure);

        // A compressed message compressed again is refused at the second layer, however many follow.
        byte[] inner = Encoding.ASCII.GetBytes("Content-Type: text/plain\r\n\r\nx");
        string type = "Content-Type: application/pkcs7-mime; smime-type=compressed-data\r\n\r\n";
        byte[] nested = [.. Encoding.ASCII.GetBytes(type), .. Compressed(inner)];
        nested = [.. Encoding.ASCII.GetBytes(type), .. Compressed(nested)];
        using As2IncomingMessage third = await Refused(
            Headers("application/pkcs7-mime; smime-type=compressed-data"), Compressed(nested), As2Disposition.UnexpectedProcessingError, Lenient);
    }

    private static byte[] Compressed(byte[] content) =>
        RecursiveAI.OneCrypto.CompressedData.Create(content).Encoded.ToArray();

    [Theory]
    [InlineData(2)]
    [InlineData(20)]
    [InlineData(200)]
    [InlineData(-1)]
    public async Task TruncatedCms(int keep)
    {
        using As2OutgoingMessage sent = await As2Exchange.Build(BobPartner);
        byte[] body = As2Exchange.Bytes(sent.Content);
        body = keep < 0 ? body[..(body.Length / 2)] : body[..keep];
        using As2IncomingMessage received = await As2Exchange.Receive(sent.Headers, body);
        Assert.False(received.IsAccepted);
        Assert.Empty(received.Attachments);
    }

    [Fact]
    public async Task DecompressionBombStopsAtTheLimit()
    {
        var zeros = new MemoryStream();
        zeros.Write("Content-Type: text/plain\r\n\r\n"u8);
        zeros.SetLength(64 << 20);
        byte[] bomb = Compressed(zeros.ToArray());
        Assert.True(bomb.Length < 1 << 20);
        var settings = new As2Settings { Limits = new As2Limits { MaxContentBytes = 1 << 20 } };
        using As2IncomingMessage received = await Refused(
            Headers("application/pkcs7-mime; smime-type=compressed-data"), bomb, As2Disposition.DecompressionFailed, Lenient, settings);
        Assert.IsType<LimitExceededException>(received.Failure);
    }

    [Fact]
    public async Task DecryptedContentOverTheLimitIsRefused()
    {
        using As2OutgoingMessage sent = await As2Exchange.Build(BobPartner);
        var settings = new As2Settings { Limits = new As2Limits { MaxContentBytes = 1000 } };
        using As2IncomingMessage received = await As2Exchange.Receive(sent.Headers, As2Exchange.Bytes(sent.Content), settings: settings);
        Assert.False(received.IsAccepted);
        // The limit applies after the padding is removed, so under CBC it must not show.
        Assert.Equal(As2Disposition.DecryptionFailed, received.Disposition);
        Assert.IsType<LimitExceededException>(received.Failure);
        Assert.Empty(received.Attachments);
    }

    [Fact]
    public async Task BodyOverTheLimitAndUnknownPartnersAreThrown()
    {
        var settings = new As2Settings { Limits = new As2Limits { MaxMessageBytes = 100 } };
        await Assert.ThrowsAsync<LimitExceededException>(() => As2Exchange.Receive(Headers("text/plain"), new byte[101], settings: settings));
        As2Headers stranger = Headers("text/plain");
        stranger["AS2-From"] = "mallory";
        await Assert.ThrowsAsync<AuthenticationFailedException>(() => As2Exchange.Receive(stranger, []));
        As2Headers elsewhere = Headers("text/plain");
        elsewhere["AS2-To"] = "someone-else";
        await Assert.ThrowsAsync<AuthenticationFailedException>(() => As2Exchange.Receive(elsewhere, []));
        As2Headers anonymous = Headers("text/plain");
        anonymous["Message-ID"] = null;
        await Assert.ThrowsAsync<TransferProtocolException>(() => As2Exchange.Receive(anonymous, []));
    }

    [Fact]
    public async Task SpooledContentLeavesNothingBehind()
    {
        string directory = Directory.CreateTempSubdirectory("as2-spool").FullName;
        var settings = new As2Settings { SpoolDirectory = directory, SpoolThresholdBytes = 1024 };
        using (As2OutgoingMessage sent = await As2Exchange.Build(BobPartner with { Compression = As2Compression.BeforeSigning }, settings))
        {
            using As2IncomingMessage received = await As2Exchange.Receive(sent.Headers, As2Exchange.Bytes(sent.Content), settings: settings);
            Assert.Null(received.Failure);
            Assert.Equal(As2Exchange.Edi, As2Exchange.Bytes(received.Attachments[0].Content));
        }

        Assert.Empty(Directory.GetFileSystemEntries(directory));
        Directory.Delete(directory);
    }
}
