using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.Wire.Cms;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Limits;
using RecursiveAI.OneFileTransfer.As2;
using static OneFileTransfer.Tests.As2.As2TestPartners;

namespace OneFileTransfer.Tests.As2;

public sealed class As2ReplayAndExpansionTests
{
    // Message-ID is an HTTP header that no signature covers, so whoever holds a copy of a message can give it a new one.
    [Fact]
    public async Task ACapturedSignedMessageUnderAnotherMessageIdIsNotStoredAgain()
    {
        await using As2Bob bob = As2Bob.Start();
        using As2OutgoingMessage message = await As2Exchange.Build(BobPartner);
        byte[] captured = As2Exchange.Bytes(message.Content);

        await As2Raw.PostAsync(bob.Url, message.Headers, captured);
        await As2Raw.PostAsync(bob.Url, WithMessageId(message.Headers, "<another@replay.test>"), captured);

        Assert.Equal(["order.edi"], await bob.FilesAsync());
        Assert.Single(bob.Uploads);
    }

    [Fact]
    public async Task ACapturedOlderMessageCannotReplaceANewerFile()
    {
        await using As2Bob bob = As2Bob.Start(configure: s => s with { OverwriteExisting = true });
        byte[] older = Encoding.ASCII.GetBytes("price=100");
        byte[] newer = Encoding.ASCII.GetBytes("price=200");
        using As2OutgoingMessage first = await As2Exchange.Build(BobPartner, null, As2Exchange.File(older));
        using As2OutgoingMessage second = await As2Exchange.Build(BobPartner, null, As2Exchange.File(newer));
        byte[] captured = As2Exchange.Bytes(first.Content);

        await As2Raw.PostAsync(bob.Url, first.Headers, captured);
        await As2Raw.PostAsync(bob.Url, second);
        await As2Raw.PostAsync(bob.Url, WithMessageId(first.Headers, "<another@replay.test>"), captured);

        Assert.Equal(newer, await bob.ReadAsync("order.edi"));
    }

    // The profile requires a signature and encryption; a message with neither is refused whatever it holds, so nothing needs
    // to be expanded to refuse it. Today it is expanded to the content limit first, which shows as decompression-failed.
    [Fact]
    public async Task AnUnsignedUnencryptedMessageIsRefusedWithoutBeingDecompressed()
    {
        const int Limit = 64 * 1024;
        await using As2Bob bob = As2Bob.Start(configure: s => s with
        {
            Processing = s.Processing with { Limits = s.Processing.Limits with { MaxContentBytes = Limit } },
        });
        As2Partner plain = BobPartner with { Sign = false, Encrypt = false, Compression = As2Compression.BeforeSigning };
        using As2OutgoingMessage message = await As2Exchange.Build(plain, null, As2Exchange.File(new byte[16 * 1024 * 1024]));
        byte[] body = As2Exchange.Bytes(message.Content);
        Assert.True(body.Length < Limit, $"the message itself is {body.Length} bytes");

        (int _, As2Headers _, byte[] receipt) = await As2Raw.PostAsync(bob.Url, message.Headers, body);

        string disposition = Encoding.Latin1.GetString(receipt).Split("\r\n").Single(l => l.StartsWith("Disposition:", StringComparison.Ordinal));
        Assert.EndsWith("insufficient-message-security", disposition, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(false, As2Compression.None)]
    [InlineData(true, As2Compression.None)]
    [InlineData(true, As2Compression.BeforeSigning)]
    [InlineData(true, As2Compression.AfterSigning)]
    public async Task ARepeatedSignedMessageIsAnsweredAsADuplicate(bool encrypt, As2Compression compression)
    {
        await using As2Bob bob = As2Bob.Start(AlicePartner with { RequireEncrypted = encrypt });
        As2Partner partner = BobPartner with { Encrypt = encrypt, Compression = compression };
        using As2OutgoingMessage message = await As2Exchange.Build(partner);
        byte[] body = As2Exchange.Bytes(message.Content);
        await As2Raw.PostAsync(bob.Url, message.Headers, body);

        foreach (string id in new[] { "<second@replay.test>", "<third@replay.test>" })
        {
            (int status, As2Headers headers, byte[] receipt) = await As2Raw.PostAsync(bob.Url, WithMessageId(message.Headers, id), body);

            Assert.Equal(200, status);
            MessageDispositionNotification read = await As2Exchange.ReadReceipt(message.Sent! with { MessageId = id }, headers, receipt);
            Assert.Null(read.Failure);
            Assert.Equal(As2Disposition.Duplicate, read.Disposition);
        }

        Assert.Single(bob.Uploads);
        Assert.Equal(["order.edi"], await bob.FilesAsync());
    }

    [Fact]
    public async Task AResendGetsTheSameReceiptAndTheRecordsOutliveARestartWithTheStore()
    {
        var store = new As2MemoryStore();
        using As2OutgoingMessage message = await As2Exchange.Build(BobPartner);
        byte[] body = As2Exchange.Bytes(message.Content);
        byte[] first;
        await using (As2Bob before = As2Bob.Start(configure: s => s with { Store = store }))
        {
            (_, _, first) = await As2Raw.PostAsync(before.Url, message.Headers, body);
            (_, _, byte[] again) = await As2Raw.PostAsync(before.Url, message.Headers, body);
            Assert.Equal(first, again);
            Assert.Single(before.Uploads);
        }

        await using As2Bob after = As2Bob.Start(configure: s => s with { Store = store });
        (_, _, byte[] resent) = await As2Raw.PostAsync(after.Url, message.Headers, body);
        (_, _, byte[] renamed) = await As2Raw.PostAsync(after.Url, WithMessageId(message.Headers, "<after@replay.test>"), body);

        Assert.Equal(first, resent);
        Assert.Contains("warning: duplicate-document", Encoding.Latin1.GetString(renamed), StringComparison.Ordinal);
        Assert.Empty(after.Uploads);
    }

    [Fact]
    public async Task TheSameFileSignedAgainLaterIsANewMessage()
    {
        await using As2Bob bob = As2Bob.Start();
        using As2OutgoingMessage first = await As2Exchange.Build(BobPartner);
        using As2OutgoingMessage later = await As2Exchange.Build(BobPartner, new As2Settings { TimeProvider = new Ahead(TimeSpan.FromSeconds(5)) });

        await As2Raw.PostAsync(bob.Url, first);
        await As2Raw.PostAsync(bob.Url, later);

        Assert.Equal(2, bob.Uploads.Count);
    }

    // Without a signing time, two signatures of one content cover the same bytes: the documented limit of the protection.
    [Fact]
    public async Task TheSameContentSignedWithoutASigningTimeIsADuplicate()
    {
        byte[] entity = "Content-Type: application/edi-x12\r\nContent-Disposition: attachment; filename=order.edi\r\n\r\nISA~"u8.ToArray();
        await using As2Bob bob = As2Bob.Start(AlicePartner with { RequireEncrypted = false });
        for (int i = 0; i < 2; i++)
        {
            using RSA key = AliceCertificate.GetRSAPrivateKey()!;
            var signer = new CmsSignerSpec
            {
                Certificate = RecursiveAI.OneCrypto.Certificate.Parse(AliceCertificate.RawData),
                Signer = X509Signer.FromRsa(key, HashAlgorithmName.SHA256),
                DigestAlgorithm = "2.16.840.1.101.3.4.2.1",
            };
            byte[] signature = SignedData.CreateDetachedFromDigest(
                SHA256.HashData(entity), "2.16.840.1.101.3.4.2.1", [signer], new SignedDataOptions { Detached = true }).Encoded.ToArray();
            byte[] body =
            [
                .. "--b\r\n"u8,
                .. entity,
                .. "\r\n--b\r\nContent-Type: application/pkcs7-signature\r\nContent-Transfer-Encoding: base64\r\n\r\n"u8,
                .. Encoding.ASCII.GetBytes(Convert.ToBase64String(signature)),
                .. "\r\n--b--\r\n"u8,
            ];
            var headers = new As2Headers();
            headers.Add("AS2-From", As2Name.Format(Alice));
            headers.Add("AS2-To", As2Name.Format(Bob));
            headers.Add("Message-ID", $"<{i}@notime.test>");
            headers.Add("Content-Type", "multipart/signed; protocol=\"application/pkcs7-signature\"; micalg=sha-256; boundary=b");
            (int status, _, _) = await As2Raw.PostAsync(bob.Url, headers, body);
            Assert.Equal(200, status);
        }

        Assert.Single(bob.Uploads);
    }

    [Fact]
    public async Task TheMemoryStoreForgetsASignatureWithItsMessage()
    {
        var store = new As2MemoryStore(maxReceived: 1);
        var receipt = new As2StoredReceipt(new As2Headers(), Array.Empty<byte>());
        await store.AddReceivedAsync("a", "1", receipt, ["one"], default);
        Assert.True(await store.HasReceivedSignedAsync("a", "one", default));
        Assert.False(await store.HasReceivedSignedAsync("b", "one", default));

        await store.AddReceivedAsync("a", "2", receipt, ["two"], default);

        Assert.False(await store.HasReceivedSignedAsync("a", "one", default));
        Assert.True(await store.HasReceivedSignedAsync("a", "two", default));
    }

    // The allowance is set around the exact size the compressed layer expands to.
    [Theory]
    [InlineData(1, false, true)]
    [InlineData(0, false, true)]
    [InlineData(-1, false, false)]
    [InlineData(0, true, true)]
    [InlineData(-1, true, false)]
    public async Task ExpansionBeforeASignatureVerifiesIsBoundedEvenWhenEncryptedToUs(int slack, bool encrypt, bool accepted)
    {
        byte[] zeros = new byte[1024 * 1024];
        long size = await ExpandedSizeAsync(zeros);
        As2Partner partner = BobPartner with { Sign = false, Encrypt = encrypt, Compression = As2Compression.BeforeSigning };
        using As2OutgoingMessage message = await As2Exchange.Build(partner, null, As2Exchange.File(zeros));

        using As2IncomingMessage received = await As2Exchange.Receive(
            message.Headers, As2Exchange.Bytes(message.Content), Unsigned, Bounds(allowance: size + slack, ratio: 1));

        Assert.Equal(accepted, received.IsAccepted);
        if (!accepted)
        {
            // Under unverified CBC the receipt says only that decryption failed; the true reason stays here.
            Assert.Equal(encrypt ? As2Disposition.DecryptionFailed : As2Disposition.DecompressionFailed, received.Disposition);
            Assert.IsType<LimitExceededException>(received.Failure);
        }
    }

    [Fact]
    public async Task TheBoundGrowsWithWhatWasReceived()
    {
        byte[] zeros = new byte[1024 * 1024];
        long size = await ExpandedSizeAsync(zeros);
        As2Partner partner = BobPartner with { Sign = false, Encrypt = false, Compression = As2Compression.BeforeSigning };
        using As2OutgoingMessage message = await As2Exchange.Build(partner, null, As2Exchange.File(zeros));
        byte[] body = As2Exchange.Bytes(message.Content);
        int enough = (int)((size + body.Length - 1) / body.Length);

        using As2IncomingMessage within = await As2Exchange.Receive(message.Headers, body, Unsigned, Bounds(allowance: 0, ratio: enough));
        using As2IncomingMessage beyond = await As2Exchange.Receive(message.Headers, body, Unsigned, Bounds(allowance: 0, ratio: enough - 1));

        Assert.True(within.IsAccepted);
        Assert.Equal(As2Disposition.DecompressionFailed, beyond.Disposition);
    }

    [Theory]
    [InlineData(As2Compression.BeforeSigning, true)]
    [InlineData(As2Compression.AfterSigning, false)]
    public async Task OnlyContentInsideAVerifiedSignatureMayExpandFurther(As2Compression compression, bool accepted)
    {
        As2Partner partner = BobPartner with { Compression = compression };
        using As2OutgoingMessage message = await As2Exchange.Build(partner, null, As2Exchange.File(new byte[1024 * 1024]));

        using As2IncomingMessage received = await As2Exchange.Receive(
            message.Headers, As2Exchange.Bytes(message.Content), settings: Bounds(allowance: 64 * 1024, ratio: 2));

        Assert.Equal(accepted, received.IsAccepted);
    }

    // Ordinary documents under the default limits: a large one with varying lines, and a smaller one that is all one segment
    // and so compresses hundreds of times.
    [Theory]
    [InlineData(20 * 1024 * 1024, true)]
    [InlineData(8 * 1024 * 1024, false)]
    public async Task HighlyCompressibleDocumentsPassTheDefaults(int length, bool varying)
    {
        var text = new StringBuilder(length + 100);
        for (int line = 1; text.Length < length; line++)
        {
            text.Append("PO1*").Append(varying ? line : 1).Append("*10*EA*9.95**UP*").Append(varying ? 100000000000L + (line * 7919L) : 1).Append("~\r\n");
        }

        As2Partner partner = BobPartner with { Compression = As2Compression.AfterSigning };
        using As2OutgoingMessage message = await As2Exchange.Build(partner, null, As2Exchange.File(Encoding.ASCII.GetBytes(text.ToString())));
        byte[] body = As2Exchange.Bytes(message.Content);

        using As2IncomingMessage received = await As2Exchange.Receive(message.Headers, body);

        TestContext.Current.TestOutputHelper?.WriteLine($"{(double)text.Length / body.Length:F1} to 1");
        Assert.True(received.IsAccepted, received.Failure?.Message);
    }

    [Theory]
    [InlineData(true, true)]
    [InlineData(true, false)]
    [InlineData(false, false)]
    public async Task RepeatedRefusalsMeetBackOff(bool expands, bool encrypt)
    {
        // Either way a stranger sends it: an expansion over the bound, or a message that lacks what the profile requires.
        await using As2Bob bob = As2Bob.Start(
            expands ? Unsigned : null,
            configure: s => s with
            {
                Processing = s.Processing with { Limits = Bounds(allowance: 1024, ratio: 2).Limits },
            });
        As2Partner partner = BobPartner with { Sign = false, Encrypt = encrypt, Compression = As2Compression.BeforeSigning };
        using As2OutgoingMessage message = await As2Exchange.Build(partner, null, As2Exchange.File(new byte[1024 * 1024]));
        byte[] body = As2Exchange.Bytes(message.Content);
        for (int i = 0; i < new TransferLimits().MaxLoginFailuresPerAddress; i++)
        {
            (int status, _, _) = await As2Raw.PostAsync(bob.Url, message.Headers, body);
            Assert.Equal(200, status);
        }

        (int refused, _, _) = await As2Raw.PostAsync(bob.Url, message.Headers, body);

        Assert.Equal(429, refused);
    }

    private static As2Partner Unsigned => AlicePartner with { RequireSigned = false, RequireEncrypted = false };

    private static As2Settings Bounds(long allowance, int ratio) => new()
    {
        Limits = new As2Limits { UnverifiedExpansionAllowanceBytes = allowance, MaxUnverifiedExpansionRatio = ratio },
    };

    private static async Task<long> ExpandedSizeAsync(byte[] content)
    {
        As2Partner partner = BobPartner with { Sign = false, Encrypt = false, Compression = As2Compression.BeforeSigning };
        using As2OutgoingMessage message = await As2Exchange.Build(partner, null, As2Exchange.File(content));
        var expanded = new MemoryStream();
        await CompressedData.DecompressStreamAsync(new MemoryStream(As2Exchange.Bytes(message.Content)), expanded);
        return expanded.Length;
    }

    private sealed class Ahead(TimeSpan by) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => base.GetUtcNow() + by;
    }

    private static As2Headers WithMessageId(As2Headers headers, string messageId)
    {
        var changed = new As2Headers();
        foreach ((string name, string value) in headers)
        {
            changed.Add(name, name.Equals("Message-ID", StringComparison.OrdinalIgnoreCase) ? messageId : value);
        }

        return changed;
    }
}
