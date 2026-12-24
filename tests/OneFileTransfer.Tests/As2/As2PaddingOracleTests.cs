using System.Security.Cryptography.X509Certificates;
using System.Text.RegularExpressions;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.Asn1;
using RecursiveAI.OneCrypto.Wire.Cms;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.As2;
using static OneFileTransfer.Tests.As2.As2TestPartners;

namespace OneFileTransfer.Tests.As2;

/// <summary>What someone who alters a captured CBC message can learn from the receipts.</summary>
public sealed class As2PaddingOracleTests
{
    /// <summary>An EnvelopedData with another IV and ciphertext and the captured recipient information.</summary>
    internal static byte[] Rewrite(EnvelopedData captured, byte[] iv, byte[] ciphertext) => DerWriter.Sequence(
        DerWriter.Oid(CmsOids.EnvelopedData),
        DerWriter.Context(0, DerWriter.Sequence(
            DerWriter.SignedInteger(captured.Version),
            DerWriter.Set([.. captured.RecipientInfos.Select(r => r.Encoded.ToArray())]),
            DerWriter.Sequence(
                DerWriter.Oid(CmsOids.Data),
                DerWriter.Sequence(DerWriter.Oid(captured.ContentEncryptionAlgorithm.Oid), DerWriter.OctetString(iv)),
                DerWriter.ContextPrimitive(0, ciphertext)))));

    internal static byte[] Iv(EnvelopedData message) => message.ContentEncryptionAlgorithm.Parameters.ToArray()[2..];

    /// <summary>Everything the sender sees, without ids, dates, boundaries and the signature over them.</summary>
    private static async Task<string> Visible(As2IncomingMessage received)
    {
        using As2OutgoingMessage receipt = await received.CreateReceiptAsync();
        string body = Encoding.Latin1.GetString(As2Exchange.Bytes(receipt.Content));
        int start = body.IndexOf("Content-Type: multipart/report", StringComparison.Ordinal);
        int end = body.IndexOf("Content-Type: application/pkcs7-signature", StringComparison.Ordinal);
        string headers = string.Join('\n', receipt.Headers.Where(h => h.Key is not ("Message-ID" or "Date")).Select(h => h.Key + ": " + h.Value));
        return Regex.Replace(headers + "\n" + body[start..end], "as2-(report-)?[0-9a-f]+", "boundary");
    }

    [Fact]
    public void AnExportableRsaKeyIsLoadedFromItsBytes() => Assert.True(new As2KeyPair(BobCertificate).HasRsaKeyBytes);

    [Fact]
    public async Task GoodAndBadPaddingLookTheSame()
    {
        using As2OutgoingMessage sent = await As2Exchange.Build(BobPartner);
        EnvelopedData captured = EnvelopedData.Parse(As2Exchange.Bytes(sent.Content));
        byte[] ciphertext = captured.EncryptedContent.ToArray();

        // The first block of the plaintext is predictable, so the IV can turn it into a whole header block: what follows is
        // then an unsigned entity whatever it holds.
        byte[] iv = Iv(captured);
        byte[] known = Encoding.ASCII.GetBytes("Content-Type: mu");
        byte[] wanted = Encoding.ASCII.GetBytes("X: a\r\n\r\nbodybody");
        for (int i = 0; i < 16; i++)
        {
            iv[i] ^= (byte)(known[i] ^ wanted[i]);
        }

        var seen = new HashSet<string>();
        var reasons = new HashSet<string>();
        for (int guess = 0; guess < 256; guess++)
        {
            byte[] chosen = new byte[16];
            chosen[15] = (byte)guess;
            byte[] spliced = [.. ciphertext[..16], .. chosen, .. ciphertext[80..96]];
            using As2IncomingMessage received = await As2Exchange.Receive(sent.Headers, Rewrite(captured, iv, spliced));
            Assert.False(received.IsAccepted);
            Assert.Equal(As2Disposition.DecryptionFailed, received.Disposition);
            Assert.Null(received.Mic);
            reasons.Add(received.Failure!.Message);
            seen.Add(await Visible(received));
        }

        // The probes did reach both sides of the padding check, which only the local reason shows.
        Assert.Contains("The message could not be decrypted.", reasons);
        Assert.Contains("The partner profile requires a signature.", reasons);
        Assert.Single(seen);
    }

    [Fact]
    public async Task AChangedSignedMessageStillFailsItsIntegrityCheck()
    {
        using As2OutgoingMessage sent = await As2Exchange.Build(BobPartner);
        EnvelopedData captured = EnvelopedData.Parse(As2Exchange.Bytes(sent.Content));
        byte[] ciphertext = captured.EncryptedContent.ToArray();
        ciphertext[2000] ^= 1;
        using As2IncomingMessage received = await As2Exchange.Receive(sent.Headers, Rewrite(captured, Iv(captured), ciphertext));
        Assert.Equal(As2Disposition.IntegrityCheckFailed, received.Disposition);
        Assert.Null(received.Mic);
    }

    [Theory]
    [InlineData(As2Compression.None, true)]
    [InlineData(As2Compression.AfterSigning, false)]
    public async Task AuthenticationFailureShowsOnlyWhenNothingWrapsTheSignedEntity(As2Compression compression, bool shown)
    {
        using As2OutgoingMessage sent = await As2MessageBuilder.BuildAsync(
            Identity(Alice, StrangerCertificate), BobPartner with { Compression = compression }, [As2Exchange.File(As2Exchange.Edi)]);
        using As2IncomingMessage received = await As2Exchange.Receive(sent.Headers, As2Exchange.Bytes(sent.Content));
        Assert.Equal(shown ? As2Disposition.AuthenticationFailed : As2Disposition.DecryptionFailed, received.Disposition);
        Assert.IsType<AuthenticationFailedException>(received.Failure);
        Assert.Null(received.Mic);
    }

    [Fact]
    public async Task GcmKeepsTheTrueDisposition()
    {
        using As2OutgoingMessage sent = await As2Exchange.Build(BobPartner with { Sign = false, Cipher = As2ContentCipher.Aes256Gcm });
        using As2IncomingMessage received = await As2Exchange.Receive(sent.Headers, As2Exchange.Bytes(sent.Content));
        Assert.Equal(As2Disposition.InsufficientMessageSecurity, received.Disposition);
    }

    [Fact]
    public void APkcs12KeyLoadedByTheKeyPairGetsTheEvenTiming()
    {
        byte[] pkcs12 = BobCertificate.Export(X509ContentType.Pkcs12, "test-only");
        As2KeyPair pair = As2KeyPair.FromPkcs12(pkcs12, "test-only");
        using (pair.PublicCertificate)
        {
            Assert.True(pair.HasEvenDecryptionTiming);
            Assert.True(pair.HasRsaKeyBytes);
        }

        // Without the flag, Windows and macOS keep the key from being exported, and the pair says so.
        using X509Certificate2 kept = X509CertificateLoader.LoadPkcs12(pkcs12, "test-only");
        Assert.Equal(!OperatingSystem.IsWindows() && !OperatingSystem.IsMacOS(), new As2KeyPair(kept).HasEvenDecryptionTiming);
    }
}
