using System.Diagnostics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.As2;
using static OneFileTransfer.Tests.As2.As2TestPartners;

namespace OneFileTransfer.Tests.As2;

/// <summary>
/// The openssl command line as an independent implementation of CMS, in both directions. It is run only. Set
/// ONEFILETRANSFER_OPENSSL to use another build. A case is skipped when the build cannot do what it needs.
/// </summary>
public sealed class As2OpenSslTests : IDisposable
{
    private static readonly string Program = Environment.GetEnvironmentVariable("ONEFILETRANSFER_OPENSSL") ?? "/usr/bin/openssl";

    // Some builds lack zlib, and then can neither write nor read compressed data. Some predate AuthEnvelopedData (RFC 5083), the
    // form AES-GCM takes in CMS. Each is found by trying it.
    private static readonly Lazy<bool> HasZlib = new(() => Tries(["-compress"], _ => true));

    private static readonly Lazy<bool> HasAuthEnvelopedData = new(() => Tries(
        ["-encrypt", "-aes-256-gcm", "probe.pem"],
        // id-ct-authEnvelopedData, 1.2.840.113549.1.9.16.1.23.
        made => made.AsSpan().IndexOf((ReadOnlySpan<byte>)[0x06, 0x0B, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x10, 0x01, 0x17]) >= 0));

    private static bool Tries(string[] operation, Func<byte[], bool> accept)
    {
        string directory = Directory.CreateTempSubdirectory("openssl-probe").FullName;
        try
        {
            File.WriteAllText(Path.Combine(directory, "probe"), "probe");
            File.WriteAllText(Path.Combine(directory, "probe.pem"), BobCertificate.ExportCertificatePem());
            var start = new ProcessStartInfo(Program) { WorkingDirectory = directory, RedirectStandardError = true };
            foreach (string a in (string[])["cms", operation[0], "-binary", "-in", "probe", "-outform", "DER", "-out", "made", .. operation[1..]])
            {
                start.ArgumentList.Add(a);
            }

            using Process process = Process.Start(start)!;
            process.StandardError.ReadToEnd();
            process.WaitForExit();
            return process.ExitCode == 0 && accept(File.ReadAllBytes(Path.Combine(directory, "made")));
        }
        finally
        {
            Directory.Delete(directory, true);
        }
    }

    private readonly string _directory = Directory.CreateTempSubdirectory("as2-openssl").FullName;

    public As2OpenSslTests()
    {
        Assert.SkipUnless(File.Exists(Program), "openssl is not available");
        foreach ((string name, X509Certificate2 certificate) in new[] { ("alice", AliceCertificate), ("bob", BobCertificate) })
        {
            File.WriteAllText(At(name + ".pem"), certificate.ExportCertificatePem());
            using RSA key = certificate.GetRSAPrivateKey()!;
            File.WriteAllText(At(name + ".key"), key.ExportPkcs8PrivateKeyPem());
        }
    }

    public void Dispose() => Directory.Delete(_directory, true);

    private string At(string name) => Path.Combine(_directory, name);

    private void OpenSsl(params string[] arguments)
    {
        var start = new ProcessStartInfo(Program) { WorkingDirectory = _directory, RedirectStandardError = true };
        foreach (string a in arguments)
        {
            start.ArgumentList.Add(a);
        }

        using Process process = Process.Start(start)!;
        string errors = process.StandardError.ReadToEnd();
        process.WaitForExit();
        Assert.True(process.ExitCode == 0, $"openssl {string.Join(' ', arguments)}: {errors}");
    }

    /// <summary>Splits a MIME file into its header fields and body.</summary>
    private static (As2Headers Headers, byte[] Body) Split(byte[] entity)
    {
        int end = entity.AsSpan().IndexOf("\r\n\r\n"u8);
        var headers = new As2Headers();
        foreach (string line in Encoding.ASCII.GetString(entity, 0, end).Split("\r\n"))
        {
            int colon = line.IndexOf(':', StringComparison.Ordinal);
            headers.Add(line[..colon], line[(colon + 1)..].Trim());
        }

        return (headers, entity[(end + 4)..]);
    }

    private static As2Headers Envelope(As2Headers content)
    {
        content.Add("AS2-From", Alice);
        content.Add("AS2-To", As2Name.Format(Bob));
        content.Add("Message-ID", "<openssl@test>");
        content.Add("Disposition-Notification-To", "a@example.com");
        content.Add("Disposition-Notification-Options", "signed-receipt-protocol=optional,pkcs7-signature; signed-receipt-micalg=optional,sha256");
        return content;
    }

    [Theory]
    [InlineData(As2Compression.None, As2ContentCipher.Aes256Cbc, As2KeyTransport.OaepSha256)]
    [InlineData(As2Compression.BeforeSigning, As2ContentCipher.Aes128Cbc, As2KeyTransport.Pkcs1V15)]
    [InlineData(As2Compression.AfterSigning, As2ContentCipher.Aes256Cbc, As2KeyTransport.OaepSha256)]
    [InlineData(As2Compression.None, As2ContentCipher.Aes256Gcm, As2KeyTransport.OaepSha256)]
    public async Task OpenSslOpensWhatWeBuild(As2Compression compression, As2ContentCipher cipher, As2KeyTransport transport)
    {
        Assert.SkipWhen(
            cipher == As2ContentCipher.Aes256Gcm && !HasAuthEnvelopedData.Value, "this openssl has no AuthEnvelopedData (AES-GCM in CMS)");
        As2Partner bob = BobPartner with { Compression = compression, Cipher = cipher, KeyTransport = transport };
        using As2OutgoingMessage sent = await As2Exchange.Build(bob);
        File.WriteAllBytes(At("message.der"), As2Exchange.Bytes(sent.Content));
        OpenSsl("cms", "-decrypt", "-binary", "-inform", "DER", "-in", "message.der", "-recip", "bob.pem", "-inkey", "bob.key", "-out", "layer");
        if (compression == As2Compression.AfterSigning)
        {
            Uncompress("layer");
        }

        Verify("layer", "signed");
        byte[] signed = File.ReadAllBytes(At("signed"));

        // The MIC is the digest of the very bytes openssl says were signed.
        Assert.Equal(sent.Sent!.Mic.Digest.ToArray(), SHA256.HashData(signed));
        if (compression == As2Compression.BeforeSigning)
        {
            Uncompress("signed");
            signed = File.ReadAllBytes(At("signed"));
        }

        Assert.Equal(As2Exchange.Edi, Split(signed).Body);
    }

    /// <summary>
    /// Cuts a multipart/signed file at its boundaries and has openssl check the signature over the first part's bytes, with
    /// alice's certificate and no other. No chain is built: LibreSSL 3.3 will not take a self-signed certificate whose key
    /// usage lacks keyCertSign as its own issuer.
    /// openssl's
    /// own multipart reader is not used: it is line oriented and was seen to alter binary content at the end of a part.
    /// </summary>
    private void Verify(string input, string output)
    {
        (As2Headers headers, byte[] body) = Split(File.ReadAllBytes(At(input)));
        string boundary = headers["Content-Type"]!.Split("boundary=\"")[1].Split('"')[0];
        byte[] first = Encoding.ASCII.GetBytes("--" + boundary + "\r\n");
        byte[] between = Encoding.ASCII.GetBytes("\r\n--" + boundary + "\r\n");
        byte[] rest = body[first.Length..];
        int end = rest.AsSpan().IndexOf(between);
        File.WriteAllBytes(At("part"), rest[..end]);
        string signature = Encoding.ASCII.GetString(Split(rest[(end + between.Length)..]).Body);
        File.WriteAllBytes(At("signature.der"), Convert.FromBase64String(signature.Split("\r\n--")[0]));
        OpenSsl("cms", "-verify", "-binary", "-inform", "DER", "-in", "signature.der", "-content", "part",
            "-nointern", "-certfile", "alice.pem", "-noverify", "-out", output);
    }

    private void Uncompress(string name)
    {
        Assert.SkipUnless(HasZlib.Value, "openssl is built without zlib");
        File.WriteAllBytes(At("compressed.der"), Split(File.ReadAllBytes(At(name))).Body);
        OpenSsl("cms", "-uncompress", "-binary", "-inform", "DER", "-in", "compressed.der", "-out", name);
    }

    private byte[] WriteEntity()
    {
        byte[] entity =
        [
            .. Encoding.ASCII.GetBytes("Content-Type: application/edi-x12\r\nContent-Disposition: attachment; filename=\"po.edi\"\r\n\r\n"),
            .. As2Exchange.Edi,
        ];
        File.WriteAllBytes(At("entity"), entity);
        return entity;
    }

    private void Compress(string input, string output)
    {
        Assert.SkipUnless(HasZlib.Value, "openssl is built without zlib");
        OpenSsl("cms", "-compress", "-binary", "-outform", "DER", "-in", input, "-out", "compressed.der");
        byte[] headers = Encoding.ASCII.GetBytes(
            "Content-Type: application/pkcs7-mime; smime-type=compressed-data; name=smime.p7z\r\nContent-Transfer-Encoding: binary\r\n\r\n");
        File.WriteAllBytes(At(output), [.. headers, .. File.ReadAllBytes(At("compressed.der"))]);
    }

    private void Sign(string input, string output, string digest = "sha256") => OpenSsl(
        "cms", "-sign", "-binary", "-crlfeol", "-md", digest, "-in", input, "-signer", "alice.pem", "-inkey", "alice.key", "-out", output);

    private async Task<As2IncomingMessage> Encrypted(string input, As2Partner? alice = null, params string[] options)
    {
        OpenSsl(["cms", "-encrypt", "-binary", "-outform", "DER", "-in", input, "-out", "message.der", .. options]);
        var headers = new As2Headers();
        headers.Add("Content-Type", "application/pkcs7-mime; smime-type=enveloped-data; name=smime.p7m");
        return await As2Exchange.Receive(Envelope(headers), File.ReadAllBytes(At("message.der")), alice);
    }

    private static void Accepted(As2IncomingMessage received, byte[] covered)
    {
        Assert.Null(received.Failure);
        Assert.Equal(As2Exchange.Edi, As2Exchange.Bytes(Assert.Single(received.Attachments).Content));
        Assert.Equal("po.edi", received.Attachments[0].FileName);
        Assert.Equal(SHA256.HashData(covered), received.Mic!.Digest.ToArray());
    }

    [Theory]
    [InlineData("v1.5")]
    [InlineData("oaep")]
    [InlineData("stream")]
    [InlineData("gcm")]
    public async Task WeOpenWhatOpenSslSignsAndEncrypts(string form)
    {
        Assert.SkipWhen(form == "gcm" && !HasAuthEnvelopedData.Value, "this openssl has no AuthEnvelopedData (AES-GCM in CMS)");
        byte[] entity = WriteEntity();
        Sign("entity", "signed");
        string[] options = form switch
        {
            "v1.5" => ["-aes128", "bob.pem"],
            "oaep" => ["-aes256", "-recip", "bob.pem", "-keyopt", "rsa_padding_mode:oaep", "-keyopt", "rsa_oaep_md:sha256"],
            "stream" => ["-aes256", "-stream", "bob.pem"],
            _ => ["-aes-256-gcm", "bob.pem"],
        };
        using As2IncomingMessage received = await Encrypted("signed", null, options);
        Accepted(received, entity);
        Assert.True(received is { WasSigned: true, WasEncrypted: true, WasCompressed: false });
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task WeOpenWhatOpenSslCompresses(bool beforeSigning)
    {
        byte[] entity = WriteEntity();
        if (beforeSigning)
        {
            Compress("entity", "compressed");
            Sign("compressed", "outer");
        }
        else
        {
            Sign("entity", "signed");
            Compress("signed", "outer");
        }

        byte[] covered = beforeSigning ? File.ReadAllBytes(At("compressed")) : entity;
        using As2IncomingMessage received = await Encrypted("outer", null, "-aes256", "bob.pem");
        Accepted(received, covered);
        Assert.True(received.WasCompressed);
    }

    [Fact]
    public async Task WeOpenClearSignedAndOpaqueSignedMessages()
    {
        byte[] entity = WriteEntity();
        As2Partner alice = AlicePartner with { RequireEncrypted = false };
        Sign("entity", "signed");
        (As2Headers headers, byte[] body) = Split(File.ReadAllBytes(At("signed")));
        using (As2IncomingMessage received = await As2Exchange.Receive(Envelope(headers), body, alice))
        {
            Accepted(received, entity);
        }

        OpenSsl("cms", "-sign", "-binary", "-nodetach", "-md", "sha256", "-outform", "DER", "-in", "entity",
            "-signer", "alice.pem", "-inkey", "alice.key", "-out", "opaque.der");
        var opaque = new As2Headers();
        opaque.Add("Content-Type", "application/pkcs7-mime; smime-type=signed-data");
        using As2IncomingMessage second = await As2Exchange.Receive(Envelope(opaque), File.ReadAllBytes(At("opaque.der")), alice);
        Accepted(second, entity);
    }

    [Fact]
    public async Task TripleDesAndSha1NeedTheProfileToSaySo()
    {
        byte[] entity = WriteEntity();
        Sign("entity", "signed", "sha1");
        As2Partner legacy = AlicePartner with
        {
            AllowedDigests = [As2DigestAlgorithm.Sha1],
            AllowedCiphers = [As2ContentCipher.TripleDesCbc],
        };
        using (As2IncomingMessage refused = await Encrypted("signed", null, "-des3", "bob.pem"))
        {
            Assert.Equal(As2Disposition.InsufficientMessageSecurity, refused.Disposition);
        }

        using As2IncomingMessage received = await Encrypted("signed", legacy, "-des3", "bob.pem");
        Assert.Null(received.Failure);
        Assert.Equal(CryptographicOperations.HashData(HashAlgorithmName.SHA1, entity), received.Mic!.Digest.ToArray());
    }

    [Fact]
    public async Task BadPaddingAndBadPlaintextGetTheSameDisposition()
    {
        WriteEntity();
        Sign("entity", "signed");

        // Anything after the signed body, which is how a probe would append chosen blocks, is refused.
        File.AppendAllText(At("signed"), "appended");
        using As2IncomingMessage appended = await Encrypted("signed", null, "-aes256", "bob.pem");
        File.WriteAllText(At("garbage"), "not a MIME entity");
        using As2IncomingMessage garbage = await Encrypted("garbage", null, "-aes256", "bob.pem");
        Assert.Equal(As2Disposition.DecryptionFailed, appended.Disposition);
        Assert.Equal(As2Disposition.DecryptionFailed, garbage.Disposition);

        byte[] message = File.ReadAllBytes(At("message.der"));
        message[^1] ^= 1;
        var headers = new As2Headers();
        headers.Add("Content-Type", "application/pkcs7-mime; smime-type=enveloped-data");
        using As2IncomingMessage padding = await As2Exchange.Receive(Envelope(headers), message);
        Assert.Equal(As2Disposition.DecryptionFailed, padding.Disposition);
    }
}
