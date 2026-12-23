using System.Security.Cryptography;
using RecursiveAI.OneCrypto;

namespace RecursiveAI.OneFileTransfer.As2;

/// <summary>Why something from a partner is not accepted, and the disposition that says so.</summary>
internal sealed class Refusal(As2Disposition disposition, FileTransferException failure) : Exception(failure.Message, failure)
{
    public As2Disposition Disposition => disposition;

    public FileTransferException Failure => failure;

    public static Refusal Authentication(string why) => new(As2Disposition.AuthenticationFailed, new AuthenticationFailedException(why));

    public static Refusal Integrity(string why) => new(As2Disposition.IntegrityCheckFailed, new TransferProtocolException(why));

    public static Refusal Insufficient(string why) => new(As2Disposition.InsufficientMessageSecurity, new PermissionDeniedException(why));

    public static Refusal Malformed(string why, Exception? cause = null) =>
        new(As2Disposition.UnexpectedProcessingError, new TransferProtocolException(why, cause));
}

/// <summary>Verification of the two forms of SignedData against a partner profile (RFC 8551 §3.5).</summary>
internal static class As2Signatures
{
    private const int MaxSignatureBytes = 1024 * 1024;

    /// <summary>Splits and checks a multipart/signed entity (RFC 1847 §2.1).</summary>
    /// <returns>The signed part, its integrity check, why it is refused if it is, and what its signatures cover.</returns>
    public static async Task<(MimeEntity Signed, MessageIntegrityCheck Mic, Refusal? Refusal, IReadOnlyList<string> CoveredDigests)> VerifyDetachedAsync(
        MimeEntity entity, As2Partner partner, Spools spools, CancellationToken cancellationToken)
    {
        As2Settings settings = spools.Settings;
        List<MimeEntity> parts = await Multipart.SplitAsync(entity, entity.ContentType["boundary"], settings.Limits, cancellationToken, requireNullEpilogue: true).ConfigureAwait(false);
        if (parts.Count != 2 || parts[1].ContentType.Value is not ("application/pkcs7-signature" or "application/x-pkcs7-signature"))
        {
            throw Refusal.Malformed("A multipart/signed body is not a content part followed by a signature.");
        }

        var encoded = new SpoolStream(settings with { SpoolThresholdBytes = MaxSignatureBytes }, MaxSignatureBytes);
        using (encoded)
        {
            await TransferEncoding.DecodeAsync(parts[1].Headers["Content-Transfer-Encoding"], parts[1].Body(), encoded, cancellationToken).ConfigureAwait(false);
            encoded.Position = 0;
            byte[] der = new byte[encoded.Length];
            encoded.ReadExactly(der);
            SignedData signedData = SignedData.Parse(der);
            As2DigestAlgorithm digest = DigestOf(signedData.Signers);
            var mic = new MessageIntegrityCheck(digest, await As2Algorithms.HashAsync(digest, parts[0].Whole(), cancellationToken).ConfigureAwait(false));
            SignedDataReport report = await signedData.VerifyAsync(parts[0].Whole(), Options(partner), cancellationToken).ConfigureAwait(false);
            Refusal? refusal = Judge(report, partner, settings);
            IReadOnlyList<string> covered = refusal is null
                ? await CoveredDigestsAsync(signedData.Signers, parts[0].Whole(), cancellationToken).ConfigureAwait(false)
                : [];
            return (parts[0], mic, refusal, covered);
        }
    }

    /// <summary>
    /// A digest of the octets each signature covers (RFC 5652 §5.4): the signed attributes, else the content. The signature
    /// value would not do: an ECDSA signature has a second form that anyone can derive and that verifies as well.
    /// </summary>
    public static async Task<IReadOnlyList<string>> CoveredDigestsAsync(
        IEnumerable<SignerInfo> signers, Stream content, CancellationToken cancellationToken)
    {
        var digests = new List<string>(1);
        string? ofContent = null;
        foreach (SignerInfo signer in signers)
        {
            string digest = signer.SignedAttributesToVerify() is { } attributes
                ? Convert.ToHexStringLower(SHA256.HashData(attributes))
                : ofContent ??= Convert.ToHexStringLower(
                    await As2Algorithms.HashAsync(As2DigestAlgorithm.Sha256, content, cancellationToken).ConfigureAwait(false));
            if (!digests.Contains(digest))
            {
                digests.Add(digest);
            }
        }

        return digests;
    }

    public static SignedDataVerifyOptions Options(As2Partner partner) =>
        new() { ExtraCertificates = [.. partner.SigningCertificates.Select(static c => Certificate.Parse(c.RawData))] };

    public static As2DigestAlgorithm DigestOf(IReadOnlyList<SignerInfo> signers) =>
        signers.Count > 0 && As2Algorithms.FromOid(signers[0].DigestAlgorithm.Oid) is { } digest
            ? digest
            : throw Refusal.Insufficient("The signature has no signer with a supported digest algorithm.");

    /// <summary>
    /// The signer has to be one of the partner's certificates, octet for octet, and valid now. Nothing a message carries adds to
    /// that: its certificates are not trusted and no chain is built.
    /// </summary>
    public static Refusal? Judge(SignedDataReport report, As2Partner partner, As2Settings settings)
    {
        DateTimeOffset now = settings.TimeProvider.GetUtcNow();
        if (report.Signers.Count == 0)
        {
            return Refusal.Authentication("The signature names no signer.");
        }

        foreach (SignerReport signer in report.Signers)
        {
            Certificate? certificate = signer.Certificate;
            if (certificate is null || !partner.SigningCertificates.Any(c => certificate.Encoded.Span.SequenceEqual(c.RawData)))
            {
                return Refusal.Authentication("The signer is not one of the partner's certificates.");
            }

            if (now < certificate.NotBefore || now > certificate.NotAfter)
            {
                return Refusal.Authentication("The partner's signing certificate is expired or not yet valid.");
            }
        }

        if (report.IsValid)
        {
            // Judged last, so that this refusal means the signature itself was good.
            return report.Signers.All(s => As2Algorithms.FromOid(s.Signer.DigestAlgorithm.Oid) is { } d && partner.AllowedDigests.Contains(d))
                ? null
                : Refusal.Insufficient("The signature uses a digest the partner profile does not allow.");
        }

        bool altered = report.Signers.Any(static s => s.Checks.Any(static c => c.Status == CmsCheckStatus.Failed && c.Rule is "signature" or "message-digest"));
        return altered
            ? Refusal.Integrity("The signature does not match the content.")
            : Refusal.Authentication("The signature does not verify.");
    }
}
