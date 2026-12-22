using System.Buffers;
using System.IO.Compression;
using RecursiveAI.OneCrypto.Asn1;
using RecursiveAI.OneCrypto.Wire.Cms;

namespace RecursiveAI.OneFileTransfer.As2;

/// <summary>CMS framing around OneCrypto's messages. No cryptography happens here.</summary>
internal static class CmsLayers
{
    private static readonly Asn1Tag Explicit0 = Asn1Tag.Context(0, true);

    /// <summary>
    /// Writes a CompressedData (RFC 3274 §1.1) as indefinite-length BER, compressing as it goes, so memory does not grow with the
    /// content.
    /// </summary>
    public static async Task CompressAsync(Stream content, Stream output, CancellationToken cancellationToken)
    {
        var w = new BerStreamWriter(output);
        w.BeginIndefinite(Asn1Tag.Sequence);
        w.WriteEncodedValue(DerWriter.Oid(CmsOids.CompressedData));
        w.BeginIndefinite(Explicit0);
        w.BeginIndefinite(Asn1Tag.Sequence);
        w.WriteEncodedValue(DerWriter.SignedInteger(0));
        w.WriteEncodedValue(DerWriter.Sequence(DerWriter.Oid(CmsOids.ZlibCompress)));
        w.BeginIndefinite(Asn1Tag.Sequence);
        w.WriteEncodedValue(DerWriter.Oid(CmsOids.Data));
        w.BeginIndefinite(Explicit0);
        w.BeginIndefinite(new Asn1Tag(Asn1Tags.OctetString));
        var compressed = new MemoryStream();
        using (var zlib = new ZLibStream(compressed, CompressionLevel.Optimal, leaveOpen: true))
        {
            byte[] buffer = new byte[64 * 1024];
            int n;
            while ((n = await content.ReadAsync(buffer, cancellationToken).ConfigureAwait(false)) > 0)
            {
                zlib.Write(buffer, 0, n);
                if (compressed.Length >= 64 * 1024)
                {
                    Segment(w, compressed);
                }
            }
        }

        Segment(w, compressed);
        for (int i = 0; i < 6; i++)
        {
            w.End();
        }
    }

    private static void Segment(BerStreamWriter w, MemoryStream compressed)
    {
        if (compressed.Length > 0)
        {
            w.WriteDefinite(new Asn1Tag(Asn1Tags.OctetString), compressed.GetBuffer().AsSpan(0, (int)compressed.Length));
            compressed.SetLength(0);
        }
    }

    /// <summary>Refuses a message followed by anything: the streaming readers stop at its end and would ignore it.</summary>
    public static void RequireWhole(Stream message) => Read(message, static r =>
    {
        Skip(r, r.ReadToken());
        return r.AtEnd ? string.Empty : throw new TransferProtocolException("There is data after the CMS structure.");
    });

    /// <summary>The content type of a ContentInfo.</summary>
    public static string ContentType(Stream message) => Read(message, static r =>
    {
        Start(r);
        return Oid(r, r.ReadToken());
    });

    /// <summary>
    /// The content-encryption algorithm an EnvelopedData or AuthEnvelopedData names. It is read ahead of decrypting so that an
    /// algorithm the partner may not use is refused before any key is.
    /// </summary>
    public static string ContentCipher(Stream message) => Read(message, static r =>
    {
        Start(r);
        Skip(r, r.ReadToken()); // content type
        Start(r); // [0]
        Start(r); // EnvelopedData
        Skip(r, r.ReadToken()); // version
        Asn1Token t = r.ReadToken();
        if (t.Tag.TagClass == Explicit0.TagClass && t.Tag.TagNumber == 0)
        {
            Skip(r, t); // originatorInfo
            t = r.ReadToken();
        }

        Skip(r, t); // recipientInfos
        Start(r); // EncryptedContentInfo
        Skip(r, r.ReadToken()); // content type
        Start(r); // AlgorithmIdentifier
        return Oid(r, r.ReadToken());
    });

    private static string Read(Stream message, Func<Asn1StreamReader, string> read)
    {
        message.Position = 0;
        try
        {
            return read(new Asn1StreamReader(message, Asn1Rules.Ber));
        }
        catch (Exception e) when (e is FormatException or InvalidOperationException or ArgumentException)
        {
            throw new TransferProtocolException("The CMS structure is malformed.", e);
        }
        finally
        {
            message.Position = 0;
        }
    }

    private static void Start(Asn1StreamReader r)
    {
        if (r.ReadToken().Kind != Asn1TokenKind.StartConstructed)
        {
            throw new TransferProtocolException("The CMS structure is malformed.");
        }
    }

    private static string Oid(Asn1StreamReader r, Asn1Token t)
    {
        if (t.Kind != Asn1TokenKind.Primitive || t.Length > 64)
        {
            throw new TransferProtocolException("The CMS structure is malformed.");
        }

        byte[] content = r.ReadContent();
        byte[] element = [0x06, (byte)content.Length, .. content];
        return new Asn1Reader(element, Asn1Rules.Ber).ReadObjectIdentifier();
    }

    private static void Skip(Asn1StreamReader r, Asn1Token t)
    {
        if (t.Kind == Asn1TokenKind.EndConstructed)
        {
            throw new TransferProtocolException("The CMS structure is malformed.");
        }

        if (t.Kind == Asn1TokenKind.Primitive)
        {
            Drain(r);
            return;
        }

        for (int depth = 1; depth > 0;)
        {
            Asn1Token next = r.ReadToken();
            if (next.Kind == Asn1TokenKind.StartConstructed)
            {
                depth++;
            }
            else if (next.Kind == Asn1TokenKind.EndConstructed)
            {
                depth--;
            }
            else
            {
                Drain(r);
            }
        }
    }

    private static void Drain(Asn1StreamReader r)
    {
        byte[] buffer = ArrayPool<byte>.Shared.Rent(64 * 1024);
        while (r.Read(buffer) > 0)
        {
        }

        ArrayPool<byte>.Shared.Return(buffer);
    }
}
