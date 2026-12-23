using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.As2;

namespace OneFileTransfer.Fuzz;

// AS2. A message or a receipt is its HTTP headers, an empty line and the body.
internal static class As2Targets
{
    private const string Content = "ISA*00*the one content that is ever signed~";

    private static World? _world;

    public static IEnumerable<FuzzTarget> All =>
    [
        new("as2-message", Message, MessageSeeds),
        new("as2-receipt", Receipt, ReceiptSeeds),
        new("as2-server", Server, ServerSeeds),
        new("as2-fields", Fields, FieldSeeds),
    ];

    private static World Shared => _world ??= new World();

    private static As2Settings Processing => new()
    {
        Limits = new As2Limits
        {
            MaxMessageBytes = 1 << 18,
            MaxContentBytes = 1 << 18,
            MaxAuthenticatedEncryptionBytes = 1 << 18,
            MaxReceiptBytes = 1 << 16,
            MaxParts = 8,
            MaxHeaderBytes = 4096,
            MaxHeaders = 40,
        },
    };

    // Both ends of a partnership, and someone who is neither.
    private sealed class World
    {
        public World()
        {
            Local = Load(TestKeys.LocalCertificate, TestKeys.LocalKey);
            Partner = Load(TestKeys.PartnerCertificate, TestKeys.PartnerKey);
            Stranger = Load(TestKeys.StrangerCertificate, TestKeys.StrangerKey);
        }

        public X509Certificate2 Local { get; }

        public X509Certificate2 Partner { get; }

        public X509Certificate2 Stranger { get; }

        private static X509Certificate2 Load(string certificate, string key) => X509Certificate2.CreateFromPem(certificate, key);
    }

    private static As2Identity Identity(string name, X509Certificate2 certificate) => new() { Name = name, Keys = [new As2KeyPair(certificate)] };

    private static As2Partner Profile(string name, X509Certificate2 certificate, bool strict) => new()
    {
        Name = name,
        SigningCertificates = [certificate],
        EncryptionCertificates = [certificate],
        RequireSigned = strict,
        RequireEncrypted = strict,
    };

    private static readonly Uri ReceiptUrl = new("https://receipts.test/as2");

    private static (As2Headers Headers, byte[] Body) Split(byte[] data)
    {
        var headers = new As2Headers();
        int at = 0;
        for (int count = 0; at < data.Length && count < 40; count++)
        {
            int end = data.AsSpan(at).IndexOf((byte)'\n');
            string line = Encoding.Latin1.GetString(data, at, end < 0 ? data.Length - at : end);
            at = end < 0 ? data.Length : at + end + 1;
            if (line.Length == 0)
            {
                break;
            }

            if (line.IndexOf(':', StringComparison.Ordinal) is var colon and > 0)
            {
                try
                {
                    headers.Add(line[..colon], line[(colon + 1)..].Trim());
                }
                catch (ArgumentException)
                {
                }
            }
        }

        return (headers, data[at..]);
    }

    private static byte[] Join(As2Headers headers, Stream content)
    {
        var all = new MemoryStream();
        foreach ((string name, string value) in headers)
        {
            all.Write(Encoding.Latin1.GetBytes(name + ": " + value + "\n"));
        }

        all.WriteByte((byte)'\n');
        content.CopyTo(all);
        return all.ToArray();
    }

    private static As2OutgoingMessage Build(X509Certificate2 sender, bool sign, bool encrypt, bool compress, int attachments = 1, Uri? receiptTo = null)
    {
        var partner = Profile("them", Shared.Local, strict: true) with
        {
            Sign = sign,
            Encrypt = encrypt,
            Compression = compress ? As2Compression.BeforeSigning : default,
            AsynchronousReceiptUrl = receiptTo,
        };
        return Fuzzing.Wait(As2MessageBuilder.BuildAsync(
            Identity("us", sender),
            partner,
            [.. Enumerable.Range(0, attachments).Select(i => new As2Attachment { Content = new MemoryStream(Fuzzing.Bytes(Content)), FileName = $"order{i}.edi", ContentType = "application/edi-x12" })],
            settings: Processing));
    }

    // Built as the partner sends to us: its name is "us" in its own profile and "them" is ourselves.
    private static IEnumerable<byte[]> MessageSeeds()
    {
        foreach ((bool sign, bool encrypt, bool compress, int attachments) in (((bool, bool, bool, int)[])[ (true, true, false, 1), (true, false, false, 1), (false, false, false, 1), (false, true, false, 1), (true, true, true, 2), (false, false, true, 1) ]))
        {
            using As2OutgoingMessage message = Build(Shared.Partner, sign, encrypt, compress, attachments);
            yield return Join(message.Headers, message.Content);
        }

        // Signed well, by a certificate the profile does not name.
        using As2OutgoingMessage forged = Build(Shared.Stranger, true, false, false);
        yield return Join(forged.Headers, forged.Content);

        yield return Fuzzing.Bytes(
            "AS2-From: us\nAS2-To: them\nMessage-ID: <1@x>\nContent-Type: multipart/mixed; boundary=b\n\n--b\r\nContent-Type: text/plain\r\nContent-Transfer-Encoding: quoted-printable\r\nContent-Disposition: attachment; filename*=utf-8''..%2Fx\r\n\r\na=3D=\r\nb\r\n--b\r\nContent-Transfer-Encoding: base64\r\n\r\naGk=\r\n--b--\r\n");
    }

    private static void Message(byte[] data)
    {
        (As2Headers headers, byte[] body) = Split(data);
        foreach (bool strict in ((bool[])[ true, false ]))
        {
            As2Partner partner = Profile("us", Shared.Partner, strict);
            As2IncomingMessage? message = null;
            try
            {
                if (!Fuzzing.Typed(() => message = Fuzzing.Wait(Task.Run(() => As2MessageReader.ReadAsync(
                    Identity("them", Shared.Local), _ => partner, headers, new MemoryStream(body), Processing)))))
                {
                    continue;
                }

                Judge(message!, strict);
            }
            finally
            {
                message?.Dispose();
            }
        }
    }

    // Nothing is reported as signed, or accepted where a signature is required, unless it is what the partner signed.
    private static void Judge(As2IncomingMessage message, bool strict)
    {
        Fuzzing.Require(!strict || !message.IsAccepted || (message.WasSigned && message.WasEncrypted), "accepted with less security than the profile requires");
        if (!message.IsAccepted || !message.WasSigned)
        {
            return;
        }

        foreach (As2ReceivedAttachment attachment in message.Attachments)
        {
            var content = new MemoryStream();
            attachment.Content.Position = 0;
            attachment.Content.CopyTo(content);
            Fuzzing.Require(Fuzzing.Text(content.ToArray()) == Content, "reported as signed, but the partner never signed this");
        }
    }

    private static (As2Headers Headers, byte[] Body, As2SentMessage Sent) Answer(bool signed)
    {
        // The message identifier is fixed, so that a saved receipt still answers it.
        var partner = Profile("them", Shared.Local, strict: true) with { Receipt = signed ? As2ReceiptRequest.SignedReceipt : As2ReceiptRequest.UnsignedReceipt };
        using As2OutgoingMessage message = Fuzzing.Wait(As2MessageBuilder.BuildAsync(
            Identity("us", Shared.Partner),
            partner,
            [new As2Attachment { Content = new MemoryStream(Fuzzing.Bytes(Content)) }],
            new As2MessageOptions { MessageId = "<fixed@fuzz.test>" },
            settings: Processing));
        using As2IncomingMessage received = Fuzzing.Wait(As2MessageReader.ReadAsync(
            Identity("them", Shared.Local), _ => Profile("us", Shared.Partner, strict: true), message.Headers, message.Content, Processing));
        Fuzzing.Require(received.IsAccepted && received.Mic!.Matches(message.Sent!.Mic), "our own message is not accepted with its MIC");
        using As2OutgoingMessage receipt = Fuzzing.Wait(received.CreateReceiptAsync());
        var copy = new MemoryStream();
        receipt.Content.CopyTo(copy);
        return (receipt.Headers, copy.ToArray(), message.Sent!);
    }

    private static As2SentMessage? _sent;

    private static IEnumerable<byte[]> ReceiptSeeds()
    {
        foreach (bool signed in ((bool[])[ true, false ]))
        {
            (As2Headers headers, byte[] body, _) = Answer(signed);
            yield return Join(headers, new MemoryStream(body));
        }
    }

    private static void Receipt(byte[] data)
    {
        _sent ??= Answer(signed: true).Sent;
        (As2Headers headers, byte[] body) = Split(data);
        foreach (bool signed in ((bool[])[ true, false ]))
        {
            MessageDispositionNotification? receipt = null;
            As2SentMessage sent = _sent with { Receipt = signed ? As2ReceiptRequest.SignedReceipt : As2ReceiptRequest.UnsignedReceipt };
            if (Fuzzing.Typed(() => receipt = Fuzzing.Wait(Task.Run(() => MessageDispositionNotification.ReadAsync(
                    Identity("us", Shared.Partner), Profile("them", Shared.Local, strict: true), sent, headers, new MemoryStream(body), Processing))))
                && receipt!.IsSigned)
            {
                // Only genuine receipts for this message are ever signed, and they all say the same.
                Fuzzing.Require(receipt.ReceivedContentMic is null || receipt.ReceivedContentMic.Matches(sent.Mic), "a signed receipt with another MIC");
                Fuzzing.Require(receipt.Disposition?.Type == As2DispositionType.Processed, "a signed receipt with another disposition");
            }
        }
    }

    private static IEnumerable<byte[]> ServerSeeds()
    {
        foreach (bool secured in (bool[])[true, false])
        {
            using As2OutgoingMessage message = Build(Shared.Partner, secured, secured, false, 2);
            yield return Join(message.Headers, message.Content);
        }

        // A receipt asked for on another connection, and the receipt that answers a message of ours.
        using As2OutgoingMessage later = Build(Shared.Partner, true, true, false, receiptTo: ReceiptUrl);
        yield return Join(later.Headers, later.Content);
        foreach (byte[] receipt in ReceiptSeeds())
        {
            yield return receipt;
        }

        yield return Fuzzing.Bytes(
            "AS2-From: us\nAS2-To: them\nMessage-ID: <1@x>\nContent-Type: application/edi-x12\nContent-Disposition: attachment; filename=\"../../secret\"\n\ndata");
    }

    // The whole receiving side, down to the files it stores under names the sender chose.
    private static void Server(byte[] data)
    {
        var sandbox = new Sandbox();
        (As2Headers headers, byte[] body) = Split(data);
        var fields = new RecursiveAI.OneFileTransfer.Http.HttpFields();
        foreach ((string name, string value) in headers)
        {
            try
            {
                fields.Add(name, value);
            }
            catch (ArgumentException)
            {
            }
        }

        // A receipt comes back to the side that sent the message: there the names are the other way round.
        bool answering = headers["AS2-To"]?.Trim() == "us";
        _sent ??= Answer(signed: true).Sent;
        var store = new As2MemoryStore();
        Fuzzing.Wait(Task.Run(async () =>
        {
            await store.AddSentAsync("them", As2Http.Key(_sent.MessageId), _sent, default);
            await using var handler = new As2Handler(new As2ServerSettings
            {
                Host = sandbox.Host,
                Identity = answering ? Identity("us", Shared.Partner) : Identity("them", Shared.Local),
                Partners =
                [
                    answering
                        ? Profile("them", Shared.Local, strict: true) with { UserName = "alice" }
                        : Profile("us", Shared.Partner, strict: false) with { UserName = "alice", ReceiptDeliveryUrls = [ReceiptUrl] },
                ],
                Store = store,
                ReceiptDeliveryHandler = new ScriptedHandler("200\n\n"u8.ToArray()),
                ReceiptDeliveryAttempts = 1,
                ReceiptRetryDelay = TimeSpan.Zero,
                Processing = Processing,
                OnError = sandbox.Report,
            });
            Fuzzing.Require(RecursiveAI.OneFileTransfer.Http.HttpRequestTarget.TryParse("/as2", out var target), "no target");
            var exchange = new MemoryExchange("POST", target!, fields, body);
            await Fuzzing.TypedAsync(() => handler.HandleAsync(exchange));
        }));
        sandbox.Check();
    }

    private static IEnumerable<byte[]> FieldSeeds() => ((string[])[
        "multipart/signed; protocol=\"application/pkcs7-signature\"; micalg=sha-256; boundary=\"a b\"",
        "attachment; filename*0*=utf-8''a%20; filename*1=b", "\"an \\\"AS2\\\" name\"", "automatic-action/MDN-sent-automatically; processed/error: authentication-failed",
        "7v7F++fQaNB1sVLFtMRp+dF+eG4=, sha1",
    ]).Select(Fuzzing.Bytes);

    private static void Fields(byte[] data)
    {
        string text = Fuzzing.Text(data);
        Fuzzing.Typed(() =>
        {
            MimeValue value = MimeValue.Parse(text);
            foreach ((string name, string parameter) in value.Parameters)
            {
                Fuzzing.Require(name.Length + parameter.Length <= 2 * text.Length + 16, "a parameter longer than its field");
            }
        });
        if (As2Name.TryParse(text, out string name))
        {
            Fuzzing.Require(As2Name.TryParse(As2Name.Format(name), out string again) && again == name, "an AS2 name does not read back");
        }

        Fuzzing.Typed(() =>
        {
            if (As2Disposition.Parse(text) is { } disposition)
            {
                Fuzzing.Require(As2Disposition.Parse(disposition.ToString()) is { } again && again.Type == disposition.Type, "a disposition does not read back");
            }
        });
        if (MessageIntegrityCheck.TryParse(text, out MessageIntegrityCheck? check))
        {
            Fuzzing.Require(MessageIntegrityCheck.TryParse(check!.ToString(), out MessageIntegrityCheck? again) && again!.Matches(check), "a MIC does not read back");
        }
    }
}
