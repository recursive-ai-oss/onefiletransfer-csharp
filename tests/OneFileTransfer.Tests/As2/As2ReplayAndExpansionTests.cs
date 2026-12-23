using System.Net;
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
