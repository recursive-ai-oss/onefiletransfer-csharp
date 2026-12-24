using System.Net;
using System.Net.Sockets;
using System.Net.Http;
using System.Text.RegularExpressions;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.Wire.Cms;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Auditing;
using RecursiveAI.OneFileTransfer.As2;
using RecursiveAI.OneFileTransfer.Events;
using RecursiveAI.OneFileTransfer.Limits;
using RecursiveAI.OneFileTransfer.Sessions;
using RecursiveAI.OneFileTransfer.Stores;
using RecursiveAI.OneFileTransfer.Users;
using static OneFileTransfer.Tests.As2.As2TestPartners;

namespace OneFileTransfer.Tests.As2;

/// <summary>Bob serves AS2 on loopback; the files of his partner Alice go to the user of her name.</summary>
internal sealed class As2Bob : IAsyncDisposable
{
    private As2Bob()
    {
    }

    public MemoryFileStore Store { get; } = new(64 * 1024 * 1024);

    public List<string> Uploads { get; } = [];

    public AuditLog Audit { get; } = new();

    public List<Exception> Errors { get; } = [];

    public As2Server Server { get; private set; } = null!;

    public TransferHost Host { get; private set; } = null!;

    public Uri Url => new($"http://127.0.0.1:{Server.LocalEndPoint.Port}/as2");

    /// <summary>Alice's profile of this server.</summary>
    public As2Partner Partner => BobPartner with { Url = Url };

    public static As2Bob Start(
        As2Partner? alice = null,
        Permissions permissions = Permissions.All,
        long? quota = null,
        TransferLimits? limits = null,
        Func<PreCommitEvent, bool>? preCommit = null,
        Func<As2ServerSettings, As2ServerSettings>? configure = null,
        IFileStore? store = null)
    {
        var bob = new As2Bob();
        Storage storage = Storage.Custom(store ?? bob.Store);
        var host = new TransferHost(new TransferHostSettings
        {
            Authenticator = new CallbackAuthenticator((credential, _, _) => new(
                credential is PartnerCredential { UserName: Alice }
                    ? new User(Alice, storage) { Permissions = permissions, QuotaBytes = quota }
                    : null)),
            Limits = limits ?? new TransferLimits(),
            Audit = bob.Audit.Add,
            Events = new TransferEvents
            {
                OnUpload = (e, _) =>
                {
                    // Messages sent at once are stored at once.
                    lock (bob.Uploads)
                    {
                        bob.Uploads.Add(e.Path.Value);
                    }

                    return default;
                },
                PreCommit = preCommit is null ? null : (e, _) => new(preCommit(e)),
            },
        });
        bob.Host = host;
        var settings = new As2ServerSettings
        {
            Host = host,
            Identity = BobIdentity,
            Partners = [alice ?? AlicePartner],
            EndPoint = new IPEndPoint(IPAddress.Loopback, 0),
            OnError = bob.Errors.Add,
        };
        bob.Server = As2Server.Start(configure?.Invoke(settings) ?? settings);
        return bob;
    }

    public async Task<string[]> FilesAsync(string directory = Alice)
    {
        ListPage page = await Store.ListAsync(VirtualPath.ParseRelative(directory), new ListRequest(), default);
        return [.. page.Entries.Select(e => e.Path.Name).Order(StringComparer.Ordinal)];
    }

    public async Task<byte[]> ReadAsync(string name)
    {
        await using Stream stream = await Store.OpenReadAsync(VirtualPath.ParseRelative(Alice + "/" + name), default, default);
        var copy = new MemoryStream();
        await stream.CopyToAsync(copy);
        return copy.ToArray();
    }

    public ValueTask DisposeAsync() => Server.DisposeAsync();
}

/// <summary>Posts as it stands, without the client's checks.</summary>
internal static class As2Raw
{
    private static readonly HttpClient Http = new();

    public static async Task<(int Status, As2Headers Headers, byte[] Body)> PostAsync(Uri url, As2Headers headers, byte[] body)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, url) { Content = new ByteArrayContent(body) };
        foreach ((string name, string value) in headers)
        {
            if (name != "Content-Length" && !request.Headers.TryAddWithoutValidation(name, value))
            {
                request.Content.Headers.TryAddWithoutValidation(name, value);
            }
        }

        using HttpResponseMessage response = await Http.SendAsync(request);
        var back = new As2Headers();
        foreach (var field in response.Headers.NonValidated.Concat(response.Content.Headers.NonValidated))
        {
            back.Add(field.Key, field.Value.ToString());
        }

        return ((int)response.StatusCode, back, await response.Content.ReadAsByteArrayAsync());
    }

    public static Task<(int Status, As2Headers Headers, byte[] Body)> PostAsync(Uri url, As2OutgoingMessage message) =>
        PostAsync(url, message.Headers, As2Exchange.Bytes(message.Content));
}

internal sealed class Interceptor(Func<HttpRequestMessage, Func<Task<HttpResponseMessage>>, Task<HttpResponseMessage>> intercept)
    : DelegatingHandler(new SocketsHttpHandler())
{
    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
        intercept(request, () => base.SendAsync(request, cancellationToken));
}

public sealed class As2TransportTests
{
    internal static As2Client Client(As2Partner partner, IAs2Store? store = null, HttpMessageHandler? handler = null) => new(new As2ClientSettings
    {
        Identity = AliceIdentity,
        Partner = partner,
        Store = store ?? new As2MemoryStore(),
        HttpHandler = handler,
        RetryDelay = TimeSpan.FromMilliseconds(10),
    });

    private static Task<As2OutgoingMessage> Build(As2Partner partner, params As2Attachment[] files) => As2Exchange.Build(partner, null, files);

    private static async Task<MessageDispositionNotification> ReceiptOf(As2Bob bob, As2OutgoingMessage message)
    {
        (int status, As2Headers headers, byte[] body) = await As2Raw.PostAsync(bob.Url, message);
        Assert.Equal(200, status);
        return await As2Exchange.ReadReceipt(message.Sent!, headers, body);
    }

    [Fact]
    public async Task ASentFileLandsInThePartnersStorageWithAProvenReceipt()
    {
        await using As2Bob bob = As2Bob.Start();
        using As2Client client = Client(bob.Partner);

        As2SendResult result = await client.SendAsync(new MemoryStream(As2Exchange.Edi), "order.edi");

        Assert.True(result.IsDelivered, result.Receipt?.Failure?.Message);
        Assert.True(result.Receipt!.IsSigned);
        Assert.False(result.IsReceiptPending);
        Assert.Equal(["/order.edi"], bob.Uploads);
        Assert.Equal(As2Exchange.Edi, await bob.ReadAsync("order.edi"));
    }

    [Fact]
    public async Task SendsFromAStorageTargetAndOverTheStaticVerb()
    {
        await using As2Bob bob = As2Bob.Start();
        var outbox = new MemoryFileStore(1 << 20);
        await using (IFileUpload upload = await outbox.BeginWriteAsync(VirtualPath.ParseRelative("a.txt"), new FileWriteOptions(), default))
        {
            await upload.WriteAsync("abc"u8.ToArray(), default);
            await upload.CommitAsync(default);
        }

        using As2Client client = Client(bob.Partner);
        Assert.True((await client.SendAsync(Storage.Custom(outbox), "a.txt")).IsDelivered);

        string file = Path.Combine(Path.GetTempPath(), "as2-" + Path.GetRandomFileName());
        await File.WriteAllTextAsync(file, "xyz");
        try
        {
            Assert.True((await As2Client.SendFileAsync(AliceIdentity, bob.Partner, file)).IsDelivered);
        }
        finally
        {
            File.Delete(file);
        }

        Assert.Equal(2, bob.Uploads.Count);
    }

    [Fact]
    public async Task ADelayedReceiptArrivesAtTheSendersServerAndCountsOnce()
    {
        var store = new As2MemoryStore();
        var received = new TaskCompletionSource<As2ReceiptEvent>(TaskCreationOptions.RunContinuationsAsynchronously);
        int count = 0;
        // Alice's own server, which takes Bob's receipts.
        var aliceHost = new TransferHost(new TransferHostSettings { Authenticator = CallbackAuthenticator.Passwords((_, _) => null) });
        await using As2Server alice = As2Server.Start(new As2ServerSettings
        {
            Host = aliceHost,
            Identity = AliceIdentity,
            Partners = [BobPartner],
            EndPoint = new IPEndPoint(IPAddress.Loopback, 0),
            Store = store,
            OnReceipt = (e, _) =>
            {
                Interlocked.Increment(ref count);
                received.TrySetResult(e);
                return default;
            },
        });
        var url = new Uri($"http://127.0.0.1:{alice.LocalEndPoint.Port}/receipts");

        (As2Headers Headers, byte[] Body) posted = (new As2Headers(), []);
        using var capture = new Interceptor(async (request, send) =>
        {
            var headers = new As2Headers();
            foreach (var field in request.Headers.NonValidated.Concat(request.Content!.Headers.NonValidated))
            {
                headers.Add(field.Key, field.Value.ToString());
            }

            posted = (headers, await request.Content.ReadAsByteArrayAsync());
            return await send();
        });
        await using As2Bob bob = As2Bob.Start(
            AlicePartner with { ReceiptDeliveryUrls = [url] }, configure: s => s with { ReceiptDeliveryHandler = capture });
        using As2Client client = Client(bob.Partner with { AsynchronousReceiptUrl = url }, store);

        As2SendResult result = await client.SendAsync(new MemoryStream(As2Exchange.Edi), "order.edi");
        Assert.True(result.IsReceiptPending);
        Assert.Null(result.Receipt);
        As2ReceiptEvent arrived = await received.Task.WaitAsync(TimeSpan.FromSeconds(20));
        Assert.True(arrived.Receipt.IsDelivered, arrived.Receipt.Failure?.Message);
        Assert.Equal(result.MessageId, arrived.Sent.MessageId);

        // The same receipt again matches nothing any more.
        Assert.Equal(404, (await As2Raw.PostAsync(url, posted.Headers, posted.Body)).Status);

        // Nor does it from a name that is not a partner.
        var stranger = new As2Headers();
        foreach ((string name, string value) in posted.Headers)
        {
            stranger.Add(name, name == "AS2-From" ? "mallory" : value);
        }

        Assert.Equal(403, (await As2Raw.PostAsync(url, stranger, posted.Body)).Status);
        Assert.Equal(1, count);
    }

    [Fact]
    public async Task AReceiptThatIsNotThePartnersLeavesTheMessageWaiting()
    {
        var store = new As2MemoryStore();
        int count = 0;
        var host = new TransferHost(new TransferHostSettings { Authenticator = CallbackAuthenticator.Passwords((_, _) => null) });
        await using As2Server alice = As2Server.Start(new As2ServerSettings
        {
            Host = host,
            Identity = AliceIdentity,
            Partners = [BobPartner, new As2Partner { Name = "carol", SigningCertificates = [StrangerCertificate] }],
            EndPoint = new IPEndPoint(IPAddress.Loopback, 0),
            Store = store,
            OnReceipt = (_, _) =>
            {
                count++;
                return default;
            },
        });
        var url = new Uri($"http://127.0.0.1:{alice.LocalEndPoint.Port}/");
        using As2OutgoingMessage sent = await Build(BobPartner);
        string id = sent.MessageId.Trim('<', '>');
        await store.AddSentAsync(Bob, id, sent.Sent!, default);
        using As2IncomingMessage incoming = await As2Exchange.Receive(sent.Headers, As2Exchange.Bytes(sent.Content));
        using As2OutgoingMessage good = await incoming.CreateReceiptAsync();

        // Unsigned although a signed one was asked for, then signed by the wrong key.
        As2Headers unasked = new();
        foreach ((string name, string value) in sent.Headers)
        {
            if (name != "Disposition-Notification-Options")
            {
                unasked.Add(name, value);
            }
        }

        using As2IncomingMessage again = await As2Exchange.Receive(unasked, As2Exchange.Bytes(sent.Content));
        using As2OutgoingMessage unsigned = await again.CreateReceiptAsync();
        Assert.Equal(400, (await As2Raw.PostAsync(url, unsigned)).Status);
        using As2IncomingMessage impostor = await As2Exchange.Receive(sent.Headers, As2Exchange.Bytes(sent.Content), bob: Identity(Bob, BobCertificate));
        As2Headers carol = new();
        foreach ((string name, string value) in good.Headers)
        {
            carol.Add(name, name == "AS2-From" ? "carol" : value);
        }

        Assert.Equal(404, (await As2Raw.PostAsync(url, carol, As2Exchange.Bytes(good.Content))).Status);
        byte[] altered = As2Exchange.Bytes(good.Content);
        string text = Encoding.Latin1.GetString(altered).Replace("MDN-sent-automatically; processed", "MDN-sent-automatically; processee", StringComparison.Ordinal);
        Assert.Equal(400, (await As2Raw.PostAsync(url, good.Headers, Encoding.Latin1.GetBytes(text))).Status);
        Assert.Equal(0, count);

        Assert.Equal(200, (await As2Raw.PostAsync(url, good)).Status);
        Assert.Equal(1, count);
    }

    [Fact]
    public async Task AMessageSentAgainIsStoredOnceAndAnsweredAsBefore()
    {
        await using As2Bob bob = As2Bob.Start();
        using As2OutgoingMessage message = await Build(BobPartner);

        (int Status, As2Headers Headers, byte[] Body) first = await As2Raw.PostAsync(bob.Url, message);
        (int Status, As2Headers Headers, byte[] Body) second = await As2Raw.PostAsync(bob.Url, message);

        Assert.Equal(first.Body, second.Body);
        Assert.Equal(first.Headers["Message-ID"], second.Headers["Message-ID"]);
        Assert.Single(bob.Uploads);
        Assert.Equal(["order.edi"], await bob.FilesAsync());
    }

    [Fact]
    public async Task ALostResponseIsResentUnderTheSameIdAndStoredOnce()
    {
        await using As2Bob bob = As2Bob.Start();
        var ids = new List<string>();
        using var lossy = new Interceptor(async (request, send) =>
        {
            ids.Add(request.Headers.GetValues("Message-ID").Single());
            HttpResponseMessage response = await send();
            if (ids.Count == 1)
            {
                response.Dispose();
                throw new HttpRequestException("the response was lost");
            }

            return response;
        });
        using As2Client client = Client(bob.Partner, handler: lossy);

        As2SendResult result = await client.SendAsync(new MemoryStream(As2Exchange.Edi), "order.edi");

        Assert.True(result.IsDelivered);
        Assert.Equal(2, result.Attempts);
        Assert.Equal(ids[0], ids[1]);
        Assert.Single(bob.Uploads);
    }

    [Theory]
    [InlineData(HttpStatusCode.ServiceUnavailable, 3, typeof(TransferProtocolException))]
    [InlineData(HttpStatusCode.Forbidden, 1, typeof(TransferProtocolException))]
    [InlineData(HttpStatusCode.Redirect, 1, typeof(TransferProtocolException))]
    public async Task OnlyTransientFailuresAreTriedAgain(HttpStatusCode status, int attempts, Type failure)
    {
        int posts = 0;
        using var refusing = new Interceptor((_, _) =>
        {
            posts++;
            return Task.FromResult(new HttpResponseMessage(status));
        });
        using As2Client client = Client(BobPartner with { Url = new Uri("http://127.0.0.1:9/") }, handler: refusing);

        await Assert.ThrowsAsync(failure, () => client.SendAsync(new MemoryStream([1]), "a"));
        Assert.Equal(attempts, posts);
    }

    [Fact]
    public async Task AFailingReceiptIsReturnedAndNotResent()
    {
        await using As2Bob bob = As2Bob.Start(permissions: Permissions.ReadOnly);
        int posts = 0;
        using var counting = new Interceptor((_, send) =>
        {
            posts++;
            return send();
        });
        using As2Client client = Client(bob.Partner, handler: counting);

        As2SendResult result = await client.SendAsync(new MemoryStream(As2Exchange.Edi), "order.edi");

        Assert.False(result.IsDelivered);
        Assert.Equal("unexpected-processing-error", result.Receipt!.Disposition!.Description);
        Assert.Equal(1, posts);
        Assert.Empty(bob.Uploads);
    }

    public static TheoryData<string> Refusals => new(["quota", "hook", "hook-second", "storage", "storage-second"]);

    [Theory]
    [MemberData(nameof(Refusals))]
    public async Task ARefusedCommitReportsFailureAndLeavesNoFile(string how)
    {
        var failing = new FailingStore(how == "storage" ? 1 : how == "storage-second" ? 2 : int.MaxValue);
        await using As2Bob bob = As2Bob.Start(
            quota: how == "quota" ? As2Exchange.Edi.Length + 10 : null,
            preCommit: how switch
            {
                "hook" => _ => false,
                "hook-second" => e => e.Path.Name != "two.edi",
                _ => null,
            },
            store: failing);
        using As2OutgoingMessage message = await Build(
            BobPartner, As2Exchange.File(As2Exchange.Edi, "one.edi"), As2Exchange.File(As2Exchange.Edi, "two.edi"));

        MessageDispositionNotification receipt = await ReceiptOf(bob, message);

        Assert.False(receipt.IsDelivered);
        Assert.Equal("unexpected-processing-error", receipt.Disposition!.Description);
        Assert.Empty(bob.Uploads);
        ListPage left = await failing.Inner.ListAsync(VirtualPath.Root, new ListRequest { Recursive = true }, default);
        Assert.DoesNotContain(left.Entries, e => !e.IsDirectory);
    }

    [Theory]
    [InlineData("../escape.edi")]
    [InlineData("a/b.edi")]
    [InlineData("a\\b.edi")]
    [InlineData("..")]
    [InlineData("CON")]
    [InlineData("nul.txt")]
    [InlineData("c:x")]
    public async Task AnUnsafeFileNameRefusesTheWholeMessage(string name)
    {
        await using As2Bob bob = As2Bob.Start();
        using As2OutgoingMessage message = await Build(
            BobPartner, As2Exchange.File(As2Exchange.Edi, "fine.edi"), As2Exchange.File(As2Exchange.Edi, name));

        MessageDispositionNotification receipt = await ReceiptOf(bob, message);

        Assert.False(receipt.IsDelivered);
        Assert.Empty(bob.Uploads);
        Assert.DoesNotContain((await bob.Store.ListAsync(VirtualPath.Root, new ListRequest { Recursive = true }, default)).Entries, e => !e.IsDirectory);
    }

    [Fact]
    public async Task SameNamesDoNotReplaceEachOther()
    {
        await using As2Bob bob = As2Bob.Start(configure: s => s with { InboundDirectory = "in/as2" });
        using As2OutgoingMessage both = await Build(
            BobPartner, As2Exchange.File("1"u8.ToArray(), "a.edi"), As2Exchange.File("2"u8.ToArray(), "A.edi"), As2Exchange.File("3"u8.ToArray(), null));
        Assert.True((await ReceiptOf(bob, both)).IsDelivered);
        using As2OutgoingMessage later = await Build(BobPartner, As2Exchange.File("4"u8.ToArray(), "a.edi"));
        Assert.True((await ReceiptOf(bob, later)).IsDelivered);

        string[] files = await bob.FilesAsync(Alice + "/in/as2");
        Assert.Equal(4, files.Length);
        Assert.Contains("a.edi", files);
        Assert.Contains("A (2).edi", files);
        Assert.Contains("a (2).edi", files);
        Assert.Contains(files, f => f.StartsWith("as2-", StringComparison.Ordinal));
        Assert.Equal("1"u8.ToArray(), await bob.ReadAsync("in/as2/a.edi"));
    }

    [Theory]
    [InlineData(false, true)]
    [InlineData(true, false)]
    public async Task MissingSecurityIsRefused(bool sign, bool encrypt)
    {
        await using As2Bob bob = As2Bob.Start();
        using As2OutgoingMessage message = await Build(BobPartner with { Sign = sign, Encrypt = encrypt, Cipher = As2ContentCipher.Aes256Gcm });

        MessageDispositionNotification receipt = await ReceiptOf(bob, message);

        Assert.Equal("insufficient-message-security", receipt.Disposition!.Description);
        Assert.Empty(bob.Uploads);
    }

    [Theory]
    [InlineData("AS2-From", "mallory")]
    [InlineData("AS2-To", "someone-else")]
    public async Task UnknownNamesAreTurnedAway(string header, string value)
    {
        await using As2Bob bob = As2Bob.Start();
        using As2OutgoingMessage message = await Build(BobPartner);
        message.Headers[header] = value;

        Assert.Equal(403, (await As2Raw.PostAsync(bob.Url, message)).Status);
        Assert.Empty(bob.Uploads);
        Assert.Contains(bob.Audit, a => a is { Action: AuditAction.Login, Outcome: AuditOutcome.Denied });
    }

    [Theory]
    [InlineData("http://127.0.0.1:1/elsewhere")]
    [InlineData("http://user@127.0.0.1:1/receipts")]
    [InlineData("http://127.0.0.1:1/receipts?x=1")]
    [InlineData("mailto:a@example.invalid")]
    [InlineData("/receipts")]
    public async Task AReceiptUrlTheProfileDoesNotListIsNeverConnectedTo(string url)
    {
        int posts = 0;
        using var counting = new Interceptor((_, send) =>
        {
            posts++;
            return send();
        });
        await using As2Bob bob = As2Bob.Start(
            AlicePartner with { ReceiptDeliveryUrls = [new Uri("http://127.0.0.1:1/receipts")] },
            configure: s => s with { ReceiptDeliveryHandler = counting });
        using As2OutgoingMessage message = await Build(BobPartner);
        message.Headers["Receipt-Delivery-Option"] = url;

        Assert.Equal(403, (await As2Raw.PostAsync(bob.Url, message)).Status);
        Assert.Empty(bob.Uploads);
        await bob.Server.StopAsync();
        Assert.Equal(0, posts);
    }

    [Fact]
    public async Task BadSignaturesSentAtOnceMeetBackOffToo()
    {
        var limits = new TransferLimits();
        await using As2Bob bob = As2Bob.Start();
        using As2OutgoingMessage forged = await As2MessageBuilder.BuildAsync(
            Identity(Alice, StrangerCertificate), BobPartner, [As2Exchange.File(As2Exchange.Edi)]);
        byte[] body = As2Exchange.Bytes(forged.Content);

        var replies = await Task.WhenAll(Enumerable.Range(0, 60).Select(_ => As2Raw.PostAsync(bob.Url, forged.Headers, body)));

        // As many as may be logging in at once, whatever number arrives together.
        Assert.InRange(replies.Count(r => r.Status == 200), 1, limits.MaxConcurrentLoginsPerAddress);
        Assert.All(replies, r => Assert.True(r.Status is 200 or 429, $"{r.Status}"));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ManyGoodMessagesSentAtOnceAreAllStoredOnce(bool secured)
    {
        await using As2Bob bob = As2Bob.Start(secured ? null : AlicePartner with { RequireSigned = false, RequireEncrypted = false });
        As2Partner partner = secured ? BobPartner : BobPartner with { Sign = false, Encrypt = false };
        var messages = new List<As2OutgoingMessage>();
        for (int i = 0; i < 60; i++)
        {
            messages.Add(await Build(partner, As2Exchange.File(Encoding.ASCII.GetBytes("order " + i), $"order-{i}.edi")));
        }

        var replies = await Task.WhenAll(messages.Select(m => As2Raw.PostAsync(bob.Url, m)));

        Assert.All(replies, r => Assert.Equal(200, r.Status));
        Assert.All(replies, r => Assert.DoesNotContain("processed/", Encoding.Latin1.GetString(r.Body), StringComparison.Ordinal));
        Assert.Equal(60, bob.Uploads.Count);
        Assert.Equal(60, (await bob.FilesAsync()).Length);
        messages.ForEach(m => m.Dispose());
    }

    // The message is held once its signature has verified, and others from the same address then take every place they can.
    [Theory]
    [InlineData(1)]
    [InlineData(16)]
    public async Task AVerifiedMessageIsStoredThoughOthersFromItsAddressAreInProgress(int places)
    {
        var store = new HeldStore();
        await using As2Bob bob = As2Bob.Start(
            limits: new TransferLimits { MaxConcurrentLoginsPerAddress = places }, configure: s => s with { Store = store });
        using As2OutgoingMessage message = await Build(BobPartner);
        var reply = As2Raw.PostAsync(bob.Url, message);
        await store.Reached.Task.WaitAsync(TimeSpan.FromSeconds(30));

        var connection = new TransferConnection("as2", new IPEndPoint(IPAddress.Loopback, 1), false);
        var others = Enumerable.Range(0, places)
            .Select(_ => bob.Host.WaitForAttemptAsync(connection, Alice, default).AsTask()).ToArray();
        store.Resume.SetResult();
        (int status, _, byte[] body) = await reply.WaitAsync(TimeSpan.FromSeconds(30));

        Assert.Equal(200, status);
        Assert.DoesNotContain("processed/", Encoding.Latin1.GetString(body), StringComparison.Ordinal);
        Assert.Single(bob.Uploads);
        Assert.DoesNotContain(bob.Audit, a => a.Outcome == AuditOutcome.Denied);
        foreach (var other in others)
        {
            (await other.WaitAsync(TimeSpan.FromSeconds(30)))!.Release();
        }
    }

    [Fact]
    public async Task AMessageThatGetsNoTurnInTimeIsToBeSentAgainAndNothingCountsAgainstIt()
    {
        await using As2Bob bob = As2Bob.Start(
            limits: new TransferLimits { MaxConcurrentLoginsPerAddress = 1, LoginTimeout = TimeSpan.FromSeconds(3) });
        using As2OutgoingMessage message = await Build(BobPartner);
        var connection = new TransferConnection("as2", new IPEndPoint(IPAddress.Loopback, 1), false);
        var other = (await bob.Host.WaitForAttemptAsync(connection, Alice, default))!;

        (int status, As2Headers headers, _) = await As2Raw.PostAsync(bob.Url, message);
        other.Release();

        Assert.Equal(503, status);
        Assert.Equal("5", headers["Retry-After"]);
        Assert.StartsWith("server busy", Assert.Single(bob.Audit, a => a.Outcome == AuditOutcome.Denied).Detail, StringComparison.Ordinal);
        Assert.Equal(200, (await As2Raw.PostAsync(bob.Url, message)).Status);
        Assert.Single(bob.Uploads);
    }

    [Fact]
    public async Task APartnerThatIsNoUserCountsAgainstTheNameAndTheAddress()
    {
        await using As2Bob bob = As2Bob.Start(
            AlicePartner with { UserName = "nobody" },
            limits: new TransferLimits { MaxLoginFailuresPerUser = 1, MaxLoginFailuresPerAddress = 1 });
        using As2OutgoingMessage message = await Build(BobPartner);

        (_, _, byte[] body) = await As2Raw.PostAsync(bob.Url, message);

        Assert.Contains("authentication-failed", Encoding.Latin1.GetString(body), StringComparison.Ordinal);
        var elsewhere = new TransferConnection("as2", new IPEndPoint(IPAddress.Parse("192.0.2.9"), 1), false);
        Assert.Throws<AuthenticationFailedException>(() => bob.Host.ThrowIfBlocked(elsewhere, "nobody"));
        Assert.Equal(429, (await As2Raw.PostAsync(bob.Url, message)).Status);
    }

    private sealed class HeldStore : IAs2Store
    {
        private readonly As2MemoryStore _inner = new();

        public TaskCompletionSource Reached { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public TaskCompletionSource Resume { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public async ValueTask<As2StoredReceipt?> FindReceivedAsync(string partnerName, string messageId, CancellationToken cancellationToken)
        {
            Reached.TrySetResult();
            await Resume.Task.WaitAsync(cancellationToken);
            return await _inner.FindReceivedAsync(partnerName, messageId, cancellationToken);
        }

        public ValueTask<bool> HasReceivedSignedAsync(string partnerName, string signatureDigest, CancellationToken cancellationToken) =>
            _inner.HasReceivedSignedAsync(partnerName, signatureDigest, cancellationToken);

        public ValueTask AddReceivedAsync(
            string partnerName, string messageId, As2StoredReceipt receipt, IReadOnlyList<string> signatureDigests, CancellationToken cancellationToken) =>
            _inner.AddReceivedAsync(partnerName, messageId, receipt, signatureDigests, cancellationToken);

        public ValueTask AddSentAsync(string partnerName, string messageId, As2SentMessage sent, CancellationToken cancellationToken) =>
            _inner.AddSentAsync(partnerName, messageId, sent, cancellationToken);

        public ValueTask<As2SentMessage?> FindSentAsync(string partnerName, string messageId, CancellationToken cancellationToken) =>
            _inner.FindSentAsync(partnerName, messageId, cancellationToken);

        public ValueTask<bool> RemoveSentAsync(string partnerName, string messageId, CancellationToken cancellationToken) =>
            _inner.RemoveSentAsync(partnerName, messageId, cancellationToken);
    }

    [Fact]
    public async Task SendersSlowToSendHoldUpNobodysTurn()
    {
        await using As2Bob bob = As2Bob.Start(limits: new TransferLimits { MaxConcurrentLoginsPerAddress = 1 });
        using var slow = new TcpClient();
        await slow.ConnectAsync(IPAddress.Loopback, bob.Server.LocalEndPoint.Port);
        await slow.GetStream().WriteAsync(Encoding.ASCII.GetBytes(
            $"POST /as2 HTTP/1.1\r\nHost: x\r\nAS2-From: {Alice}\r\nAS2-To: {BobPartner.Name}\r\nMessage-ID: <slow@test>\r\n"
            + "Content-Length: 100000\r\n\r\n" + new string('x', 8000)));
        using As2OutgoingMessage message = await Build(BobPartner);

        Assert.Equal(200, (await As2Raw.PostAsync(bob.Url, message).WaitAsync(TimeSpan.FromSeconds(10))).Status);
    }

    [Theory]
    [InlineData("..%C0%AFcanary.edi")]
    [InlineData("%ff.edi")]
    [InlineData("caf%C3.edi")]
    [InlineData("%ED%A0%80.edi")]
    public async Task AnEncodedFileNameThatIsNotUtf8IsABadName(string encoded)
    {
        Assert.False((await PostNamedAsync(encoded)).Stored);
    }

    [Theory]
    [InlineData("caf%C3%A9.edi", "caf\u00e9.edi")]
    [InlineData("100%.edi", "100%.edi")]
    public async Task AnEncodedFileNameIsDecoded(string encoded, string name)
    {
        Assert.Equal((true, name), await PostNamedAsync(encoded));
    }

    private static async Task<(bool Stored, string? Name)> PostNamedAsync(string encoded)
    {
        await using As2Bob bob = As2Bob.Start(AlicePartner with { RequireSigned = false, RequireEncrypted = false });
        using As2OutgoingMessage message = await Build(BobPartner with { Sign = false, Encrypt = false });
        message.Headers["Content-Disposition"] = "attachment; filename*=UTF-8''" + encoded;

        (int status, _, _) = await As2Raw.PostAsync(bob.Url, message);

        Assert.Equal(200, status);
        if (bob.Uploads.Count == 0)
        {
            Assert.DoesNotContain((await bob.Store.ListAsync(VirtualPath.Root, new ListRequest { Recursive = true }, default)).Entries, e => !e.IsDirectory);
            return (false, null);
        }

        return (true, Assert.Single(await bob.FilesAsync()));
    }

    [Fact]
    public async Task RepeatedBadSignaturesBackOff()
    {
        await using As2Bob bob = As2Bob.Start();
        using As2OutgoingMessage forged = await As2MessageBuilder.BuildAsync(
            Identity(Alice, StrangerCertificate), BobPartner, [As2Exchange.File(As2Exchange.Edi)]);
        var statuses = new List<int>();
        for (int i = 0; i < 8; i++)
        {
            statuses.Add((await As2Raw.PostAsync(bob.Url, forged)).Status);
        }

        Assert.Equal(200, statuses[0]);
        Assert.Contains(429, statuses);
    }

    [Fact]
    public async Task TheSharedFileLimitBoundsAMessage()
    {
        await using As2Bob bob = As2Bob.Start(limits: new TransferLimits { MaxFileBytes = 1000 });
        using As2OutgoingMessage message = await Build(BobPartner, As2Exchange.File(new byte[2 * 1024 * 1024]));

        Assert.Equal(413, (await As2Raw.PostAsync(bob.Url, message)).Status);
        Assert.Empty(bob.Uploads);
    }

    [Fact]
    public async Task GoodAndBadPaddingLookTheSameOverHttp()
    {
        await using As2Bob bob = As2Bob.Start(limits: new TransferLimits { MaxLoginFailuresPerAddress = 10_000, MaxLoginFailuresPerUser = 10_000 });
        using As2OutgoingMessage sent = await As2Exchange.Build(BobPartner);
        EnvelopedData captured = EnvelopedData.Parse(As2Exchange.Bytes(sent.Content));
        byte[] ciphertext = captured.EncryptedContent.ToArray();
        byte[] iv = As2PaddingOracleTests.Iv(captured);
        byte[] known = Encoding.ASCII.GetBytes("Content-Type: mu");
        byte[] wanted = Encoding.ASCII.GetBytes("X: a\r\n\r\nbodybody");
        for (int i = 0; i < 16; i++)
        {
            iv[i] ^= (byte)(known[i] ^ wanted[i]);
        }

        var seen = new HashSet<string>();
        for (int guess = 0; guess < 256; guess++)
        {
            byte[] chosen = new byte[16];
            chosen[15] = (byte)guess;
            byte[] spliced = [.. ciphertext[..16], .. chosen, .. ciphertext[80..96]];
            (int status, As2Headers headers, byte[] bytes) = await As2Raw.PostAsync(
                bob.Url, sent.Headers, As2PaddingOracleTests.Rewrite(captured, iv, spliced));
            string body = Encoding.Latin1.GetString(bytes);
            int start = body.IndexOf("Content-Type: multipart/report", StringComparison.Ordinal);
            int end = body.IndexOf("Content-Type: application/pkcs7-signature", StringComparison.Ordinal);
            string fields = string.Join('\n', headers.Where(h => h.Key is not ("Message-ID" or "Date")).Select(h => h.Key + ": " + h.Value));
            seen.Add(status + "\n" + Regex.Replace(fields + "\n" + body[start..end], "as2-(report-)?[0-9a-f]+", "boundary"));
        }

        Assert.Single(seen);
        Assert.Contains("decryption-failed", seen.Single());

        // The audit trail, unlike the peer, gets the true reasons.
        Assert.Contains(bob.Audit, a => a.Detail == "The partner profile requires a signature.");
        Assert.Contains(bob.Audit, a => a.Detail == "The message could not be decrypted.");
        Assert.Empty(bob.Uploads);
    }

    // Fails the n-th publication.
    private sealed class FailingStore(int failAt) : IFileStore
    {
        private int _commits;

        public int FailAt => failAt;

        public MemoryFileStore Inner { get; } = new(64 * 1024 * 1024);

        public ValueTask<FileEntry?> StatAsync(VirtualPath path, CancellationToken cancellationToken) => Inner.StatAsync(path, cancellationToken);

        public ValueTask<ListPage> ListAsync(VirtualPath directory, ListRequest request, CancellationToken cancellationToken) =>
            Inner.ListAsync(directory, request, cancellationToken);

        public ValueTask<Stream> OpenReadAsync(VirtualPath path, ByteRange range, CancellationToken cancellationToken) =>
            Inner.OpenReadAsync(path, range, cancellationToken);

        public async ValueTask<IFileUpload> BeginWriteAsync(VirtualPath path, FileWriteOptions options, CancellationToken cancellationToken) =>
            new Upload(this, await Inner.BeginWriteAsync(path, options, cancellationToken));

        public ValueTask CreateDirectoryAsync(VirtualPath path, CancellationToken cancellationToken) => Inner.CreateDirectoryAsync(path, cancellationToken);

        public ValueTask DeleteFileAsync(VirtualPath path, CancellationToken cancellationToken) => Inner.DeleteFileAsync(path, cancellationToken);

        public ValueTask DeleteDirectoryAsync(VirtualPath path, CancellationToken cancellationToken) => Inner.DeleteDirectoryAsync(path, cancellationToken);

        public ValueTask CopyFileAsync(VirtualPath source, VirtualPath destination, bool overwrite, CancellationToken cancellationToken) =>
            Inner.CopyFileAsync(source, destination, overwrite, cancellationToken);

        public ValueTask MoveAsync(VirtualPath source, VirtualPath destination, bool overwrite, CancellationToken cancellationToken) =>
            Inner.MoveAsync(source, destination, overwrite, cancellationToken);

        public ValueTask SetLastModifiedAsync(VirtualPath path, DateTimeOffset lastModified, CancellationToken cancellationToken) =>
            Inner.SetLastModifiedAsync(path, lastModified, cancellationToken);

        private sealed class Upload(FailingStore store, IFileUpload inner) : IFileUpload
        {
            public long Length => inner.Length;

            public ValueTask WriteAsync(ReadOnlyMemory<byte> data, CancellationToken cancellationToken) => inner.WriteAsync(data, cancellationToken);

            public ValueTask<Stream> OpenStagedAsync(CancellationToken cancellationToken) => inner.OpenStagedAsync(cancellationToken);

            public ValueTask AbortAsync(CancellationToken cancellationToken) => inner.AbortAsync(cancellationToken);

            public ValueTask<FileEntry> CommitAsync(CancellationToken cancellationToken) =>
                Interlocked.Increment(ref store._commits) == store.FailAt ? throw new IOException("disk on fire") : inner.CommitAsync(cancellationToken);

            public ValueTask DisposeAsync() => inner.DisposeAsync();
        }
    }
}
