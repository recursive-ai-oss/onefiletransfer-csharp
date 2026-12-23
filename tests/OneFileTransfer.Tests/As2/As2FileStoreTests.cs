using System.Net;
using System.Net.Http;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.As2;
using RecursiveAI.OneFileTransfer.Users;
using static OneFileTransfer.Tests.As2.As2TestPartners;

namespace OneFileTransfer.Tests.As2;

public sealed class As2FileStoreTests : IDisposable
{
    private readonly string _directory = Directory.CreateTempSubdirectory("as2-store").FullName;
    private static readonly CancellationToken None = CancellationToken.None;

    public void Dispose() => Directory.Delete(_directory, recursive: true);

    [Fact]
    public async Task EveryKindOfRecordIsThereAfterReopening()
    {
        using As2OutgoingMessage message = await As2Exchange.Build(BobPartner);
        As2SentMessage sent = message.Sent!;
        using (var store = Open())
        {
            await store.AddReceivedAsync("a", "1", Receipt("first"), ["d1", "d2"], None);
            await store.AddSentAsync("a", "s", sent, None);
            await store.AddSentAsync("a", "gone", sent, None);
            Assert.True(await store.RemoveSentAsync("a", "gone", None));
            Assert.False(await store.RemoveSentAsync("a", "gone", None));
        }

        using var reopened = Open();

        As2StoredReceipt receipt = (await reopened.FindReceivedAsync("a", "1", None))!;
        Assert.Equal("first", Encoding.ASCII.GetString(receipt.Body.Span));
        Assert.Equal("<first@test>", receipt.Headers["Message-ID"]);
        Assert.True(await reopened.HasReceivedSignedAsync("a", "d2", None));
        Assert.False(await reopened.HasReceivedSignedAsync("b", "d2", None));
        Assert.Null(await reopened.FindReceivedAsync("b", "1", None));
        As2SentMessage found = (await reopened.FindSentAsync("a", "s", None))!;
        Assert.Equal((sent.MessageId, sent.PartnerName, sent.Receipt), (found.MessageId, found.PartnerName, found.Receipt));
        Assert.True(sent.Mic.Matches(found.Mic));
        Assert.Null(await reopened.FindSentAsync("a", "gone", None));
        Assert.Equal(0, reopened.DamagedBytes);
    }

    [Fact]
    public async Task AResendAndAReplayAfterARestartStoreNothing()
    {
        using As2OutgoingMessage message = await As2Exchange.Build(BobPartner);
        byte[] body = As2Exchange.Bytes(message.Content);
        byte[] first;
        using (var store = Open())
        {
            await using As2Bob before = As2Bob.Start(configure: s => s with { Store = store });
            (_, _, first) = await As2Raw.PostAsync(before.Url, message.Headers, body);
            Assert.Single(before.Uploads);
        }

        using var again = Open();
        await using As2Bob after = As2Bob.Start(configure: s => s with { Store = again });
        (_, _, byte[] resent) = await As2Raw.PostAsync(after.Url, message.Headers, body);
        var renamed = new As2Headers();
        foreach ((string name, string value) in message.Headers)
        {
            renamed.Add(name, name == "Message-ID" ? "<other@replay.test>" : value);
        }

        (_, _, byte[] replayed) = await As2Raw.PostAsync(after.Url, renamed, body);

        Assert.Equal(first, resent);
        Assert.Contains("warning: duplicate-document", Encoding.Latin1.GetString(replayed), StringComparison.Ordinal);
        Assert.Empty(after.Uploads);
    }

    [Fact]
    public async Task ADelayedReceiptFindsItsMessageAfterARestart()
    {
        // The receipt is held on its way until the sender has restarted.
        (Uri? Url, As2Headers Headers, byte[] Body) held = (null, new As2Headers(), []);
        var posted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var holding = new Interceptor(async (request, _) =>
        {
            foreach (var field in request.Headers.NonValidated.Concat(request.Content!.Headers.NonValidated))
            {
                held.Headers.Add(field.Key, field.Value.ToString());
            }

            held = (request.RequestUri, held.Headers, await request.Content.ReadAsByteArrayAsync());
            posted.TrySetResult();
            return new HttpResponseMessage(HttpStatusCode.OK);
        });
        var url = new Uri("http://127.0.0.1:9/receipts");
        await using As2Bob bob = As2Bob.Start(
            AlicePartner with { ReceiptDeliveryUrls = [url] }, configure: s => s with { ReceiptDeliveryHandler = holding });
        string messageId;
        using (var store = Open())
        {
            using As2Client client = As2TransportTests.Client(bob.Partner with { AsynchronousReceiptUrl = url }, store);
            As2SendResult result = await client.SendAsync(new MemoryStream(As2Exchange.Edi), "order.edi");
            Assert.True(result.IsReceiptPending);
            messageId = result.MessageId;
        }

        await posted.Task.WaitAsync(TimeSpan.FromSeconds(20));
        using var reopened = Open();
        var told = new List<As2ReceiptEvent>();
        await using As2Server alice = As2Server.Start(new As2ServerSettings
        {
            Host = new RecursiveAI.OneFileTransfer.Sessions.TransferHost(new() { Authenticator = new CallbackAuthenticator((_, _, _) => new((User?)null)) }),
            Identity = AliceIdentity,
            Partners = [BobPartner],
            EndPoint = new IPEndPoint(IPAddress.Loopback, 0),
            Store = reopened,
            OnReceipt = (e, _) =>
            {
                told.Add(e);
                return default;
            },
        });

        var there = new Uri($"http://127.0.0.1:{alice.LocalEndPoint.Port}/receipts");
        Assert.Equal(200, (await As2Raw.PostAsync(there, held.Headers, held.Body)).Status);
        Assert.Equal(404, (await As2Raw.PostAsync(there, held.Headers, held.Body)).Status);

        As2ReceiptEvent arrived = Assert.Single(told);
        Assert.True(arrived.Receipt.IsDelivered, arrived.Receipt.Failure?.Message);
        Assert.Equal(messageId, arrived.Sent.MessageId);
    }

    // A process killed while writing leaves a file that ends anywhere in the last record.
    [Fact]
    public async Task ARecordCutAnywhereIsDroppedAndTheStoreGoesOn()
    {
        long one;
        using (var store = Open())
        {
            await store.AddReceivedAsync("a", "1", Receipt("first"), ["d1"], None);
            one = new FileInfo(Assert.Single(Segments())).Length;
            await store.AddReceivedAsync("a", "2", Receipt("second"), ["d2"], None);
        }

        string file = Assert.Single(Segments());
        byte[] whole = File.ReadAllBytes(file);
        File.WriteAllText(Path.Combine(_directory, ".new-LEFTOVER"), "half");
        for (long length = one; length < whole.Length; length++)
        {
            File.WriteAllBytes(file, whole.AsSpan(0, (int)length).ToArray());
            using (var store = Open())
            {
                Assert.NotNull(await store.FindReceivedAsync("a", "1", None));
                Assert.Null(await store.FindReceivedAsync("a", "2", None));
                Assert.False(await store.HasReceivedSignedAsync("a", "d2", None));
                Assert.Equal(length - one, store.DamagedBytes);
                await store.AddReceivedAsync("a", "3", Receipt("third"), [], None);
            }

            using var reopened = Open();
            Assert.NotNull(await reopened.FindReceivedAsync("a", "3", None));
            Assert.Equal(0, reopened.DamagedBytes);
        }

        Assert.False(File.Exists(Path.Combine(_directory, ".new-LEFTOVER")));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(5)]
    [InlineData(20)]
    [InlineData(60)]
    [InlineData(-1)]
    public async Task ADamagedRecordIsNeverTrustedAndTheOthersAreKept(int at)
    {
        long one, two;
        using (var store = Open())
        {
            await store.AddReceivedAsync("a", "1", Receipt("first"), [], None);
            one = new FileInfo(Assert.Single(Segments())).Length;
            await store.AddReceivedAsync("a", "2", Receipt("second"), ["d2"], None);
            two = new FileInfo(Assert.Single(Segments())).Length;
            await store.AddReceivedAsync("a", "3", Receipt("third"), [], None);
        }

        byte[] data = File.ReadAllBytes(Assert.Single(Segments()));
        data[at < 0 ? two - 1 : one + at] ^= 0x55;
        File.WriteAllBytes(Assert.Single(Segments()), data);

        using var reopened = Open();

        Assert.NotNull(await reopened.FindReceivedAsync("a", "1", None));
        Assert.Null(await reopened.FindReceivedAsync("a", "2", None));
        Assert.False(await reopened.HasReceivedSignedAsync("a", "d2", None));
        Assert.NotNull(await reopened.FindReceivedAsync("a", "3", None));
        Assert.Equal(two - one, reopened.DamagedBytes);
    }

    [Fact]
    public async Task AFileOfNoiseDoesNotStopTheStoreFromOpening()
    {
        File.WriteAllBytes(Path.Combine(_directory, "000000000007.as2log"), System.Security.Cryptography.RandomNumberGenerator.GetBytes(5000));

        using var store = Open();
        await store.AddReceivedAsync("a", "1", Receipt("first"), [], None);

        Assert.Equal(5000, store.DamagedBytes);
        Assert.NotNull(await store.FindReceivedAsync("a", "1", None));
    }

    [Fact]
    public async Task RecordsExpireByAgeAndByCount()
    {
        var clock = new Clock();
        using As2OutgoingMessage message = await As2Exchange.Build(BobPartner);
        using (var store = new As2FileStore(_directory, maxReceived: 2, maxSent: 1, maxAge: TimeSpan.FromDays(10), clock))
        {
            await store.AddReceivedAsync("a", "1", Receipt("first"), ["d1"], None);
            await store.AddReceivedAsync("a", "2", Receipt("second"), ["d2"], None);
            await store.AddReceivedAsync("a", "3", Receipt("third"), ["d3"], None);
            await store.AddSentAsync("a", "s1", message.Sent!, None);
            await store.AddSentAsync("a", "s2", message.Sent!, None);
            Assert.Null(await store.FindReceivedAsync("a", "1", None));
            Assert.False(await store.HasReceivedSignedAsync("a", "d1", None));
            Assert.Null(await store.FindSentAsync("a", "s1", None));
        }

        clock.Now += TimeSpan.FromDays(9);
        using (var store = new As2FileStore(_directory, 2, 1, TimeSpan.FromDays(10), clock))
        {
            Assert.Null(await store.FindReceivedAsync("a", "1", None));
            Assert.NotNull(await store.FindReceivedAsync("a", "2", None));
            Assert.NotNull(await store.FindSentAsync("a", "s2", None));
            clock.Now += TimeSpan.FromDays(2);
            Assert.Null(await store.FindReceivedAsync("a", "2", None));
            Assert.False(await store.HasReceivedSignedAsync("a", "d3", None));
            Assert.Null(await store.FindSentAsync("a", "s2", None));
        }
    }

    // Small files, so that many are filled, emptied and removed; a message that waits throughout is carried along.
    [Fact]
    public async Task OldFilesAreRemovedAndWhatStillCountsIsCarriedForward()
    {
        using As2OutgoingMessage message = await As2Exchange.Build(BobPartner);
        using (var store = Small())
        {
            await store.AddSentAsync("a", "waiting", message.Sent!, None);
            await store.AddSentAsync("a", "answered", message.Sent!, None);
            Assert.True(await store.RemoveSentAsync("a", "answered", None));
            for (int i = 0; i < 200; i++)
            {
                await store.AddReceivedAsync("a", $"{i}", Receipt("body"), [$"d{i}"], None);
            }
        }

        Assert.InRange(Segments().Length, 1, 8);
        Assert.DoesNotContain(Segments(), f => f.EndsWith("000000000001.as2log", StringComparison.Ordinal));
        using var reopened = Small();
        Assert.NotNull(await reopened.FindSentAsync("a", "waiting", None));
        Assert.Null(await reopened.FindSentAsync("a", "answered", None));
        for (int i = 0; i < 200; i++)
        {
            Assert.Equal(i >= 180, await reopened.FindReceivedAsync("a", $"{i}", None) is not null);
        }

        As2FileStore Small() => new(_directory, 20, 10, null, null, segmentBytes: 2000);
    }

    [Fact]
    public void ASecondStoreOnTheFolderIsRefused()
    {
        using (Open())
        {
            IOException refused = Assert.Throws<IOException>(Open);
            Assert.Contains("one process at a time", refused.Message, StringComparison.Ordinal);
        }

        using As2FileStore next = Open();
    }

    [Fact]
    public async Task TheFilesAreTheOwnersOnlyAndNamedByNothingFromOutside()
    {
        using (var store = Open())
        {
            await store.AddReceivedAsync("../partner", "../../id", Receipt("first"), [], None);
        }

        Assert.Equal(["000000000001.as2log", "lock"], Directory.GetFileSystemEntries(_directory).Select(Path.GetFileName).Order(StringComparer.Ordinal));
        if (!OperatingSystem.IsWindows())
        {
            foreach (string file in Directory.GetFiles(_directory))
            {
                Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(file));
            }
        }
    }

    [Fact]
    public async Task AServerGivenAStateDirectoryRemembersAndReleasesIt()
    {
        using As2OutgoingMessage message = await As2Exchange.Build(BobPartner);
        var storage = Storage.Memory();
        int uploads = 0;
        for (int run = 0; run < 2; run++)
        {
            await using As2Server server = As2Server.Listen(
                0, BobIdentity, [AlicePartner], storage, (_, _, _) => { uploads++; }, address: IPAddress.Loopback, stateDirectory: _directory);
            Assert.Throws<IOException>(Open);
            var url = new Uri($"http://127.0.0.1:{server.LocalEndPoint.Port}/");
            Assert.Equal(200, (await As2Raw.PostAsync(url, message)).Status);
        }

        Assert.Equal(1, uploads);
        using As2FileStore free = Open();
    }

    private As2FileStore Open() => new(_directory);

    private string[] Segments() => Directory.GetFiles(_directory, "*.as2log");

    private static As2StoredReceipt Receipt(string body)
    {
        var headers = new As2Headers();
        headers.Add("Message-ID", $"<{body}@test>");
        return new As2StoredReceipt(headers, Encoding.ASCII.GetBytes(body));
    }

    private sealed class Clock : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = DateTimeOffset.UtcNow;

        public override DateTimeOffset GetUtcNow() => Now;
    }
}
