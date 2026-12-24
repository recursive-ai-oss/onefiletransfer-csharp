using System.Net;
using System.Net.Http;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Stores;

namespace OneFileTransfer.Tests;

public class UploadBudgetTests
{
    private const int MiB = 1024 * 1024;

    private static UploadBudget Budget(long capacity, TimeSpan? patience = null) => new(capacity, patience ?? TimeSpan.FromMinutes(1), TimeProvider.System);

    private const int Step = 128 * 1024;

    // A share that has taken all of what it may hold.
    private static async Task<UploadBudget.Share> TakeAsync(UploadBudget budget, long bytes, string? owner, CancellationToken cancellationToken = default)
    {
        UploadBudget.Share share = budget.Open(bytes, owner);
        await share.GrowAsync(bytes, cancellationToken);
        return share;
    }

    [Fact]
    public async Task OneUserGetsAtMostHalfAndOthersAreNotHeldUpByIt()
    {
        UploadBudget budget = Budget(8 * Step);
        using UploadBudget.Share first = await TakeAsync(budget, 4 * Step, "a");
        Task<UploadBudget.Share> more = TakeAsync(budget, Step, "a");
        using UploadBudget.Share other = await TakeAsync(budget, 4 * Step, "b");
        Assert.False(more.IsCompleted);
        first.Dispose();
        first.Dispose();
        (await more).Dispose();
        Assert.Equal(4 * Step, budget.Used);
    }

    [Fact]
    public async Task AWaitEndsAsBusyAndACancelledOneLeavesTheLine()
    {
        UploadBudget budget = Budget(8 * Step, TimeSpan.FromMilliseconds(200));
        UploadBudget.Share all = await TakeAsync(budget, 100 * Step, null);
        Assert.Equal(8 * Step, budget.Used);
        var error = await Assert.ThrowsAsync<LimitExceededException>(() => TakeAsync(budget, 1, null));
        Assert.Equal("ServerBusy", error.ErrorCode);
        using var cancel = new CancellationTokenSource();
        Task waiting = TakeAsync(budget, 1, null, cancel.Token);
        cancel.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => waiting);
        all.Dispose();
        Assert.Equal(0, budget.Used);
    }

    [Fact]
    public async Task RoomFollowsWhatHasArrivedNotWhatIsAnnounced()
    {
        UploadBudget budget = Budget(8 * Step);
        List<UploadBudget.Share> silent = [.. Enumerable.Range(0, 100).Select(i => budget.Open(4 * Step, i % 2 == 0 ? "a" : "b"))];
        Assert.Equal(0, budget.Used);
        using UploadBudget.Share one = budget.Open(4 * Step, "a");
        await one.GrowAsync(1, default);
        Assert.Equal(Step, budget.Used);
        using UploadBudget.Share other = await TakeAsync(budget, 4 * Step, "c").WaitAsync(TimeSpan.FromSeconds(10));
        silent.ForEach(s => s.Dispose());
        Assert.Equal(5 * Step, budget.Used);
    }

    // Many more parts than fit, each filled a step at a time by a caller of its own: none may wait for ever for another.
    [Fact]
    public async Task PartsThatFillSideBySideAllFinish()
    {
        UploadBudget budget = Budget(16 * Step);
        var random = new Random(1);
        long most = 0;
        Task[] parts = [.. Enumerable.Range(0, 200).Select(i =>
        {
            int steps = 1 + random.Next(6);
            string? owner = i % 5 == 4 ? null : "user" + (i % 3);
            return Task.Run(async () =>
            {
                using UploadBudget.Share share = budget.Open(steps * Step, owner);
                for (int step = 1; step <= steps; step++)
                {
                    await share.GrowAsync(step * Step, default);
                    InterlockedMax(ref most, budget.Used);
                    await Task.Yield();
                }

                share.Complete();
                await Task.Delay(1);
            });
        })];

        await Task.WhenAll(parts).WaitAsync(TimeSpan.FromSeconds(60));

        Assert.InRange(most, 1, 16 * Step);
        Assert.Equal(0, budget.Used);
    }

    // A part that stands still keeps what has arrived of it and no more; a second one is not let into a dead end beside it.
    [Fact]
    public async Task APartThatStandsStillHoldsOnlyItsOwnBytes()
    {
        UploadBudget budget = Budget(8 * Step);
        using UploadBudget.Share still = budget.Open(4 * Step, null);
        await still.GrowAsync(3 * Step, default);
        using UploadBudget.Share next = budget.Open(8 * Step, null);
        Task growing = next.GrowAsync(5 * Step, default).AsTask();
        using UploadBudget.Share small = await TakeAsync(budget, 2 * Step, null).WaitAsync(TimeSpan.FromSeconds(10));
        small.Dispose();

        // It would have to take all that is left and still be short of its end, as would the one standing still.
        Assert.False(growing.IsCompleted);
        Assert.Equal(3 * Step, budget.Used);
        still.Dispose();
        await growing.WaitAsync(TimeSpan.FromSeconds(10));
        Assert.Equal(5 * Step, budget.Used);
    }

    private static void InterlockedMax(ref long target, long value)
    {
        long seen = Interlocked.Read(ref target);
        while (value > seen)
        {
            long was = Interlocked.CompareExchange(ref target, value, seen);
            if (was == seen)
            {
                return;
            }

            seen = was;
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task UploadsAgainstAStalledServiceStopAtTheBudgetAndGiveItBack(bool serviceFails)
    {
        var release = new TaskCompletionSource();
        var client = new S3Client(new S3ClientSettings
        {
            HttpHandler = new Stalled(release.Task, serviceFails),
            Endpoint = new Uri("http://127.0.0.1:1"),
            Region = "us-east-1",
            Credentials = AwsCredentialProviders.Static("AKIDEXAMPLE", "test"),
            PartSize = 5 * MiB,
            MaxBufferedUploadBytes = 20 * MiB,
            Retry = new CloudRetrySettings { MaxAttempts = 1 },
        });
        var store = new S3FileStore(client, "bucket");
        byte[] data = new byte[40 * MiB];
        var writes = new List<Task>();
        for (int i = 0; i < 6; i++)
        {
            IFileUpload upload = await store.BeginWriteAsync(VirtualPath.Parse("f" + i), new FileWriteOptions());

            // Ended as soon as written: an upload that stays open keeps the share of the part it is filling.
            writes.Add(Task.Run(async () =>
            {
                await using (upload)
                {
                    await upload.WriteAsync(data);
                }
            }));
        }

        await Task.Delay(1000);
        Assert.Equal(20 * MiB, client.UploadBudget.Used);
        Assert.DoesNotContain(writes, w => w.IsCompleted);

        // Once the service answers, or fails, everyone gets to the end.
        release.SetResult();
        foreach (Task write in writes)
        {
            try
            {
                await write.WaitAsync(TimeSpan.FromSeconds(30));
            }
            catch (RemoteStorageException) when (serviceFails)
            {
            }
        }

        Assert.Equal(0, client.UploadBudget.Used);
    }

    // Answers as S3 does, but holds every part until released. It does not read the parts.
    private sealed class Stalled(Task release, bool fail) : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            if (request.RequestUri!.Query.Contains("partNumber", StringComparison.Ordinal))
            {
                await release.WaitAsync(cancellationToken);
                return fail ? FakeHandler.Error(HttpStatusCode.Forbidden, "AccessDenied") : FakeHandler.Reply(HttpStatusCode.OK, "", ("ETag", "\"e\""));
            }

            return request.Method == HttpMethod.Post
                ? FakeHandler.Reply(HttpStatusCode.OK, "<InitiateMultipartUploadResult><UploadId>u</UploadId></InitiateMultipartUploadResult>")
                : request.Method == HttpMethod.Get
                    ? FakeHandler.Reply(HttpStatusCode.OK, "<ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>")
                    : FakeHandler.Reply(request.Method == HttpMethod.Head ? HttpStatusCode.NotFound : HttpStatusCode.NoContent);
        }
    }
}
