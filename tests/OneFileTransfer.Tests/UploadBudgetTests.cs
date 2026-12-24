using System.Net;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Stores;

namespace OneFileTransfer.Tests;

public class UploadBudgetTests
{
    private const int MiB = 1024 * 1024;

    private static UploadBudget Budget(long capacity, TimeSpan? patience = null) => new(capacity, patience ?? TimeSpan.FromMinutes(1), TimeProvider.System);

    [Fact]
    public async Task One_user_gets_at_most_half_and_others_are_not_held_up_by_it()
    {
        UploadBudget budget = Budget(100);
        using UploadBudget.Share first = await budget.TakeAsync(50, "a", default);
        Task<UploadBudget.Share> more = budget.TakeAsync(10, "a", default).AsTask();
        using UploadBudget.Share other = await budget.TakeAsync(50, "b", default);
        Assert.False(more.IsCompleted);
        first.Dispose();
        first.Dispose();
        (await more).Dispose();
        Assert.Equal(50, budget.Used);
    }

    [Fact]
    public async Task A_wait_ends_as_busy_and_a_cancelled_one_leaves_the_line()
    {
        UploadBudget budget = Budget(100, TimeSpan.FromMilliseconds(200));
        using UploadBudget.Share all = await budget.TakeAsync(1000, null, default);
        var error = await Assert.ThrowsAsync<LimitExceededException>(async () => await budget.TakeAsync(1, null, default));
        Assert.Equal("ServerBusy", error.ErrorCode);
        using var cancel = new CancellationTokenSource();
        Task waiting = budget.TakeAsync(1, null, cancel.Token).AsTask();
        cancel.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => waiting);
        all.Dispose();
        Assert.Equal(0, budget.Used);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Uploads_against_a_stalled_service_stop_at_the_budget_and_give_it_back(bool serviceFails)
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
