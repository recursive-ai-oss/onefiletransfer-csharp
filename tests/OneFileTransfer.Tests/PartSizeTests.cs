using System.Net;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Stores;

namespace OneFileTransfer.Tests;

public class PartSizeTests
{
    private const int MiB = 1024 * 1024;

    [Fact]
    public void A_claimed_length_alone_raises_the_parts_only_so_far_and_the_largest_files_still_fit()
    {
        const long Claimed = 4L << 40;
        Assert.Equal(8 * MiB, PartSizes.Of(1, 8 * MiB, 100 * MiB, 10_000));
        Assert.Equal(64 * MiB, PartSizes.Of(1, 8 * MiB, long.MaxValue, 10_000));
        Assert.Equal(PartSizes.Of(1, 8 * MiB, 500L << 30, 10_000), PartSizes.Of(10_000, 8 * MiB, 500L << 30, 10_000));
        Assert.True(Enumerable.Range(1, 10_000).Sum(n => (long)PartSizes.Of(n, 8 * MiB, Claimed, 10_000)) >= Claimed);
    }

    [Fact]
    public async Task An_upload_declaring_a_huge_length_sends_parts_as_data_arrives()
    {
        long largest = 0;
        var handler = new FakeHandler((request, _) =>
        {
            if (request.RequestUri!.Query.Contains("partNumber", StringComparison.Ordinal))
            {
                largest = Math.Max(largest, request.Content!.Headers.ContentLength ?? 0);
                return FakeHandler.Reply(HttpStatusCode.OK, "", ("ETag", "\"e\""));
            }

            return request.Method == HttpMethod.Post
                ? FakeHandler.Reply(HttpStatusCode.OK, "<InitiateMultipartUploadResult><UploadId>u</UploadId></InitiateMultipartUploadResult>")
                : request.Method == HttpMethod.Get
                    ? FakeHandler.Reply(HttpStatusCode.OK, "<ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>")
                    : FakeHandler.Reply(request.Method == HttpMethod.Head ? HttpStatusCode.NotFound : HttpStatusCode.NoContent);
        });
        var store = new S3FileStore("bucket", new S3ClientSettings
        {
            HttpHandler = handler,
            Endpoint = new Uri("http://127.0.0.1:1"),
            Region = "us-east-1",
            Credentials = AwsCredentialProviders.Static("AKIDEXAMPLE", "test"),
        });

        await using IFileUpload upload = await store.BeginWriteAsync(VirtualPath.Parse("f"), new FileWriteOptions { LengthHint = 8L << 40 });
        byte[] chunk = new byte[MiB];
        for (int i = 0; i < 70; i++)
        {
            await upload.WriteAsync(chunk);
        }

        for (int i = 0; i < 100 && Volatile.Read(ref largest) == 0; i++)
        {
            await Task.Delay(50);
        }

        Assert.Equal(64 * MiB, Volatile.Read(ref largest));
    }
}
