using System.Diagnostics;
using System.Net;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Stores;

namespace OneFileTransfer.Tests;

public class CloudXmlDepthTests
{
    private const string Child = "OFT_XML_DEPTH_CHILD";

    private static string Nested(int depth) => string.Concat(Enumerable.Repeat("<a>", depth)) + "x" + string.Concat(Enumerable.Repeat("</a>", depth));

    // Runs in a process of its own: what it guards against is a stack overflow, which would end the whole test run.
    [Fact]
    public async Task A_deeply_nested_listing_is_refused_and_the_process_lives()
    {
        if (Environment.GetEnvironmentVariable(Child) is null)
        {
            var start = new ProcessStartInfo(Environment.ProcessPath!) { RedirectStandardOutput = true, RedirectStandardError = true };
            if (Path.GetFileNameWithoutExtension(Environment.ProcessPath) == "dotnet")
            {
                start.ArgumentList.Add(typeof(CloudXmlDepthTests).Assembly.Location);
            }

            start.ArgumentList.Add("--filter-method");
            start.ArgumentList.Add($"{typeof(CloudXmlDepthTests).FullName}.{nameof(A_deeply_nested_listing_is_refused_and_the_process_lives)}");
            start.Environment[Child] = "1";
            using Process process = Process.Start(start)!;
            Task<string> output = process.StandardOutput.ReadToEndAsync();
            Task<string> error = process.StandardError.ReadToEndAsync();
            await process.WaitForExitAsync(TestContext.Current.CancellationToken);
            string all = await output + await error;
            Assert.True(process.ExitCode == 0, $"The child ended with {process.ExitCode}: {all[..Math.Min(all.Length, 600)]}");
            return;
        }

        var handler = new FakeHandler((_, _) => FakeHandler.Reply(
            HttpStatusCode.OK,
            $"<ListBucketResult><Contents><Key>{Nested(300_000)}</Key><Size>1</Size></Contents><IsTruncated>false</IsTruncated></ListBucketResult>"));
        var client = new S3Client(new S3ClientSettings
        {
            HttpHandler = handler,
            Endpoint = new Uri("http://127.0.0.1:1"),
            Region = "us-east-1",
            Credentials = AwsCredentialProviders.Static("AKIDEXAMPLE", "test"),
        });
        await Assert.ThrowsAsync<RemoteStorageException>(async () => await client.ListObjectsAsync("bucket"));
    }
}
