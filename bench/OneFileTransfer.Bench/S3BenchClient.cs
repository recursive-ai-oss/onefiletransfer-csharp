using System.Linq;
using System.Net.Http;
using System.Threading.Tasks;
using RecursiveAI.OneFileTransfer.S3;
using RecursiveAI.OneFileTransfer.Stores;

namespace OneFileTransfer.Bench;

/// <summary>Our S3 client, as the client of a row and as the way to the server's files.</summary>
internal sealed class S3BenchClient(int port, string password) : IBenchClient, IBenchStore
{
    public const string Bucket = "bench";

    private readonly S3Client _client = new(new S3ClientSettings
    {
        Endpoint = new Uri($"http://127.0.0.1:{port}"),
        Region = "us-east-1",
        Credentials = AwsCredentialProviders.Static(Servers.User, password),
        AllowInsecureHttp = true,
    });

    public async Task WaitUntilReadyAsync()
    {
        for (int attempt = 0; ; attempt++)
        {
            try
            {
                await _client.ListObjectsAsync(Bucket, maxKeys: 1);
                return;
            }
            catch (Exception) when (attempt < 100)
            {
                await Task.Delay(100);
            }
        }
    }

    public async Task UploadAsync(string path, ReadOnlyMemory<byte> content) => await _client.PutObjectAsync(Bucket, path, content);

    public async Task<int> DownloadAsync(string path, byte[] into)
    {
        await using Stream body = await _client.GetObjectAsync(Bucket, path);
        return await body.ReadAtLeastAsync(into, into.Length, throwOnEndOfStream: false);
    }

    public async Task<int> ListAsync(string path) => (await KeysAsync(path)).Count;

    public Task WriteAsync(string path, ReadOnlyMemory<byte> content) => UploadAsync(path, content);

    public async Task ResetAsync(string path, bool asDirectory)
    {
        foreach (string key in asDirectory ? await KeysAsync(path) : [path])
        {
            await _client.DeleteObjectAsync(Bucket, key);
        }
    }

    public async Task<byte[]> ReadAsync(string path)
    {
        await using Stream body = await _client.GetObjectAsync(Bucket, path);
        using var content = new MemoryStream();
        await body.CopyToAsync(content);
        return content.ToArray();
    }

    public ValueTask DisposeAsync() => default;

    private async Task<List<string>> KeysAsync(string directory)
    {
        var keys = new List<string>();
        string? next = null;
        do
        {
            var page = await _client.ListObjectsAsync(Bucket, directory + "/", "/", next);
            keys.AddRange(page.Items.Where(i => !i.Key.EndsWith('/')).Select(i => i.Key));
            next = page.ContinuationToken;
        }
        while (next is not null);
        return keys;
    }
}
