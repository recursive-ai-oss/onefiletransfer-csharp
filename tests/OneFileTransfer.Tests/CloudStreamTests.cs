using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Stores;

namespace OneFileTransfer.Tests;

/// <summary>What cloud stores report about parts and about the streams they open, against a stand-in for the service.</summary>
public sealed class CloudStreamTests
{
    private static GcsClientSettings Gcs(HttpMessageHandler handler) => new()
    {
        Credentials = GoogleCredentialProviders.Static(new GoogleAccessToken("test-token")),
        HttpHandler = handler,
    };

    // Objects by name, each with its own generation: enough of the JSON API for a multipart upload.
    private sealed class Bucket
    {
        private readonly Dictionary<string, (byte[] Content, long Generation)> _objects = new(StringComparer.Ordinal);
        private long _generation = 1_700_000_000_000_000;

        public List<string> Composed { get; } = [];

        public FakeHandler Handler { get; }

        public Bucket() => Handler = new FakeHandler(Answer);

        private string Resource(string name)
        {
            (byte[] content, long generation) = _objects[name];
#pragma warning disable CA5351
            string md5 = Convert.ToBase64String(MD5.HashData(content));
#pragma warning restore CA5351
            return $$"""{"name":"{{name}}","size":"{{content.Length}}","generation":"{{generation}}","md5Hash":"{{md5}}"}""";
        }

        private HttpResponseMessage Put(string name, byte[] content)
        {
            _objects[name] = (content, ++_generation);
            return FakeHandler.Reply(HttpStatusCode.OK, Resource(name));
        }

        private HttpResponseMessage Answer(HttpRequestMessage request, int number)
        {
            string path = Uri.UnescapeDataString(request.RequestUri!.AbsolutePath);
            string query = Uri.UnescapeDataString(request.RequestUri.Query);
            string body = Handler.Requests[number - 1].Body;
            if (path.StartsWith("/upload/", StringComparison.Ordinal))
            {
                // Two parts between boundaries: the object's description and its content, which is text here.
                string[] sections = body.Split("\r\n\r\n", 3);
                string name = JsonDocument.Parse(sections[1][..sections[1].IndexOf("\r\n--", StringComparison.Ordinal)]).RootElement.GetProperty("name").GetString()!;
                return Put(name, Encoding.UTF8.GetBytes(sections[2][..sections[2].LastIndexOf("\r\n--", StringComparison.Ordinal)]));
            }

            string tail = path["/storage/v1/b/bucket/o".Length..].TrimStart('/');
            if (tail.Length == 0)
            {
                string prefix = Regex.Match(query, "prefix=([^&]*)").Groups[1].Value;
                IEnumerable<string> items = _objects.Keys.Where(k => k.StartsWith(prefix, StringComparison.Ordinal)).Order(StringComparer.Ordinal).Select(Resource);
                return FakeHandler.Reply(HttpStatusCode.OK, $$"""{"items":[{{string.Join(',', items)}}]}""");
            }

            if (tail.EndsWith("/compose", StringComparison.Ordinal))
            {
                List<byte> joined = [];
                foreach (JsonElement source in JsonDocument.Parse(body).RootElement.GetProperty("sourceObjects").EnumerateArray())
                {
                    (byte[] content, long generation) = _objects[source.GetProperty("name").GetString()!];
                    Assert.Equal(generation.ToString(System.Globalization.CultureInfo.InvariantCulture), source.GetProperty("generation").GetString());
                    Composed.Add(Encoding.UTF8.GetString(content));
                    joined.AddRange(content);
                }

                return Put(tail[..^"/compose".Length], [.. joined]);
            }

            if (request.Method == HttpMethod.Delete)
            {
                _objects.Remove(tail);
                return FakeHandler.Reply(HttpStatusCode.NoContent);
            }

            return _objects.ContainsKey(tail)
                ? FakeHandler.Reply(HttpStatusCode.OK, Resource(tail))
                : FakeHandler.Reply(HttpStatusCode.NotFound, """{"error":{"code":404}}""");
        }
    }

    [Fact]
    public async Task AGcsPartsTagIsTheMd5OfItsContentAndCompletesTheUpload()
    {
        var bucket = new Bucket();
        var store = new GcsFileStore("bucket", Gcs(bucket.Handler));
        VirtualPath path = VirtualPath.Parse("/f");
        string id = await store.CreateMultipartUploadAsync(path, new FileWriteOptions());

        UploadPart first = await store.UploadPartAsync(path, id, 1, new MemoryStream("first "u8.ToArray()));
        UploadPart second = await store.UploadPartAsync(path, id, 2, new MemoryStream("second"u8.ToArray()));
        IReadOnlyList<UploadPart> listed = await store.ListPartsAsync(path, id);

#pragma warning disable CA5351
        Assert.Equal(Convert.ToHexStringLower(MD5.HashData("first "u8)), first.ETag);
        Assert.Equal(Convert.ToHexStringLower(MD5.HashData("second"u8)), second.ETag);
#pragma warning restore CA5351
        Assert.Equal([first, second], listed);

        await using IFileUpload upload = await store.AssembleAsync(path, id, [first, second]);
        await upload.CommitAsync();

        Assert.Equal(["first ", "second"], bucket.Composed);
    }

    private static FakeHandler Answering(HttpStatusCode status) => new((_, _) => FakeHandler.Reply(status, "content"));

    [Theory]
    [InlineData("s3")]
    [InlineData("azure")]
    [InlineData("gcs")]
    public async Task AnOpenedFileHasTheLengthTheServiceDeclared(string service)
    {
        foreach ((ByteRange range, HttpStatusCode status, long expected) in new[]
        {
            (ByteRange.All, HttpStatusCode.OK, 7L),
            (new ByteRange(0, 3), HttpStatusCode.PartialContent, 3L),
        })
        {
            FakeHandler handler = Answering(status);
            IFileStore store = service switch
            {
                "s3" => new S3FileStore("bucket", new S3ClientSettings { Credentials = AwsCredentialProviders.Static("test-access-key", "test-secret-key"), HttpHandler = handler }),
                "azure" => new AzureBlobFileStore("container", new AzureBlobClientSettings { AccountName = "account", Credentials = AzureCredentialProviders.Static(AzureCredential.SharedKey("account", "dGVzdC1rZXk=")), HttpHandler = handler }),
                _ => new GcsFileStore("bucket", Gcs(handler)),
            };

            await using Stream opened = await store.OpenReadAsync(VirtualPath.Parse("/f"), range);

            Assert.Equal(expected, opened.Length);
        }
    }
}
