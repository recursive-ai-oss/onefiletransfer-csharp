using System.Net;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Stores;

namespace OneFileTransfer.Tests;

/// <summary>A service whose listing does not end gets a typed error; one with many pages is read to its end.</summary>
public sealed class ListingEndTests
{
    private sealed class Listed(Func<string?, int, ObjectPage> page) : ObjectFileStore
    {
        private int _pages;

        public int Deleted { get; private set; }

        protected override ValueTask<ObjectPage> ListObjectsAsync(string prefix, bool delimited, string? continuationToken, int maxItems, CancellationToken cancellationToken) =>
            prefix != "a/" ? new(new ObjectPage([], null))
            : ++_pages > 10_000 ? throw new InvalidOperationException("The listing was followed without end.")
            : new(page(continuationToken, _pages));

        protected override ValueTask<FileEntry?> HeadObjectAsync(string key, CancellationToken cancellationToken) => default;

        protected override ValueTask<Stream> OpenObjectAsync(string key, ByteRange range, CancellationToken cancellationToken) => throw new NotSupportedException();

        protected override ValueTask<IFileUpload> BeginObjectAsync(string key, FileWriteOptions options, CancellationToken cancellationToken) => throw new NotSupportedException();

        protected override ValueTask PutDirectoryMarkerAsync(string key, CancellationToken cancellationToken) => default;

        protected override ValueTask CopyObjectAsync(string sourceKey, string destinationKey, bool overwrite, CancellationToken cancellationToken) => default;

        protected override ValueTask DeleteObjectAsync(string key, CancellationToken cancellationToken)
        {
            Deleted++;
            return default;
        }
    }

    private static ObjectPage Page(string key, string? next) => new([new ObjectItem(key)], next);

    private static Task RenameAsync(Listed store) => store.MoveAsync(VirtualPath.Parse("/a"), VirtualPath.Parse("/b"), overwrite: false).AsTask();

    [Theory]
    [InlineData("same token")]
    [InlineData("new tokens, same page")]
    [InlineData("new tokens, empty pages")]
    public async Task ARenameStopsWhenTheListingGoesRound(string behaviour)
    {
        var store = new Listed((token, number) => behaviour switch
        {
            "same token" => Page("a/" + number.ToString("d6", System.Globalization.CultureInfo.InvariantCulture), "again"),
            "new tokens, same page" => Page("a/x", number % 2 == 0 ? "even" : "odd"),
            _ => number == 1 ? Page("a/x", "first") : new ObjectPage([], number % 2 == 0 ? "even" : "odd"),
        });

        await Assert.ThrowsAsync<RemoteStorageException>(() => RenameAsync(store));
    }

    [Fact]
    public async Task APageAskedForByTokenMustNotHandItBack()
    {
        var store = new Listed((_, _) => Page("a/x", "again"));
        await Assert.ThrowsAsync<RemoteStorageException>(
            async () => await store.ListAsync(VirtualPath.Parse("/a"), new ListRequest { ContinuationToken = "again" }));
    }

    [Fact]
    public async Task ALongListingIsReadToItsEnd()
    {
        var store = new Listed((_, number) => Page(
            "a/" + number.ToString("d6", System.Globalization.CultureInfo.InvariantCulture),
            number % 5000 == 0 ? null : "after" + number));

        await RenameAsync(store);

        // Listed once to copy and once to delete.
        Assert.Equal(5000, store.Deleted);
    }

    [Fact]
    public async Task APartListThatPromisesMoreAndBringsNothingNewEnds()
    {
        var handler = new FakeHandler((_, number) => number > 100
            ? throw new InvalidOperationException("The listing was followed without end.")
            : FakeHandler.Reply(
                HttpStatusCode.OK,
                "<ListPartsResult><IsTruncated>true</IsTruncated><NextPartNumberMarker>" + (1 + (number % 2))
                + "</NextPartNumberMarker><Part><PartNumber>1</PartNumber><Size>5</Size><ETag>a</ETag></Part></ListPartsResult>"));
        var client = new S3Client(new S3ClientSettings
        {
            Region = "us-east-1",
            Credentials = AwsCredentialProviders.Static("test-key", "test-secret-not-real"),
            HttpHandler = handler,
        });

        await Assert.ThrowsAsync<RemoteStorageException>(async () => await client.ListPartsAsync("bucket", "key", "upload"));
        Assert.Equal(2, handler.Requests.Count);
    }
}
