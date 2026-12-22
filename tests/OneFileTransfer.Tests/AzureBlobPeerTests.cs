using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Stores;
using static OneFileTransfer.Tests.Rig;

namespace OneFileTransfer.Tests;

/// <summary>
/// The Azure Blob client and target against Azurite. Skipped unless <c>ONEFILETRANSFER_AZURE_ENDPOINT</c> names it, such as
/// <c>http://127.0.0.1:10000/devstoreaccount1</c>; the token tests also need <c>ONEFILETRANSFER_AZURE_OAUTH_ENDPOINT</c>.
/// </summary>
public class AzureBlobPeerTests : CloudPeerTests
{
    // Azurite's documented development account.
    private const string Account = "devstoreaccount1";
    private const string Key = "Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw==";

    private static Uri Endpoint => Peer("ONEFILETRANSFER_AZURE_ENDPOINT");

    private static AzureBlobClientSettings Settings(HttpMessageHandler? handler = null) => new()
    {
        Endpoint = Endpoint,
        Credentials = AzureCredentialProviders.Static(AzureCredential.SharedKey(Account, Key)),
        BlockSize = Block,
        HttpHandler = handler,
        EnvironmentVariables = _ => null,
    };

    protected override async Task<string> NewContainerAsync()
    {
        string container = "test-" + RandomNumberGenerator.GetHexString(12, lowercase: true);
        await new AzureBlobClient(Settings()).CreateContainerAsync(container);
        return container;
    }

    protected override ObjectFileStore Store(string container, HttpMessageHandler? handler = null) => new AzureBlobFileStore(container, Settings(handler));

    protected override ObjectFileStore LargeStore(string container) => new AzureBlobFileStore(container, Settings() with { BlockSize = 8 * 1024 * 1024 });

    protected override Storage StorageFor(string container) => Storage.AzureBlob(container, settings: Settings());

    protected override async Task<List<string>> AllKeysAsync(string container) =>
        [.. (await new AzureBlobClient(Settings()).ListBlobsAsync(container)).Items.Select(i => i.Key)];

    protected override bool SendsThirdBlock(HttpRequestMessage request) =>
        request.RequestUri!.Query.Contains("comp=block&", StringComparison.Ordinal)
        && Convert.FromBase64String(Uri.UnescapeDataString(request.RequestUri.Query.Split("blockid=")[1]))[19] == 3;

    [Fact]
    public Task ALargeUploadStreamsInBoundedMemory() => LargeUploadAsync("ONEFILETRANSFER_AZURE_LARGE_BYTES");

    [Fact]
    public async Task CopiesKeepContentTypeAndMetadata()
    {
        string container = await NewContainerAsync();
        ObjectFileStore store = Store(container);
        var client = new AzureBlobClient(Settings());
        byte[] content = Content((2 * Block) + 100);
        await using (IFileUpload upload = await store.BeginWriteAsync(P("src +é"), new FileWriteOptions
        {
            ContentType = "text/x-test",
            Metadata = new Dictionary<string, string> { ["origin"] = "test value" },
        }))
        {
            await upload.WriteAsync(content);
            await upload.CommitAsync();
        }

        await store.CopyFileAsync(P("src +é"), P("dst"), overwrite: false);

        AzureBlobInfo info = (await client.GetPropertiesAsync(container, "dst"))!;
        Assert.Equal("text/x-test", info.ContentType);
        Assert.Equal("test value", info.Metadata["origin"]);
        Assert.Equal(SHA256.HashData(content), SHA256.HashData(await ReadAsync(store, "dst")));
    }

    [Fact]
    public async Task CopiesInBlocksAboveTheSingleCopyLimit()
    {
        string container = await NewContainerAsync();
        var store = new AzureBlobFileStore(container, Settings() with { MaxSingleCopyBytes = Block, CopyBlockSize = Block });
        byte[] content = Content((2 * Block) + 100);
        await WriteAsync(store, "src", content);

        await store.CopyFileAsync(P("src"), P("dst"), overwrite: false);

        Assert.Equal(content, await ReadAsync(store, "dst"));
        Assert.Equal(3, (await store.Client.GetBlockListAsync(container, "dst", committed: true)).Count);
    }

    // The service drops the uncommitted blocks of a name when another write to it commits.
    [Fact]
    public async Task AnUploadOvertakenByAnotherFailsAndTheOtherStays()
    {
        ObjectFileStore store = Store(await NewContainerAsync());
        await using IFileUpload slow = await store.BeginWriteAsync(P("f"), new FileWriteOptions());
        await slow.WriteAsync(Content((2 * Block) + 1));
        await WriteAsync(store, "f", Content((2 * Block) + 5));

        var e = await Assert.ThrowsAsync<PathConflictException>(async () => await slow.CommitAsync());

        Note($"{e.ErrorCode}: {e.Message}");
        Assert.Equal((2 * Block) + 5, (await store.StatAsync(P("f")))!.Length);
    }

    // What the server itself does with If-None-Match, without the library's own check in front.
    [Fact]
    public async Task ConditionalWritesAtTheService()
    {
        string container = await NewContainerAsync();
        var client = new AzureBlobClient(Settings());
        await client.PutBlobAsync(container, "a", "1"u8.ToArray());
        var onlyNew = new AzureBlobPutOptions { IfNoneExists = true };

        var put = await Assert.ThrowsAsync<PathConflictException>(async () => await client.PutBlobAsync(container, "a", "2"u8.ToArray(), onlyNew));
        string id = Convert.ToBase64String(new byte[36]);
        await client.PutBlockAsync(container, "a", id, new byte[] { 4 });
        var list = await Assert.ThrowsAsync<PathConflictException>(async () => await client.PutBlockListAsync(container, "a", [id], onlyNew));
        await client.PutBlobAsync(container, "b", "3"u8.ToArray());
        var copy = await Assert.ThrowsAsync<PathConflictException>(async () => await client.CopyBlobAsync(container, "b", container, "a", ifNoneExists: true));

        Note($"Put Blob {put.ErrorCode}, Put Block List {list.ErrorCode}, Copy Blob From URL {copy.ErrorCode}");
    }

    [Fact]
    public async Task SharedAccessSignaturesWorkAsCredentialsAndUrls()
    {
        string container = await NewContainerAsync();
        var owner = new AzureBlobClient(Settings());
        Uri whole = await owner.CreateSasUriAsync(container, null, "racwdl", TimeSpan.FromMinutes(5));

        var holder = new AzureBlobFileStore(container, Settings() with { Credentials = AzureCredentialProviders.Static(AzureCredential.Sas(whole.Query)) });
        byte[] content = Content((2 * Block) + 1);
        await WriteAsync(holder, "a b+c", content);
        await holder.CopyFileAsync(P("a b+c"), P("copy"), overwrite: false);
        Assert.Equal(content, await ReadAsync(holder, "copy"));
        Assert.Equal(2, (await holder.ListAsync(VirtualPath.Root, new ListRequest())).Entries.Count);
        await holder.DeleteFileAsync(P("copy"));

        using var http = new HttpClient();
        Uri one = await owner.CreateSasUriAsync(container, "a b+c", "r", TimeSpan.FromMinutes(5));
        Assert.Equal(content, await http.GetByteArrayAsync(one));
        using HttpResponseMessage write = await http.DeleteAsync(one);
        Assert.Equal(HttpStatusCode.Forbidden, write.StatusCode);
        using HttpResponseMessage altered = await http.GetAsync(new Uri(one.AbsoluteUri.Replace("sp=r", "sp=rw", StringComparison.Ordinal)));
        Assert.Equal(HttpStatusCode.Forbidden, altered.StatusCode);
    }

    [Fact]
    public async Task WrongKeyExpiredSignatureAndMissingContainerAreTypedErrors()
    {
        string container = await NewContainerAsync();
        await WriteAsync(Store(container), "f", [1]);

        async Task<string?> CodeAsync(AzureBlobClientSettings settings, string name)
        {
            var error = await Assert.ThrowsAsync<RemoteStorageException>(async () => await new AzureBlobClient(settings).GetBlobAsync(name, "f"));
            Note($"{error.ErrorCode}: {error.Message}");
            return error.ErrorCode;
        }

        string wrong = Convert.ToBase64String(new byte[64]);
        Assert.NotNull(await CodeAsync(Settings() with { Credentials = AzureCredentialProviders.Static(AzureCredential.SharedKey(Account, wrong)) }, container));

        var past = new AzureBlobClient(Settings() with { TimeProvider = new Fixed(DateTimeOffset.UtcNow.AddHours(-2)) });
        Uri stale = await past.CreateSasUriAsync(container, null, "r", TimeSpan.FromMinutes(5));
        Assert.NotNull(await CodeAsync(Settings() with { Credentials = AzureCredentialProviders.Static(AzureCredential.Sas(stale.Query)) }, container));

        Assert.Equal("ContainerNotFound", await CodeAsync(Settings(), "test-no-such-container"));
        var missing = new AzureBlobFileStore("test-no-such-container", Settings());
        var listing = await Assert.ThrowsAsync<RemoteStorageException>(async () => await missing.StatAsync(P("f")));
        Assert.Equal("ContainerNotFound", listing.ErrorCode);
        var writing = await Assert.ThrowsAsync<RemoteStorageException>(async () => await WriteAsync(missing, "f", [1]));
        Assert.Equal("ContainerNotFound", writing.ErrorCode);
    }

    [Fact]
    public async Task ConnectionStringsConfigureTheClient()
    {
        string container = await NewContainerAsync();
        string connection = $"DefaultEndpointsProtocol=http;AccountName={Account};AccountKey={Key};BlobEndpoint={Endpoint};";
        foreach (AzureBlobClientSettings settings in (AzureBlobClientSettings[])
        [
            new() { ConnectionString = connection, EnvironmentVariables = _ => null },
            new() { EnvironmentVariables = name => name == "AZURE_STORAGE_CONNECTION_STRING" ? connection : null },
        ])
        {
            var store = new AzureBlobFileStore(container, settings);
            await WriteAsync(store, "f", [7]);
            Assert.Equal([7], await ReadAsync(store, "f"));
        }
    }

    // Azurite's basic token mode checks a token's issuer, audience and lifetime, not its signature.
    private static string Token(DateTimeOffset expires)
    {
        static string Part(string json) => System.Buffers.Text.Base64Url.EncodeToString(Encoding.UTF8.GetBytes(json));
        string claims = $$"""
            {"aud":"https://storage.azure.com","iss":"https://sts.windows.net/00000000-0000-0000-0000-000000000000/","iat":{{expires.AddHours(-1).ToUnixTimeSeconds()}},"nbf":{{expires.AddHours(-1).ToUnixTimeSeconds()}},"exp":{{expires.ToUnixTimeSeconds()}},"oid":"test","tid":"00000000-0000-0000-0000-000000000000"}
            """;
        return $"{Part("""{"alg":"RS256","typ":"JWT"}""")}.{Part(claims)}.c2ln";
    }

    [Fact]
    public async Task EntraTokensAreAcceptedUntilTheyExpire()
    {
        Uri endpoint = Peer("ONEFILETRANSFER_AZURE_OAUTH_ENDPOINT");
        var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
#pragma warning disable CA5359 // A throwaway certificate on the loopback interface.
            SslOptions = { RemoteCertificateValidationCallback = (_, _, _, _) => true },
#pragma warning restore CA5359
        };
        AzureBlobClientSettings With(IAzureCredentialProvider credentials) =>
            new() { Endpoint = endpoint, Credentials = credentials, HttpHandler = handler, BlockSize = Block, EnvironmentVariables = _ => null };
        AzureBlobClientSettings owner = With(AzureCredentialProviders.Static(AzureCredential.SharedKey(Account, Key)));
        string container = "test-" + RandomNumberGenerator.GetHexString(12, lowercase: true);
        await new AzureBlobClient(owner).CreateContainerAsync(container);

        DateTimeOffset expires = DateTimeOffset.UtcNow.AddHours(1);
        var store = new AzureBlobFileStore(container, With(AzureCredentialProviders.Static(AzureCredential.Token(Token(expires), expires))));
        byte[] content = Content((2 * Block) + 1);
        await WriteAsync(store, "f", content);
        Assert.Equal(content, await ReadAsync(store, "f"));
        await store.CopyFileAsync(P("f"), P("g"), overwrite: false);
        Assert.Equal(content, await ReadAsync(store, "g"));

        DateTimeOffset gone = DateTimeOffset.UtcNow.AddMinutes(-5);
        var expired = new AzureBlobClient(With(AzureCredentialProviders.Static(AzureCredential.Token(Token(gone), gone))));
        var error = await Assert.ThrowsAsync<RemoteStorageException>(async () => await expired.GetBlobAsync(container, "f"));
        Note($"expired token: {error.ErrorCode}: {error.Message}");
        Assert.NotNull(error.ErrorCode);
    }

    private sealed class Fixed(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }
}
