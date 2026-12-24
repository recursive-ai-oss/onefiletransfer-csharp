using System.Globalization;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Stores;

namespace OneFileTransfer.Fuzz;

// The cloud clients and credential sources against a service that answers whatever it likes.
internal static class CloudTargets
{
    public static IEnumerable<FuzzTarget> All =>
    [
        new("s3-client", S3, S3Seeds),
        new("azure-client", Azure, AzureSeeds),
        new("gcs-client", Gcs, GcsSeeds),
        new("gcs-resumable", GcsResumable, GcsResumableSeeds),
        new("cloud-credentials", Credentials, CredentialSeeds),
        new("cloud-settings", SettingsFiles, SettingsSeeds),
    ];

    private static CloudRetrySettings Once => new() { MaxAttempts = 1 };

    private static byte[] Script(params string[] responses) => Fuzzing.Bytes(string.Join("\n~\n", responses));

    // What a store lists has to be a path under it, whatever the service calls its objects.
    private static async Task StoreOperationsAsync(IFileStore store)
    {
        VirtualPath directory = VirtualPath.Parse("d");
        await Fuzzing.TypedAsync(async () =>
        {
            ListPage page = await store.ListAsync(directory, new ListRequest { PageSize = 100 });
            foreach (FileEntry entry in page.Entries)
            {
                Fuzzing.Require(entry.Path.IsWithin(directory) && entry.Path == VirtualPath.Parse(entry.Path.Value), "a listed name outside the directory: " + entry.Path.Value);
            }
        });
        await Fuzzing.TypedAsync(async () => await store.StatAsync(VirtualPath.Parse("d/f")));
        await Fuzzing.TypedAsync(async () => await store.DownloadAsync(VirtualPath.Parse("d/f"), Stream.Null));
    }

    private static async Task ReadAsync(ValueTask<Stream> opening)
    {
        await using Stream content = await opening;
        byte[] buffer = new byte[4096];
        for (long total = 0; await content.ReadAsync(buffer) is var read and > 0;)
        {
            Fuzzing.Require((total += read) <= Fuzzing.MaxInputBytes, "more content than was sent");
        }
    }

    private static void Run(Func<Task> operations) => Fuzzing.Wait(Task.Run(operations));

    private static IEnumerable<byte[]> S3Seeds()
    {
        const string List = "200\n\n<ListBucketResult><EncodingType>url</EncodingType><Contents><Key>d/a%20b</Key><Size>3</Size><ETag>\"e\"</ETag><LastModified>2020-01-01T00:00:00.000Z</LastModified></Contents><CommonPrefixes><Prefix>d/..%2F/</Prefix></CommonPrefixes><IsTruncated>true</IsTruncated><NextContinuationToken>t</NextContinuationToken></ListBucketResult>";
        const string Object = "200\nETag: \"e\"\nContent-Length: 3\nLast-Modified: Sun, 06 Nov 1994 08:49:37 GMT\nx-amz-meta-note: n\nx-amz-checksum-crc32: AAAAAA==\n\nabc";
        const string Ranged = "206\nContent-Range: bytes 1-2/3\nContent-Length: 2\nETag: \"e\"\n\nbc";
        yield return Script(List, Object, Object);
        yield return Script(
            List, Object, Object, "200\nETag: \"e\"\n\n", Ranged, Object, "204\n\n", List,
            "200\n\n<InitiateMultipartUploadResult><UploadId>u</UploadId></InitiateMultipartUploadResult>", "200\nETag: \"p\"\n\n",
            "200\n\n<ListPartsResult><Part><PartNumber>1</PartNumber><ETag>\"p\"</ETag><Size>3</Size></Part><IsTruncated>false</IsTruncated></ListPartsResult>",
            "200\n\n<ListMultipartUploadsResult><Upload><Key>k</Key><UploadId>u</UploadId></Upload><IsTruncated>false</IsTruncated></ListMultipartUploadsResult>",
            "200\n\n<CompleteMultipartUploadResult><ETag>\"e\"</ETag></CompleteMultipartUploadResult>", Object, "200\n\n<CopyObjectResult><ETag>\"e\"</ETag></CopyObjectResult>");
        yield return Script("404\n\n<Error><Code>NoSuchKey</Code><Message>m</Message><RequestId>r</RequestId></Error>", "301\nx-amz-bucket-region: eu-west-1\n\n", "400\n\n<Error><Code>AuthorizationHeaderMalformed</Code><Region>eu-west-1</Region></Error>");
    }

    private static void S3(byte[] data) => Run(async () =>
    {
        var client = new S3Client(new S3ClientSettings
        {
            Endpoint = new Uri("https://s3.test"),
            Region = "us-east-1",
            Credentials = AwsCredentialProviders.Static("FUZZKEY", "fuzz-test-secret-key"),
            Retry = Once,
            HttpHandler = new ScriptedHandler(data),
        });
        await StoreOperationsAsync(new S3FileStore(client, "bkt"));
        await Fuzzing.TypedAsync(async () => await client.PutObjectAsync("bkt", "k", new ReadOnlyMemory<byte>([1])));
        await Fuzzing.TypedAsync(() => ReadAsync(client.GetObjectAsync("bkt", "k", new ByteRange(1, 2))));
        await Fuzzing.TypedAsync(async () => await client.HeadObjectAsync("bkt", "k"));
        await Fuzzing.TypedAsync(async () => await client.DeleteObjectAsync("bkt", "k"));
        await Fuzzing.TypedAsync(async () => await client.ListObjectsAsync("bkt", ""));
        string? upload = null;
        await Fuzzing.TypedAsync(async () => upload = await client.CreateMultipartUploadAsync("bkt", "k"));
        if (!string.IsNullOrEmpty(upload))
        {
            UploadPart? part = null;
            await Fuzzing.TypedAsync(async () => part = await client.UploadPartAsync("bkt", "k", upload, 1, new ReadOnlyMemory<byte>([1])));
            await Fuzzing.TypedAsync(async () => await client.ListPartsAsync("bkt", "k", upload));
            await Fuzzing.TypedAsync(async () => await client.ListMultipartUploadsAsync("bkt"));
            if (part is not null)
            {
                await Fuzzing.TypedAsync(async () => await client.CompleteMultipartUploadAsync("bkt", "k", upload, [part.Value]));
            }
        }

        await Fuzzing.TypedAsync(async () => await client.CopyObjectAsync("bkt", "k", "bkt", "c"));
    });

    private static IEnumerable<byte[]> AzureSeeds()
    {
        const string List = "200\n\n<EnumerationResults><Blobs><Blob><Name>d/a</Name><Properties><Content-Length>3</Content-Length><Last-Modified>Sun, 06 Nov 1994 08:49:37 GMT</Last-Modified><Etag>e</Etag></Properties><Metadata><note>n</note></Metadata></Blob><BlobPrefix><Name Encoded=\"true\">d/%2E%2E/</Name></BlobPrefix></Blobs><NextMarker>t</NextMarker></EnumerationResults>";
        const string Object = "200\nETag: \"e\"\nContent-Length: 3\nLast-Modified: Sun, 06 Nov 1994 08:49:37 GMT\nx-ms-meta-note: n\nx-ms-copy-status: success\n\nabc";
        yield return Script(List, Object, Object);
        const string Ranged = "206\nContent-Range: bytes 1-2/3\nContent-Length: 2\nETag: \"e\"\n\nbc";
        yield return Script(
            List, Object, Object, "201\nETag: \"e\"\n\n", Ranged, Object, "202\n\n", "201\n\n",
            "200\n\n<BlockList><UncommittedBlocks><Block><Name>AAAA</Name><Size>3</Size></Block></UncommittedBlocks></BlockList>",
            "201\nETag: \"e\"\n\n", "202\nx-ms-copy-status: pending\nx-ms-copy-id: c\n\n", Object, List);
        yield return Script("404\nx-ms-error-code: BlobNotFound\n\n<Error><Code>BlobNotFound</Code><Message>m</Message></Error>");
    }

    private static void Azure(byte[] data) => Run(async () =>
    {
        var client = new AzureBlobClient(new AzureBlobClientSettings
        {
            AccountName = "fuzz",
            Endpoint = new Uri("https://azure.test/"),
            Credentials = AzureCredentialProviders.Static(AzureCredential.SharedKey("fuzz", "ZnV6ei10ZXN0LWtleQ==")),
            Retry = Once,
            HttpHandler = new ScriptedHandler(data),
        });
        await StoreOperationsAsync(new AzureBlobFileStore(client, "box"));
        await Fuzzing.TypedAsync(async () => await client.PutBlobAsync("box", "k", new ReadOnlyMemory<byte>([1])));
        await Fuzzing.TypedAsync(() => ReadAsync(client.GetBlobAsync("box", "k", new ByteRange(1, 2))));
        await Fuzzing.TypedAsync(async () => await client.GetPropertiesAsync("box", "k"));
        await Fuzzing.TypedAsync(async () => await client.DeleteBlobAsync("box", "k"));
        await Fuzzing.TypedAsync(async () => await client.PutBlockAsync("box", "k", "AAAA", new ReadOnlyMemory<byte>([1])));
        await Fuzzing.TypedAsync(async () => await client.GetBlockListAsync("box", "k", committed: false));
        await Fuzzing.TypedAsync(async () => await client.PutBlockListAsync("box", "k", ["AAAA"]));
        await Fuzzing.TypedAsync(async () => await client.CopyBlobAsync("box", "k", "box", "c"));
        await Fuzzing.TypedAsync(async () => await client.ListBlobsAsync("box", ""));
    });

    private static IEnumerable<byte[]> GcsSeeds()
    {
        const string Object = "200\n\n{\"name\":\"d/f\",\"size\":\"3\",\"etag\":\"e\",\"generation\":\"1\",\"updated\":\"2020-01-01T00:00:00Z\",\"contentType\":\"text/plain\",\"metadata\":{\"n\":\"v\"},\"crc32c\":\"AAAAAA==\"}";
        const string List = "200\n\n{\"items\":[{\"name\":\"d/a\",\"size\":\"3\",\"generation\":\"1\",\"updated\":\"2020-01-01T00:00:00Z\"}],\"prefixes\":[\"d/../\"],\"nextPageToken\":\"t\"}";
        const string Media = "200\nContent-Length: 3\n\nabc";
        const string Ranged = "206\nContent-Range: bytes 1-2/3\nContent-Length: 2\n\nbc";
        yield return Script(List, Object, Media);
        yield return Script(
            List, Object, Media, Object, Ranged, Object, "204\n\n", List, Object,
            "200\n\n{\"done\":false,\"rewriteToken\":\"r\"}", "200\n\n{\"done\":true,\"resource\":{\"name\":\"c\",\"size\":\"3\",\"generation\":\"2\"}}", Object);
        yield return Script("404\n\n{\"error\":{\"code\":404,\"message\":\"m\",\"errors\":[{\"reason\":\"notFound\"}]}}", "308\nRange: bytes=0-0\n\n");
    }

    private static void Gcs(byte[] data) => Run(async () =>
    {
        var client = new GcsClient(new GcsClientSettings
        {
            Endpoint = new Uri("https://gcs.test/"),
            Credentials = GoogleCredentialProviders.Anonymous(),
            Retry = Once,
            HttpHandler = new ScriptedHandler(data),
        });
        await StoreOperationsAsync(new GcsFileStore(client, "bkt"));
        await Fuzzing.TypedAsync(async () => await client.PutObjectAsync("bkt", "k", new ReadOnlyMemory<byte>([1])));
        await Fuzzing.TypedAsync(() => ReadAsync(client.GetObjectAsync("bkt", "k", new ByteRange(1, 2))));
        await Fuzzing.TypedAsync(async () => await client.GetMetadataAsync("bkt", "k"));
        await Fuzzing.TypedAsync(async () => await client.DeleteObjectAsync("bkt", "k"));
        await Fuzzing.TypedAsync(async () => await client.ListObjectsAsync("bkt", ""));
        await Fuzzing.TypedAsync(async () => await client.RewriteObjectAsync("bkt", "k", "bkt", "c"));
        await Fuzzing.TypedAsync(async () => await client.ComposeObjectAsync("bkt", [("k", 1L)], "c"));
    });

    // The first byte chooses how the file is written; the rest is what the service answers to the upload's requests.
    private static IEnumerable<byte[]> GcsResumableSeeds()
    {
        const string Start = "200\nLocation: https://gcs.test/upload/session\n\n";
        const string First = "308\nRange: bytes=0-262143\n\n";
        const string Second = "308\nRange: bytes=0-524287\n\n";
        const string Object = "200\n\n{\"name\":\"d/f\",\"size\":\"600000\",\"generation\":\"1\",\"updated\":\"2020-01-01T00:00:00Z\"}";
        const string Rewritten = "200\n\n{\"done\":true,\"resource\":{\"name\":\"d/f\",\"size\":\"600000\",\"generation\":\"2\"}}";
        yield return [(byte)'0', .. Script(Start, First, Second, Object)];
        yield return [(byte)'2', .. Script(Start, First, Second, Object, "200\nContent-Length: 3\n\nabc", Object, Rewritten, "204\n\n")];
        yield return [(byte)'4', .. Script(Start, First, Second, "308\nRange: bytes=0-786431\n\n", Object.Replace("600000", "824288", StringComparison.Ordinal))];
        yield return [(byte)'0', .. Script(Start, "503\n\n", First, "308\n\n", Second, "410\n\n")];
    }

    // A file longer than a chunk, so that it goes by a session: started, sent in chunks, perhaps suspended and resumed,
    // then published.
    private static void GcsResumable(byte[] data) => Run(async () =>
    {
        int mode = data.Length > 0 ? data[0] : 0;
        var client = new GcsClient(new GcsClientSettings
        {
            Endpoint = new Uri("https://gcs.test/"),
            Credentials = GoogleCredentialProviders.Anonymous(),
            Retry = Once,
            ChunkSize = 256 * 1024,
            HttpHandler = new EmptyBucket(new ScriptedHandler(data.Length > 0 ? data[1..] : data)),
        });
        var store = new GcsFileStore(client, "bkt");
        VirtualPath path = VirtualPath.Parse("d/f");
        var content = new byte[300_000];
        var options = new FileWriteOptions { Overwrite = (mode & 1) == 0, Inspectable = (mode & 2) != 0 };
        await Fuzzing.TypedAsync(async () =>
        {
            IFileUpload upload = await store.BeginWriteAsync(path, options);
            try
            {
                await upload.WriteAsync(content);
                await upload.WriteAsync(content);
                if ((mode & 4) != 0)
                {
                    await ((IResumableUpload)upload).SuspendAsync("u");
                    long? held = await store.GetSuspendedLengthAsync(path, "u");
                    Fuzzing.Require(held is >= 0 and <= 600_000, "more held than was sent");
                    if ((mode & 8) != 0)
                    {
                        await store.DiscardSuspendedAsync(path, "u");
                        return;
                    }

                    upload = await store.ResumeWriteAsync(path, "u") ?? throw new FindingException("the upload was lost");
                    await upload.WriteAsync(content);
                }

                if (options.Inspectable)
                {
                    await using Stream staged = await upload.OpenStagedAsync();
                    await staged.CopyToAsync(Stream.Null);
                }

                await upload.CommitAsync();
            }
            finally
            {
                await upload.DisposeAsync();
            }
        });
    });

    // Looking the destination up finds nothing, so that every scripted response goes to the upload itself.
    private sealed class EmptyBucket(HttpMessageHandler upload) : DelegatingHandler(upload)
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            string url = request.RequestUri!.OriginalString;
            if (request.Method != HttpMethod.Get || url.Contains("alt=media", StringComparison.Ordinal) || url.Contains("staging", StringComparison.Ordinal))
            {
                return base.SendAsync(request, cancellationToken);
            }

            bool listing = !url.Contains("/o/", StringComparison.Ordinal);
            return Task.FromResult(new HttpResponseMessage(listing ? HttpStatusCode.OK : HttpStatusCode.NotFound)
            {
                RequestMessage = request,
                Content = new StringContent(listing ? "{}" : string.Empty),
            });
        }
    }

    // Token documents from metadata services and token endpoints. The first byte chooses the source.
    private static IEnumerable<byte[]> CredentialSeeds()
    {
        byte[] Seed(char source, params string[] responses) => [(byte)source, .. Script(responses)];
        const string Keys = "200\n\n{\"Code\":\"Success\",\"AccessKeyId\":\"a\",\"SecretAccessKey\":\"s\",\"Token\":\"t\",\"Expiration\":\"2099-01-01T00:00:00Z\"}";
        const string Token = "200\nMetadata-Flavor: Google\n\n{\"access_token\":\"t\",\"expires_in\":3600,\"token_type\":\"Bearer\"}";
        yield return Seed('i', "200\n\nimds-token", "200\n\nrole-name", Keys);
        yield return Seed('c', Keys);
        yield return Seed('w', "200\n\n<AssumeRoleWithWebIdentityResponse><AssumeRoleWithWebIdentityResult><Credentials><AccessKeyId>a</AccessKeyId><SecretAccessKey>s</SecretAccessKey><SessionToken>t</SessionToken><Expiration>2099-01-01T00:00:00Z</Expiration></Credentials></AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>");
        yield return Seed('g', Token);
        yield return Seed('a', Token);
        yield return Seed('m', Token);
    }

    private static string? _tokenFile;

    private static void Credentials(byte[] data)
    {
        if (data.Length == 0)
        {
            return;
        }

        var handler = new ScriptedHandler(data[1..]);
        if (_tokenFile is null)
        {
            _tokenFile = Path.Combine(Path.GetTempPath(), "fuzz-token-" + Environment.ProcessId);
            File.WriteAllText(_tokenFile, "fuzz-test-token");
        }

        var environment = new Dictionary<string, string>(StringComparer.Ordinal);
        switch ((char)data[0])
        {
            case 'c':
                environment["AWS_CONTAINER_CREDENTIALS_FULL_URI"] = "https://container.test/credentials";
                break;
            case 'w':
                environment["AWS_WEB_IDENTITY_TOKEN_FILE"] = _tokenFile;
                environment["AWS_ROLE_ARN"] = "arn:aws:iam::1:role/fuzz";
                environment["AWS_REGION"] = "us-east-1";
                break;
            case 'a':
                environment["AZURE_TENANT_ID"] = "t";
                environment["AZURE_CLIENT_ID"] = "c";
                environment["AZURE_CLIENT_SECRET"] = "fuzz-test-secret";
                break;
        }

        string? Variable(string name) => environment.GetValueOrDefault(name);
        string home = Path.Combine(Path.GetTempPath(), "fuzz-no-home");
        Run(async () =>
        {
            await Fuzzing.TypedAsync(async () =>
            {
                switch ((char)data[0])
                {
                    case 'g':
                        await GoogleCredentialProviders.Default(new GoogleCredentialChainSettings { EnvironmentVariables = Variable, HomeDirectory = home, HttpHandler = handler }).GetTokenAsync();
                        break;
                    case 'a' or 'm':
                        await AzureCredentialProviders.Default(new AzureCredentialChainSettings { EnvironmentVariables = Variable, HttpHandler = handler }).GetCredentialAsync();
                        break;
                    default:
                        await AwsCredentialProviders.Default(new AwsCredentialChainSettings { EnvironmentVariables = Variable, HomeDirectory = home, HttpHandler = handler }).GetCredentialsAsync();
                        break;
                }
            });
        });
    }

    private static IEnumerable<byte[]> SettingsSeeds()
    {
        yield return Fuzzing.Bytes("[default]\naws_access_key_id = a\naws_secret_access_key = s\nservices = x\n[services x]\ns3 =\n  endpoint_url = https://h\n[profile p]\nregion = r\n");
        yield return Fuzzing.Bytes("DefaultEndpointsProtocol=https;AccountName=a;AccountKey=a2V5;BlobEndpoint=https://h/a;SharedAccessSignature=sv=1&sig=x");
        yield return Fuzzing.Bytes("{\"type\":\"authorized_user\",\"client_id\":\"c\",\"client_secret\":\"s\",\"refresh_token\":\"r\"}");
        yield return Fuzzing.Bytes("{\"type\":\"external_account\",\"audience\":\"a\",\"subject_token_type\":\"t\",\"token_url\":\"https://sts.googleapis.com/v1/token\",\"credential_source\":{\"url\":\"https://h\",\"format\":{\"type\":\"json\",\"subject_token_field_name\":\"f\"}}}");
        yield return Fuzzing.Bytes("sv=2021-08-06&sp=r&sig=abc%3D");
    }

    // Profile files, connection strings, shared access signatures and Google credential files.
    private static void SettingsFiles(byte[] data)
    {
        string text = Fuzzing.Text(data);
        string[] lines = text.Split('\n');
        Fuzzing.Typed(() => AwsProfileFile.Parse(lines, "default", isConfig: false, new Dictionary<string, string>(StringComparer.Ordinal)));
        Fuzzing.Typed(() => AwsProfileFile.Parse(lines, "p", isConfig: true, new Dictionary<string, string>(StringComparer.Ordinal)));
        Fuzzing.Typed(() => AwsProfileFile.ServiceSetting(lines, "x", "s3", "endpoint_url"));
        Given(() => _ = new AzureBlobClient(new AzureBlobClientSettings { ConnectionString = text }));
        Given(() => AzureCredential.Sas(text));
        Given(() => GoogleCredentialProviders.FromJson(text));

        // Values a person writes: an unusable one is an argument or format error.
        static void Given(Action read)
        {
            try
            {
                read();
            }
            catch (Exception e) when (e is FileTransferException or ArgumentException or FormatException)
            {
            }
        }
    }
}
