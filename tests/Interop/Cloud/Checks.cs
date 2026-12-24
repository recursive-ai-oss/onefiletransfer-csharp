using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.RegularExpressions;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Ftp;
using RecursiveAI.OneFileTransfer.Stores;
using RecursiveAI.OneFileTransfer.Tls;
using RecursiveAI.OneFileTransfer.Users;

/// <summary>The bucket or container is not there.</summary>
internal sealed class MissingException(string name) : GateException($"There is no {name}.");

internal sealed class Report(CancellationToken interrupted)
{
    public int Passed { get; private set; }

    public int Failed { get; private set; }

    public int Skipped { get; private set; }

    public void Fail(string name, string why)
    {
        Failed++;
        Out.Line($"FAIL {name}: {why}");
    }

    public void Skip(string name, string why)
    {
        Skipped++;
        Out.Line($"SKIP {name}: {why}");
    }

    public async Task CheckAsync(string name, Func<Task<string?>> check)
    {
        interrupted.ThrowIfCancellationRequested();
        try
        {
            string? note = await check();
            Passed++;
            Out.Line($"PASS {name}{(note is null ? "" : ": " + note)}");
        }
        catch (Exception exception) when (!interrupted.IsCancellationRequested)
        {
            Fail(name, Out.Describe(exception));
        }
    }

    public Task CheckAsync(string name, Func<Task> check) =>
        CheckAsync(name, async () =>
        {
            await check();
            return null;
        });
}

/// <summary>The checks that are the same for every service, against the storage target the applications use.</summary>
internal static class Checks
{
    public const int PartSize = 5 * 1024 * 1024;

    // No colon or backslash: the library refuses those in every path.
    private static readonly string[] AwkwardNames =
    [
        "plain.txt", "with space.txt", " leading space", "plus+sign", "percent%41.txt", "amp&lt<gt>", "quote'\"", "hash#tag",
        "question?mark", "semi;colon", "equals=sign", "at@sign", "star*name", "brackets[1](2){3}", "tilde~^`|",
        "comma,dollar$", "ünïcode-é-ß", "日本語", "emoji-😀", "UPPER", "upper", "x-amz-meta",
    ];

    public static void Expect(bool condition, string what)
    {
        if (!condition)
        {
            throw new GateException(what);
        }
    }

    public static async Task WriteAsync(IFileStore store, string path, byte[] content, bool overwrite = true)
    {
        await using IFileUpload upload = await store.BeginWriteAsync(VirtualPath.Parse(path), new FileWriteOptions { Overwrite = overwrite });
        for (int at = 0; at < content.Length; at += 1 << 20)
        {
            await upload.WriteAsync(content.AsMemory(at, Math.Min(1 << 20, content.Length - at)));
        }

        await upload.CommitAsync();
    }

    public static async Task<byte[]> ReadAsync(IFileStore store, string path, ByteRange range = default)
    {
        await using Stream stream = await store.OpenReadAsync(VirtualPath.Parse(path), range);
        var buffer = new MemoryStream();
        await stream.CopyToAsync(buffer);
        return buffer.ToArray();
    }

    public static async Task SameAsync(IFileStore store, string path, byte[] expected) =>
        Expect((await ReadAsync(store, path)).AsSpan().SequenceEqual(expected), $"{path} does not hold the bytes written");

    public static async Task RoundTripAsync(IFileStore store, string path)
    {
        byte[] content = RandomNumberGenerator.GetBytes(64 * 1024);
        await WriteAsync(store, path, content);
        await SameAsync(store, path, content);
    }

    /// <summary>The call must fail with one of the library's typed errors; which one is reported.</summary>
    public static async Task<string> RefusedAsync(Func<Task> call, params FailureKind[] kinds)
    {
        try
        {
            await call();
        }
        catch (FileTransferException exception)
        {
            Expect(kinds.Length == 0 || kinds.Contains(exception.Kind), $"refused as {exception.Kind}: {exception.Message}");
            return $"{exception.GetType().Name}: {exception.Message}";
        }

        throw new GateException("it was not refused");
    }

    /// <summary>A service's refusal of the caller: typed, with the service's status in it.</summary>
    public static async Task<string> DeniedAsync(Func<Task> call)
    {
        string refusal = await RefusedAsync(call, FailureKind.Authentication, FailureKind.Permission, FailureKind.RemoteStorage);
        Expect(refusal.Contains("401", StringComparison.Ordinal) || refusal.Contains("403", StringComparison.Ordinal), $"not a refusal of the caller: {refusal}");
        return refusal;
    }

    public static async Task RunStoreAsync(IFileStore store, Report report, string prefix, string? overlapNotShown = null)
    {
        string root = "/" + prefix;
        byte[] small = RandomNumberGenerator.GetBytes(64 * 1024);
        byte[] large = RandomNumberGenerator.GetBytes(2 * PartSize + 12345);

        await report.CheckAsync("single upload and download", async () =>
        {
            await WriteAsync(store, root + "/data/small.bin", small);
            await SameAsync(store, root + "/data/small.bin", small);
        });
        await report.CheckAsync("multipart or block upload and download", async () =>
        {
            await WriteAsync(store, root + "/data/large.bin", large);
            await SameAsync(store, root + "/data/large.bin", large);
        });
        await report.CheckAsync("ranged download across a part boundary", async () =>
        {
            byte[] range = await ReadAsync(store, root + "/data/large.bin", new ByteRange(PartSize - 100, 300));
            Expect(range.AsSpan().SequenceEqual(large.AsSpan(PartSize - 100, 300)), "the range holds other bytes");
            byte[] tail = await ReadAsync(store, root + "/data/large.bin", new ByteRange(large.Length - 7));
            Expect(tail.AsSpan().SequenceEqual(large.AsSpan(large.Length - 7)), "the tail holds other bytes");
        });
        await report.CheckAsync("listing over several pages, awkward names", async () =>
        {
            foreach (string name in AwkwardNames)
            {
                await WriteAsync(store, root + "/list/" + name, Encoding.UTF8.GetBytes(name));
            }

            var seen = new List<string>();
            int pages = 0;
            string? token = null;
            do
            {
                ListPage page = await store.ListAsync(VirtualPath.Parse(root + "/list"), new ListRequest { PageSize = 5, ContinuationToken = token });
                seen.AddRange(page.Entries.Select(e => e.Name));
                token = page.ContinuationToken;
                pages++;
            }
            while (token is not null && pages < 100);

            string[] missing = [.. AwkwardNames.Except(seen, StringComparer.Ordinal)];
            string[] extra = [.. seen.Except(AwkwardNames, StringComparer.Ordinal)];
            Expect(missing.Length == 0 && extra.Length == 0 && seen.Count == AwkwardNames.Length,
                $"{seen.Count} listed; missing [{string.Join(" | ", missing)}], extra [{string.Join(" | ", extra)}]");
            Expect(pages > 1, "everything came on one page");
            foreach (string name in AwkwardNames)
            {
                await SameAsync(store, root + "/list/" + name, Encoding.UTF8.GetBytes(name));
            }

            return $"{seen.Count} names on {pages} pages";
        });
        await report.CheckAsync("copy, and a copy that may not replace", async () =>
        {
            await store.CopyFileAsync(VirtualPath.Parse(root + "/data/large.bin"), VirtualPath.Parse(root + "/data/copy of #1+.bin"), overwrite: false);
            await SameAsync(store, root + "/data/copy of #1+.bin", large);
            await RefusedAsync(
                () => store.CopyFileAsync(VirtualPath.Parse(root + "/data/small.bin"), VirtualPath.Parse(root + "/data/copy of #1+.bin"), overwrite: false).AsTask(),
                FailureKind.Conflict);
            await SameAsync(store, root + "/data/copy of #1+.bin", large);
        });
        await report.CheckAsync("rename", async () =>
        {
            await store.MoveAsync(VirtualPath.Parse(root + "/data/copy of #1+.bin"), VirtualPath.Parse(root + "/data/renamed ü.bin"), overwrite: false);
            await SameAsync(store, root + "/data/renamed ü.bin", large);
            Expect(await store.StatAsync(VirtualPath.Parse(root + "/data/copy of #1+.bin")) is null, "the old name is still there");
        });
        await report.CheckAsync("delete", async () =>
        {
            await store.DeleteFileAsync(VirtualPath.Parse(root + "/data/renamed ü.bin"));
            Expect(await store.StatAsync(VirtualPath.Parse(root + "/data/renamed ü.bin")) is null, "the file is still there");
        });
        var create = new FileWriteOptions { Overwrite = false };
        await report.CheckAsync("conditional create: the second of two commits is refused by the service", async () =>
        {
            VirtualPath path = VirtualPath.Parse(root + "/data/once.bin");
            await using IFileUpload first = await store.BeginWriteAsync(path, create);
            await using IFileUpload second = await store.BeginWriteAsync(path, create);
            await first.WriteAsync(small);
            await second.WriteAsync(small);
            await first.CommitAsync();
            await RefusedAsync(() => second.CommitAsync().AsTask(), FailureKind.Conflict);
            await RefusedAsync(() => WriteAsync(store, root + "/data/once.bin", large, overwrite: false), FailureKind.Conflict);
            await SameAsync(store, root + "/data/once.bin", small);
        });
        await report.CheckAsync("conditional create by multipart or blocks, refused when the name was taken meanwhile", async () =>
        {
            VirtualPath path = VirtualPath.Parse(root + "/data/taken.bin");
            await using IFileUpload late = await store.BeginWriteAsync(path, create);
            await WriteAsync(store, root + "/data/taken.bin", small, overwrite: false);
            await RefusedAsync(
                async () =>
                {
                    await late.WriteAsync(large);
                    await late.CommitAsync();
                },
                FailureKind.Conflict);
            await SameAsync(store, root + "/data/taken.bin", small);
        });
        const string Overlap = "a small create while a multipart or block upload of the same name is under way";
        if (overlapNotShown is not null)
        {
            report.Skip(Overlap, overlapNotShown);
        }
        else
        {
            await report.CheckAsync(Overlap, async () =>
            {
                VirtualPath path = VirtualPath.Parse(root + "/data/overlap.bin");
                await using IFileUpload pending = await store.BeginWriteAsync(path, create);
                await pending.WriteAsync(large);
                await WriteAsync(store, root + "/data/overlap.bin", small, overwrite: false);
                await RefusedAsync(() => pending.CommitAsync().AsTask(), FailureKind.Conflict);
                await SameAsync(store, root + "/data/overlap.bin", small);
            });
        }

        await report.CheckAsync("replace", async () =>
        {
            await WriteAsync(store, root + "/data/once.bin", large);
            await SameAsync(store, root + "/data/once.bin", large);
            await WriteAsync(store, root + "/data/once.bin", small);
            await SameAsync(store, root + "/data/once.bin", small);
        });
        await report.CheckAsync("aborted replacement leaves the old object whole", async () =>
        {
            await using (IFileUpload upload = await store.BeginWriteAsync(VirtualPath.Parse(root + "/data/large.bin"), new FileWriteOptions()))
            {
                await upload.WriteAsync(RandomNumberGenerator.GetBytes(PartSize + 1));
                await upload.AbortAsync();
            }

            await SameAsync(store, root + "/data/large.bin", large);
        });
    }

    /// <summary>A GET and a PUT with a signed address and no other credentials, and a changed signature refused.</summary>
    public static async Task SignedUrlsAsync(
        Report report, IFileStore store, Func<HttpMethod, string, Task<Uri>> sign, string prefix,
        (string Name, string Value)? putHeader, bool serviceVerifies)
    {
        byte[] content = RandomNumberGenerator.GetBytes(32 * 1024);
        await report.CheckAsync("signed URL upload", async () =>
        {
            using var request = new HttpRequestMessage(HttpMethod.Put, await sign(HttpMethod.Put, prefix + "/signed.bin")) { Content = new ByteArrayContent(content) };
            if (putHeader is { } header)
            {
                request.Headers.Add(header.Name, header.Value);
            }

            using HttpResponseMessage response = await Net.Client.SendAsync(request);
            Expect(response.IsSuccessStatusCode, $"HTTP {(int)response.StatusCode}");
            await SameAsync(store, "/" + prefix + "/signed.bin", content);
        });
        await report.CheckAsync("signed URL download", async () =>
        {
            await WriteAsync(store, "/" + prefix + "/signed.bin", content);
            using HttpResponseMessage response = await Net.Client.GetAsync(await sign(HttpMethod.Get, prefix + "/signed.bin"));
            Expect(response.IsSuccessStatusCode, $"HTTP {(int)response.StatusCode}");
            Expect((await response.Content.ReadAsByteArrayAsync()).AsSpan().SequenceEqual(content), "other bytes");
        });
        if (!serviceVerifies)
        {
            report.Skip("changed signed URL is refused", "the emulator does not verify signatures");
            return;
        }

        await report.CheckAsync("changed signed URL is refused", async () =>
        {
            string url = (await sign(HttpMethod.Get, prefix + "/signed.bin")).AbsoluteUri.Replace("signed.bin", "other.bin", StringComparison.Ordinal);
            using HttpResponseMessage response = await Net.Client.GetAsync(url);
            Expect(response.StatusCode is HttpStatusCode.Forbidden or HttpStatusCode.Unauthorized, $"HTTP {(int)response.StatusCode}");
        });
    }

    /// <summary>An FTPS server on loopback over the service, two users with a prefix each.</summary>
    public static Task ThroughFtpServerAsync(Report report, Storage storage, IFileStore bucket, string prefix) =>
        report.CheckAsync("upload and download through FtpServer (FTPS), a prefix per user", async () =>
        {
            using var key = RSA.Create(2048);
            var request = new CertificateRequest("CN=localhost", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            var names = new SubjectAlternativeNameBuilder();
            names.AddDnsName("localhost");
            request.CertificateExtensions.Add(names.Build());
            using X509Certificate2 certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddHours(2));
            using var tls = new TlsSettings(certificate);
            string password = Out.Hide(Convert.ToHexString(RandomNumberGenerator.GetBytes(16)));
            string hash = PasswordHash.Create(password);
            var users = new StaticUserProvider(
                [new StaticUser("alice", storage) { PasswordHash = hash }, new StaticUser("bob", storage) { PasswordHash = hash }]);
            await using var server = FtpServer.Listen(0, tls, users, (_, _, _) => { }, address: IPAddress.Loopback);

            Task<FtpClient> ConnectAsync(string user) => FtpClient.ConnectAsync(new FtpClientSettings
            {
                Host = "localhost",
                Port = ((IPEndPoint)server.LocalEndPoint).Port,
                UserName = user,
                Password = password,
                TrustedRoots = [X509CertificateLoader.LoadCertificate(certificate.RawData)],
            });

            byte[] content = RandomNumberGenerator.GetBytes(PartSize + 999);
            await using FtpClient alice = await ConnectAsync("alice");
            await alice.UploadAsync(new MemoryStream(content), "report.bin");
            var back = new MemoryStream();
            await alice.DownloadAsync("report.bin", back);
            Expect(back.ToArray().AsSpan().SequenceEqual(content), "other bytes came back");
            await SameAsync(bucket, "/" + prefix + "/users/alice/report.bin", content);

            await using FtpClient bob = await ConnectAsync("bob");
            await RefusedAsync(() => bob.DownloadAsync("report.bin", new MemoryStream()));
            await RefusedAsync(() => bob.DownloadAsync("../alice/report.bin", new MemoryStream()));
            Expect(await bucket.StatAsync(VirtualPath.Parse("/" + prefix + "/users/bob/report.bin")) is null, "the file is under bob's prefix too");
        });
}

/// <summary>One service's bucket or container, given to the run or made by it: what is in it, and the checks on it.</summary>
internal abstract class Service
{
    public abstract string Noun { get; }

    public abstract string Name { get; }

    /// <summary>No bucket or container was given: the run makes its own, named after itself, and removes it.</summary>
    public virtual bool Owns => false;

    /// <summary>Makes it. Returns only when the service says that this request made it.</summary>
    public virtual Task CreateAsync() => throw new NotSupportedException();

    /// <summary>Removes the one that was made. Called only for an owned one that a listing has just shown empty.</summary>
    public virtual Task RemoveAsync() => throw new NotSupportedException();

    // Only asked about a failed listing, where a 404 can only mean the bucket or container itself.
    public static bool IsMissing(Exception exception) =>
        exception is MissingException or FileTransferException { Kind: FailureKind.NotFound }
        || (exception is FileTransferException && exception.Message.Contains("(HTTP 404)", StringComparison.Ordinal));

    protected async Task SendCreateAsync(HttpRequestMessage request, HttpStatusCode created, string variable)
    {
        HttpResponseMessage response;
        try
        {
            response = await Net.Client.SendAsync(request);
        }
        catch (Exception exception) when (exception is not GateException)
        {
            throw new GateException($"No answer to making the {Noun} {Name} ({Out.Describe(exception)}). It may exist: run cleanup {Name}");
        }

        using (response)
        {
            if (response.StatusCode == created)
            {
                return;
            }

            int status = (int)response.StatusCode;
            string answer = $"HTTP {status} {await ErrorAsync(response)}".TrimEnd();
            throw new GateException(status switch
            {
                401 or 403 => $"this key may not make a {Noun} ({answer}). Nothing was made, written or deleted. "
                    + $"Use a key that may (README.md), or give an empty {Noun} in {variable}.",
                409 => $"a {Noun} {Name} exists already ({answer}), so it is not taken for this run's. Nothing was written or deleted. "
                    + $"(A request sent again after a broken connection is answered so too: then cleanup {Name} removes it.)",
                >= 500 => $"{answer} to making the {Noun} {Name}. It may exist: run cleanup {Name}",
                _ => $"the {Noun} was not made ({answer}). Nothing was written or deleted.",
            });
        }
    }

    protected async Task SendRemoveAsync(HttpRequestMessage request)
    {
        using HttpResponseMessage response = await Net.Client.SendAsync(request);
        if (response.StatusCode == HttpStatusCode.NotFound)
        {
            throw new MissingException(Name);
        }

        if (!response.IsSuccessStatusCode)
        {
            throw new GateException($"Removing the {Noun} {Name}: HTTP {(int)response.StatusCode} {await ErrorAsync(response)}");
        }
    }

    // The service's own short name for what went wrong, where it gives one.
    private static async Task<string> ErrorAsync(HttpResponseMessage response)
    {
        if (response.Headers.TryGetValues("x-ms-error-code", out IEnumerable<string>? codes))
        {
            return codes.First();
        }

        string body = await response.Content.ReadAsStringAsync();
        Match match = Regex.Match(body, "<Code>([^<]{1,200})</Code>|\"message\"\\s*:\\s*\"([^\"]{1,200})\"");
        return match.Success ? match.Groups[1].Value + match.Groups[2].Value : "";
    }

    /// <summary>Objects (no upload ID) and, where the key can see them, unfinished uploads whose names start so.</summary>
    public abstract IAsyncEnumerable<(string Key, string? UploadId)> ListAsync(string prefix);

    /// <summary>Deletes one object, or gives up one unfinished upload.</summary>
    public abstract Task DeleteAsync(string key, string? uploadId);

    public abstract Task CheckAsync(string prefix, Report report, CancellationToken stop);

    public abstract Task LeaveUnfinishedUploadAsync(string prefix);

    /// <summary>The storage targets keep the files of uploads under way here, so that they stay under the run's prefix.</summary>
    protected static string Staging(string prefix) => prefix + "/:staging/";

    protected static async Task UnfinishedAsync(IMultipartFileStore store, string prefix)
    {
        VirtualPath path = VirtualPath.Parse("/" + prefix + "/unfinished.bin");
        string id = await store.CreateMultipartUploadAsync(path, new FileWriteOptions());
        await store.UploadPartAsync(path, id, 1, new MemoryStream(new byte[Checks.PartSize]));
    }
}
