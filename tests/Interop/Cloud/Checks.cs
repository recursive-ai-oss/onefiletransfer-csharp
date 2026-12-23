using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Ftp;
using RecursiveAI.OneFileTransfer.Stores;
using RecursiveAI.OneFileTransfer.Tls;
using RecursiveAI.OneFileTransfer.Users;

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

    public static async Task RunStoreAsync(IFileStore store, Report report, string? overlapNotShown = null)
    {
        byte[] small = RandomNumberGenerator.GetBytes(64 * 1024);
        byte[] large = RandomNumberGenerator.GetBytes(2 * PartSize + 12345);

        await report.CheckAsync("single upload and download", async () =>
        {
            await WriteAsync(store, "/data/small.bin", small);
            await SameAsync(store, "/data/small.bin", small);
        });
        await report.CheckAsync("multipart or block upload and download", async () =>
        {
            await WriteAsync(store, "/data/large.bin", large);
            await SameAsync(store, "/data/large.bin", large);
        });
        await report.CheckAsync("ranged download across a part boundary", async () =>
        {
            byte[] range = await ReadAsync(store, "/data/large.bin", new ByteRange(PartSize - 100, 300));
            Expect(range.AsSpan().SequenceEqual(large.AsSpan(PartSize - 100, 300)), "the range holds other bytes");
            byte[] tail = await ReadAsync(store, "/data/large.bin", new ByteRange(large.Length - 7));
            Expect(tail.AsSpan().SequenceEqual(large.AsSpan(large.Length - 7)), "the tail holds other bytes");
        });
        await report.CheckAsync("listing over several pages, awkward names", async () =>
        {
            foreach (string name in AwkwardNames)
            {
                await WriteAsync(store, "/list/" + name, Encoding.UTF8.GetBytes(name));
            }

            var seen = new List<string>();
            int pages = 0;
            string? token = null;
            do
            {
                ListPage page = await store.ListAsync(VirtualPath.Parse("/list"), new ListRequest { PageSize = 5, ContinuationToken = token });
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
                await SameAsync(store, "/list/" + name, Encoding.UTF8.GetBytes(name));
            }

            return $"{seen.Count} names on {pages} pages";
        });
        await report.CheckAsync("copy, and a copy that may not replace", async () =>
        {
            await store.CopyFileAsync(VirtualPath.Parse("/data/large.bin"), VirtualPath.Parse("/data/copy of #1+.bin"), overwrite: false);
            await SameAsync(store, "/data/copy of #1+.bin", large);
            await RefusedAsync(
                () => store.CopyFileAsync(VirtualPath.Parse("/data/small.bin"), VirtualPath.Parse("/data/copy of #1+.bin"), overwrite: false).AsTask(),
                FailureKind.Conflict);
            await SameAsync(store, "/data/copy of #1+.bin", large);
        });
        await report.CheckAsync("rename", async () =>
        {
            await store.MoveAsync(VirtualPath.Parse("/data/copy of #1+.bin"), VirtualPath.Parse("/data/renamed ü.bin"), overwrite: false);
            await SameAsync(store, "/data/renamed ü.bin", large);
            Expect(await store.StatAsync(VirtualPath.Parse("/data/copy of #1+.bin")) is null, "the old name is still there");
        });
        await report.CheckAsync("delete", async () =>
        {
            await store.DeleteFileAsync(VirtualPath.Parse("/data/renamed ü.bin"));
            Expect(await store.StatAsync(VirtualPath.Parse("/data/renamed ü.bin")) is null, "the file is still there");
        });
        var create = new FileWriteOptions { Overwrite = false };
        await report.CheckAsync("conditional create: the second of two commits is refused by the service", async () =>
        {
            VirtualPath path = VirtualPath.Parse("/data/once.bin");
            await using IFileUpload first = await store.BeginWriteAsync(path, create);
            await using IFileUpload second = await store.BeginWriteAsync(path, create);
            await first.WriteAsync(small);
            await second.WriteAsync(small);
            await first.CommitAsync();
            await RefusedAsync(() => second.CommitAsync().AsTask(), FailureKind.Conflict);
            await RefusedAsync(() => WriteAsync(store, "/data/once.bin", large, overwrite: false), FailureKind.Conflict);
            await SameAsync(store, "/data/once.bin", small);
        });
        await report.CheckAsync("conditional create by multipart or blocks, refused when the name was taken meanwhile", async () =>
        {
            VirtualPath path = VirtualPath.Parse("/data/taken.bin");
            await using IFileUpload late = await store.BeginWriteAsync(path, create);
            await WriteAsync(store, "/data/taken.bin", small, overwrite: false);
            await RefusedAsync(
                async () =>
                {
                    await late.WriteAsync(large);
                    await late.CommitAsync();
                },
                FailureKind.Conflict);
            await SameAsync(store, "/data/taken.bin", small);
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
                VirtualPath path = VirtualPath.Parse("/data/overlap.bin");
                await using IFileUpload pending = await store.BeginWriteAsync(path, create);
                await pending.WriteAsync(large);
                await WriteAsync(store, "/data/overlap.bin", small, overwrite: false);
                await RefusedAsync(() => pending.CommitAsync().AsTask(), FailureKind.Conflict);
                await SameAsync(store, "/data/overlap.bin", small);
            });
        }

        await report.CheckAsync("replace", async () =>
        {
            await WriteAsync(store, "/data/once.bin", large);
            await SameAsync(store, "/data/once.bin", large);
            await WriteAsync(store, "/data/once.bin", small);
            await SameAsync(store, "/data/once.bin", small);
        });
        await report.CheckAsync("aborted replacement leaves the old object whole", async () =>
        {
            await using (IFileUpload upload = await store.BeginWriteAsync(VirtualPath.Parse("/data/large.bin"), new FileWriteOptions()))
            {
                await upload.WriteAsync(RandomNumberGenerator.GetBytes(PartSize + 1));
                await upload.AbortAsync();
            }

            await SameAsync(store, "/data/large.bin", large);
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
            using var request = new HttpRequestMessage(HttpMethod.Put, await sign(HttpMethod.Put, prefix + "signed.bin")) { Content = new ByteArrayContent(content) };
            if (putHeader is { } header)
            {
                request.Headers.Add(header.Name, header.Value);
            }

            using HttpResponseMessage response = await Net.Client.SendAsync(request);
            Expect(response.IsSuccessStatusCode, $"HTTP {(int)response.StatusCode}");
            await SameAsync(store, "/signed.bin", content);
        });
        await report.CheckAsync("signed URL download", async () =>
        {
            await WriteAsync(store, "/signed.bin", content);
            using HttpResponseMessage response = await Net.Client.GetAsync(await sign(HttpMethod.Get, prefix + "signed.bin"));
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
            string url = (await sign(HttpMethod.Get, prefix + "signed.bin")).AbsoluteUri.Replace("signed.bin", "other.bin", StringComparison.Ordinal);
            using HttpResponseMessage response = await Net.Client.GetAsync(url);
            Expect(response.StatusCode is HttpStatusCode.Forbidden or HttpStatusCode.Unauthorized, $"HTTP {(int)response.StatusCode}");
        });
    }

    /// <summary>An FTPS server on loopback over the service, two users with a prefix each.</summary>
    public static Task ThroughFtpServerAsync(Report report, Storage storage, IFileStore bucket) =>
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
            await SameAsync(bucket, "/users/alice/report.bin", content);

            await using FtpClient bob = await ConnectAsync("bob");
            await RefusedAsync(() => bob.DownloadAsync("report.bin", new MemoryStream()));
            await RefusedAsync(() => bob.DownloadAsync("../alice/report.bin", new MemoryStream()));
            Expect(await bucket.StatAsync(VirtualPath.Parse("/users/bob/report.bin")) is null, "the file is under bob's prefix too");
        });
}

/// <summary>One service: what to create, what to check, and how to find and delete it again.</summary>
internal abstract class Service
{
    /// <summary>What names the clean-up treats as left behind by a run.</summary>
    public abstract string Pattern { get; }

    public virtual string NewName(string random) => "oft-gate-" + random;

    protected bool Matches(string name) => System.Text.RegularExpressions.Regex.IsMatch(name, Pattern);

    public abstract IEnumerable<string> Plan(string name);

    public abstract Task CreateAsync(string name, CancellationToken stop);

    public abstract Task CheckAsync(string name, Report report, CancellationToken stop);

    public abstract Task LeaveUnfinishedUploadAsync(string name);

    public abstract Task<IReadOnlyCollection<string>> DiscoverAsync();

    /// <summary>Deletes everything of one run. Each part that is already gone is passed over.</summary>
    public abstract Task DeleteAsync(string name);

    public abstract Task<IReadOnlyList<string>> LeftoversAsync(string name);

    /// <summary>Runs every step even when one fails, so that one refusal does not leave the rest behind.</summary>
    protected static async Task EachAsync(params Func<Task>[] steps)
    {
        var failures = new List<string>();
        foreach (Func<Task> step in steps)
        {
            try
            {
                await step();
            }
            catch (Exception exception)
            {
                failures.Add(Out.Describe(exception));
            }
        }

        if (failures.Count > 0)
        {
            throw new GateException(string.Join("; ", failures));
        }
    }

    protected static async Task<string> UnfinishedAsync(IMultipartFileStore store)
    {
        VirtualPath path = VirtualPath.Parse("/unfinished.bin");
        string id = await store.CreateMultipartUploadAsync(path, new FileWriteOptions());
        await store.UploadPartAsync(path, id, 1, new MemoryStream(new byte[Checks.PartSize]));
        return id;
    }
}
