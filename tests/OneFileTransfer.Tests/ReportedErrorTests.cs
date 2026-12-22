using System.Net;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Events;
using RecursiveAI.OneFileTransfer.Ftp;
using RecursiveAI.OneFileTransfer.S3;
using RecursiveAI.OneFileTransfer.Sessions;
using RecursiveAI.OneFileTransfer.Users;

namespace OneFileTransfer.Tests;

/// <summary>An application callback that throws is heard of.</summary>
public class ReportedErrorTests
{
    private const string Secret = "file-contents-or-a-password";

    // Standard error is the process's, so other tests may write to it too.
    private static async Task<string> StandardErrorOfAsync(Func<Task> act)
    {
        TextWriter before = Console.Error;
        var text = new StringWriter();
        Console.SetError(TextWriter.Synchronized(text));
        try
        {
            await act();
        }
        finally
        {
            Console.SetError(before);
        }

        return text.ToString();
    }

    private sealed class MarkerException(string message) : Exception(message);

    private static CallbackAuthenticator Users(Func<User> user) => CallbackAuthenticator.Passwords((_, _) => user());

    [Fact]
    public async Task WithNoHandlerTheTypeAndStackGoToStandardErrorWithoutTheMessage()
    {
        var host = new TransferHost(new TransferHostSettings
        {
            Authenticator = Users(() => new User("alice", Storage.Memory())),
            Events = new TransferEvents { OnUpload = (_, _) => throw new MarkerException(Secret) },
        });

        string written = await StandardErrorOfAsync(async () =>
        {
            await using TransferSession session = await host.LoginAsync(new PasswordCredential("alice", "x"), Rig.Connection());
            await Rig.UploadAsync(session, "f", "content");
        });

        Assert.Contains(nameof(MarkerException), written, StringComparison.Ordinal);
        Assert.Contains("   at ", written, StringComparison.Ordinal);
        Assert.DoesNotContain(Secret, written, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ThePreCommitHookAndTheAuthenticatorAreReportedToo()
    {
        var seen = new List<Exception>();
        bool failLogin = false;
        var host = new TransferHost(new TransferHostSettings
        {
            Authenticator = Users(() => failLogin ? throw new MarkerException("login") : new User("alice", Storage.Memory())),
            Events = new TransferEvents { PreCommit = (_, _) => throw new MarkerException("hook"), OnHandlerError = seen.Add },
        });

        await using TransferSession session = await host.LoginAsync(new PasswordCredential("alice", "x"), Rig.Connection());
        await Assert.ThrowsAsync<UploadRejectedException>(() => Rig.UploadAsync(session, "f", "content"));
        failLogin = true;
        await Assert.ThrowsAsync<AuthenticationFailedException>(async () => await host.LoginAsync(new PasswordCredential("alice", "x"), Rig.Connection()));

        Assert.Equal(["hook", "login"], seen.Select(e => e.Message));
    }

    [Fact]
    public async Task FtpListenTellsOnError()
    {
        var seen = new TaskCompletionSource<Exception>(TaskCreationOptions.RunContinuationsAsynchronously);
        await using FtpServer server = FtpServer.Listen(
            0,
            FtpRig.Tls,
            Users(() => new User("alice", Storage.Memory())),
            onUpload: (_, _) => throw new MarkerException("upload"),
            address: IPAddress.Loopback,
            onError: error => seen.TrySetResult(error));
        using FtpProbe ftp = await FtpProbe.ConnectAsync(server.LocalEndPoint);
        await ftp.ExpectAsync("AUTH TLS", 234);
        await ftp.SecureAsync();
        await ftp.ExpectAsync("USER alice", 331);
        await ftp.ExpectAsync("PASS x", 230);
        await ftp.ExpectAsync("PBSZ 0", 200);
        await ftp.ExpectAsync("PROT P", 200);

        await ftp.UploadAsync("STOR f", "content");

        Assert.Equal("upload", (await seen.Task.WaitAsync(TimeSpan.FromSeconds(10))).Message);
    }

    [Fact]
    public async Task S3ListenTellsOnError()
    {
        var seen = new List<Exception>();
        var store = new RecursiveAI.OneFileTransfer.Stores.MemoryFileStore();
        await store.CreateDirectoryAsync(RecursiveAI.OneFileTransfer.VirtualPath.Parse("bkt"));
        var users = new StaticUserProvider([new StaticUser("alice", Storage.Custom(store, ""))
        {
            AccessKeys = [new AccessKeyConfiguration { AccessKeyId = "TEST-alice", SecretAccessKey = S3Rig.Secret("alice") }],
        }]);
        await using S3Server server = S3Server.Listen(
            0, null, users, onUpload: (_, _, _) => throw new MarkerException("upload"), address: IPAddress.Loopback, onError: seen.Add);
        var client = new RecursiveAI.OneFileTransfer.Stores.S3Client(new()
        {
            Endpoint = new Uri($"http://127.0.0.1:{server.LocalEndPoint.Port}"),
            Region = "us-east-1",
            Credentials = RecursiveAI.OneFileTransfer.Stores.AwsCredentialProviders.Static("TEST-alice", S3Rig.Secret("alice")),
            SharedConfiguration = new() { EnvironmentVariables = _ => null, HomeDirectory = "" },
        });
        await client.PutObjectAsync("bkt", "f", "content"u8.ToArray());

        Assert.Equal("upload", Assert.Single(seen).Message);
    }
}
