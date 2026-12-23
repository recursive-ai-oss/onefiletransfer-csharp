using System.Globalization;
using System.Net;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Events;
using RecursiveAI.OneFileTransfer.Limits;
using RecursiveAI.OneFileTransfer.Sessions;
using RecursiveAI.OneFileTransfer.Stores;
using RecursiveAI.OneFileTransfer.Users;

namespace OneFileTransfer.Fuzz;

// One parser, or a few closely related ones. A target returns normally for any input; an exception is a finding.
internal sealed record FuzzTarget(string Name, Action<byte[]> Run, Func<IEnumerable<byte[]>> Seeds);

internal sealed class FindingException(string message, Exception? inner = null) : Exception(message, inner);

internal static class Fuzzing
{
    // Seeds and the targets' own limits are sized for this.
    public const int MaxInputBytes = 16 * 1024;

    private const long AllocationBase = 96L * 1024 * 1024;
    private const long AllocationPerByte = 4096;

    public static readonly TimeSpan Patience = TimeSpan.FromSeconds(8);

    // Nothing here may call into the library: its instrumented code must first run inside the fuzzer's callback.
    public static IReadOnlyList<FuzzTarget> Targets { get; } =
    [
        .. PathTargets.All,
        .. HttpTargets.All,
        .. SftpTargets.All,
        .. FtpTargets.All,
        .. WebDavTargets.All,
        .. S3Targets.All,
        .. As2Targets.All,
        .. UserTargets.All,
        .. CloudTargets.All,
    ];

    public static FuzzTarget Find(string name) =>
        Targets.FirstOrDefault(t => t.Name == name) ?? throw new ArgumentException("No such target: " + name);

    // One input, with the checks every target shares. The allocation figure is the whole process's, so nothing else may be
    // running: the fuzzer is one input at a time, and the replay test runs alone.
    public static void Execute(FuzzTarget target, byte[] data)
    {
        long before = GC.GetTotalAllocatedBytes();
        target.Run(data);
        long allocated = GC.GetTotalAllocatedBytes() - before;
        if (allocated > AllocationBase + (AllocationPerByte * data.Length))
        {
            throw new FindingException($"{data.Length} bytes of input made {allocated} bytes of allocations");
        }
    }

    public static void Require(bool condition, string what)
    {
        if (!condition)
        {
            throw new FindingException(what);
        }
    }

    public static void Wait(Task task)
    {
        if (Task.WaitAny([task], Patience) < 0)
        {
            throw new FindingException("did not finish");
        }

        task.GetAwaiter().GetResult();
    }

    public static T Wait<T>(Task<T> task)
    {
        Wait((Task)task);
        return task.Result;
    }

    // Runs what may fail only in the documented way.
    public static bool Typed(Action action)
    {
        try
        {
            action();
            return true;
        }
        catch (FileTransferException)
        {
            return false;
        }
    }

    public static Task<bool> TypedAsync(Func<Task> action) => TypedAsync<FileTransferException>(action);

    public static async Task<bool> TypedAsync<TException>(Func<Task> action)
        where TException : Exception
    {
        try
        {
            await action().ConfigureAwait(false);
            return true;
        }
        catch (TException)
        {
            return false;
        }
    }

    public static byte[] Bytes(string text) => Encoding.UTF8.GetBytes(text);

    public static string Text(ReadOnlySpan<byte> data) => Encoding.UTF8.GetString(data);

    // Splits an input into records at a marker the fuzzer can copy and move about.
    public static List<byte[]> Split(byte[] data, string marker, int most = 64)
    {
        byte[] at = Bytes(marker);
        var parts = new List<byte[]>();
        ReadOnlySpan<byte> rest = data;
        while (parts.Count < most - 1 && rest.IndexOf(at) is var i && i >= 0)
        {
            parts.Add(rest[..i].ToArray());
            rest = rest[(i + at.Length)..];
        }

        parts.Add(rest.ToArray());
        return parts;
    }
}

// A store with one user confined to home/u and files of others beside it. After a run nothing outside may have changed,
// the limits must have held, and no unexpected exception may have reached the application.
internal sealed class Sandbox
{
    public const string Password = "fuzz-test-password";
    public const string Outside = "OUTSIDE-THE-ROOT-SENTINEL";
    public const long Quota = 1 << 20;
    public const long MaxFileBytes = 1 << 18;

    private readonly List<Exception> _errors = [];
    private List<string> _outside = [];

    public Sandbox(TransferLimits? limits = null, IUserAuthenticator? authenticator = null)
    {
        User = new User("alice", Storage.Custom(Store, "home/u")) { QuotaBytes = Quota };
        Host = new TransferHost(new TransferHostSettings
        {
            Authenticator = authenticator ?? new Accounts(this),
            AccessKeys = new Keys(this),
            Limits = limits ?? Limits,
            Events = new TransferEvents { OnHandlerError = Report },
        });
        foreach (string directory in ((string[])[ "home", "home/u", "home/u/d", "home/u/bkt", "home/other" ]))
        {
            Fuzzing.Wait(Store.CreateDirectoryAsync(VirtualPath.Parse(directory)).AsTask());
        }

        foreach ((string path, string content) in (((string, string)[])[
            ("home/u/f", "a file"), ("home/u/d/g", "another file"), ("home/u/bkt/o", "an object"),
            ("home/other/secret", Outside), ("secret", Outside),
        ]))
        {
            Fuzzing.Wait(Store.UploadAsync(VirtualPath.Parse(path), new MemoryStream(Fuzzing.Bytes(content))));
        }

        _outside = Fuzzing.Wait(OutsideAsync());
    }

    public static TransferLimits Limits { get; } = new()
    {
        MaxFileBytes = MaxFileBytes,
        MaxCommandBytes = 2048,
        MaxRequestHeaderBytes = 8192,
        MaxRequestDocumentBytes = 16 * 1024,
        MaxListEntries = 500,
        LoginBackoff = TimeSpan.Zero,
        MaxLoginBackoff = TimeSpan.Zero,
        MaxUserLoginBackoff = TimeSpan.Zero,
    };

    public MemoryFileStore Store { get; } = new(16 * 1024 * 1024);

    public User User { get; }

    public TransferHost Host { get; }

    public void Report(Exception error)
    {
        // Typed failures, and connections the peer broke, are ordinary.
        if (error is FileTransferException or IOException or OperationCanceledException or System.Net.Sockets.SocketException)
        {
            return;
        }

        lock (_errors)
        {
            _errors.Add(error);
        }
    }

    public TransferSession Login() => Fuzzing.Wait(Host.LoginAsync(
        new PasswordCredential("alice", Password),
        new TransferConnection("fuzz", new IPEndPoint(IPAddress.Loopback, 50000), isEncrypted: true)).AsTask());

    public void Check()
    {
        lock (_errors)
        {
            if (_errors.Count > 0)
            {
                throw new FindingException("an unexpected exception: " + _errors[0], _errors[0]);
            }
        }

        Fuzzing.Require(Fuzzing.Wait(OutsideAsync()).SequenceEqual(_outside), "something outside the user's root changed");
        long used = 0;
        foreach (FileEntry entry in Fuzzing.Wait(EntriesAsync()))
        {
            if (!entry.IsDirectory && entry.Path.IsWithin(VirtualPath.Parse("home/u")))
            {
                Fuzzing.Require(entry.Length <= MaxFileBytes, "a file over the size limit");
                used += entry.Length;
            }
        }

        Fuzzing.Require(used <= Quota, "over the quota");
    }

    // Every name a store holds under its root has to pass the path rules.
    private async Task<List<FileEntry>> EntriesAsync()
    {
        ListPage page = await Store.ListAsync(VirtualPath.Root, new ListRequest { Recursive = true, PageSize = 100_000 }).ConfigureAwait(false);
        Fuzzing.Require(page.ContinuationToken is null, "more entries than a run can make");
        return [.. page.Entries];
    }

    private async Task<List<string>> OutsideAsync()
    {
        var root = VirtualPath.Parse("home/u");
        var found = new List<string>();
        foreach (FileEntry entry in await EntriesAsync().ConfigureAwait(false))
        {
            if (entry.Path == root || entry.Path.IsWithin(root))
            {
                continue;
            }

            string content = string.Empty;
            if (!entry.IsDirectory)
            {
                var buffer = new MemoryStream();
                await Store.DownloadAsync(entry.Path, buffer).ConfigureAwait(false);
                content = Fuzzing.Text(buffer.ToArray());
            }

            found.Add(entry.Path.Value + "=" + content);
        }

        found.Sort(StringComparer.Ordinal);
        return found;
    }

    public const string AccessKeyId = "FUZZKEY";
    public const string SecretKey = "fuzz-test-secret-key";

    // alice by password, or as the user an AS2 partner's messages are stored for.
    private sealed class Accounts(Sandbox sandbox) : IUserAuthenticator
    {
        public ValueTask<User?> AuthenticateAsync(Credential credential, TransferConnection connection, CancellationToken cancellationToken) =>
            new(credential is PartnerCredential { UserName: "alice" } or PasswordCredential { UserName: "alice", Password: Password }
                ? sandbox.User
                : null);
    }

    private sealed class Keys(Sandbox sandbox) : IAccessKeyProvider
    {
        public ValueTask<AccessKey?> FindAccessKeyAsync(string accessKeyId, CancellationToken cancellationToken) =>
            new(accessKeyId == AccessKeyId ? new AccessKey(AccessKeyId, SecretKey, sandbox.User) : null);
    }
}
