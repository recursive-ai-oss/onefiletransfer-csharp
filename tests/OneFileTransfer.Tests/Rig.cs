using System.Net;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Auditing;
using RecursiveAI.OneFileTransfer.Events;
using RecursiveAI.OneFileTransfer.Limits;
using RecursiveAI.OneFileTransfer.Sessions;
using RecursiveAI.OneFileTransfer.Stores;
using RecursiveAI.OneFileTransfer.Users;

namespace OneFileTransfer.Tests;

internal sealed class ManualTime : TimeProvider
{
    public DateTimeOffset Now { get; set; } = new(2030, 1, 1, 0, 0, 0, TimeSpan.Zero);

    public override DateTimeOffset GetUtcNow() => Now;
}

/// <summary>A host over one memory store, recording events and audit entries.</summary>
internal sealed class Rig
{
    public const string Password = "test-password-not-a-secret";

    public Rig(TransferLimits? limits = null, Func<PreCommitEvent, ValueTask<bool>>? preCommit = null, IReadOnlyList<string>? temporaryUploadSuffixes = null)
    {
        var settings = new TransferHostSettings
        {
            Authenticator = CallbackAuthenticator.Passwords((name, password) =>
                SecretComparer.FixedTimeEquals(password, Password)
                    ? new User(name, Storage) { Permissions = Permissions, QuotaBytes = Quota }
                    : null),
            Limits = limits ?? new TransferLimits(),
            TimeProvider = Time,
            Audit = Audit.Add,
            Events = new TransferEvents
            {
                PreCommit = preCommit is null ? null : (e, _) => preCommit(e),
                OnUpload = (e, _) => Record("upload " + e.Path),
                OnDownload = (e, _) =>
                {
                    Downloads.Add(e);
                    return Record($"download {e.Entry.Path} {e.BytesRead}");
                },
                OnDelete = (e, _) => Record("delete " + e.Path),
                OnRename = (e, _) => Record($"rename {e.Path} {e.NewPath}"),
                OnLogin = (e, _) => Record("login " + e.User.Name),
            },
        };
        Host = new TransferHost(temporaryUploadSuffixes is null ? settings : settings with { TemporaryUploadSuffixes = temporaryUploadSuffixes });
    }

    public ManualTime Time { get; } = new();

    public MemoryFileStore Store { get; } = new(64 * 1024 * 1024);

    public Storage Storage => _storage ??= Storage.Custom(Store);

    private Storage? _storage;

    /// <summary>Puts users somewhere other than <see cref="Store"/>.</summary>
    public void UseStorage(Storage storage) => _storage = storage;

    public TransferHost Host { get; }

    public Permissions Permissions { get; set; } = Permissions.All;

    public long? Quota { get; set; }

    public List<string> Events { get; } = [];

    public List<DownloadEvent> Downloads { get; } = [];

    public AuditLog Audit { get; } = new();

    public static TransferConnection Connection(string address = "127.0.0.1") => new("test", new IPEndPoint(IPAddress.Parse(address), 50000), isEncrypted: false);

    public async Task<TransferSession> LoginAsync(string user = "alice") =>
        await Host.LoginAsync(new PasswordCredential(user, Password), Connection());

    public IEnumerable<string> EventsOf(string kind) => Events.Where(e => e.StartsWith(kind + " ", StringComparison.Ordinal));

    public static VirtualPath P(string path) => VirtualPath.Parse(path);

    /// <summary>Writes straight into the store, bypassing permissions.</summary>
    public Task SeedAsync(string path, string content) => Store.UploadAsync(P(path), new MemoryStream(Encoding.UTF8.GetBytes(content)));

    public async Task<string> ReadAsync(string path)
    {
        var buffer = new MemoryStream();
        await Store.DownloadAsync(P(path), buffer);
        return Encoding.UTF8.GetString(buffer.ToArray());
    }

    public async Task<bool> ExistsAsync(string path) => await Store.StatAsync(P(path)) is not null;

    public static async Task<FileEntry> UploadAsync(TransferSession session, string path, string content, UploadOptions? options = null)
    {
        await using FileUpload upload = await session.OpenUploadAsync(P(path), options);
        await upload.WriteAsync(Encoding.UTF8.GetBytes(content));
        return await upload.CompleteAsync();
    }

    private ValueTask Record(string what)
    {
        Events.Add(what);
        return default;
    }
}
