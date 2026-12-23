// An SFTP server on standard input and output, with no login, for interop checks:
//
//   sftp -D "SftpHost --local /some/dir"
//
// Options: --local <dir> or --memory; --quota <bytes>; --permissions <list>; --reject <text> (the pre-commit hook refuses
// names holding it); --log <file> (events and audit records are appended). Anything else is ignored, since some clients add
// the arguments they would give to ssh.
//
// Built with IncludeSftp it can also serve SFTP over SSH: --listen, described in Listen.cs.

using System.Linq;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Events;
using RecursiveAI.OneFileTransfer.Interop;
using RecursiveAI.OneFileTransfer.Sessions;
using RecursiveAI.OneFileTransfer.Sftp;
using RecursiveAI.OneFileTransfer.Stores;
using RecursiveAI.OneFileTransfer.Users;

#if SFTP_SSH
if (args.Contains("--listen"))
{
    return await Listen.RunAsync(args);
}

#endif
string? root = null;
string? logPath = null;
string? reject = null;
long? quota = null;
var permissions = Permissions.All;
for (int i = 0; i < args.Length; i++)
{
    string Value() => ++i < args.Length ? args[i] : throw new ArgumentException("An option is missing its value.");
    switch (args[i])
    {
        case "--local": root = Value(); break;
        case "--quota": quota = long.Parse(Value(), System.Globalization.CultureInfo.InvariantCulture); break;
        case "--permissions": permissions = Enum.Parse<Permissions>(Value(), ignoreCase: true); break;
        case "--reject": reject = Value(); break;
        case "--log": logPath = Value(); break;
    }
}

var gate = new Lock();
void Log(string line)
{
    if (logPath is not null)
    {
        lock (gate)
        {
            File.AppendAllText(logPath, line + "\n");
        }
    }
}

// With OFT_TARGET set, the files of --local are on that target instead (../Shared/InteropTarget.cs).
Storage storage = root is null ? Storage.Memory() : InteropTarget.Create(Storage.Local(root));
var host = new TransferHost(new TransferHostSettings
{
    Authenticator = new Everyone(new User("test", storage) { Permissions = permissions, QuotaBytes = quota }),
    Audit = record => Log($"audit {record.Action} {record.Outcome} {record.Path} {record.TargetPath} {record.Bytes} {record.Detail}"),
    Events = new TransferEvents
    {
        OnUpload = (upload, _) =>
        {
            Log($"onUpload {upload.Path}");
            return default;
        },
        PreCommit = reject is null ? null : (pending, _) => new ValueTask<bool>(!pending.Path.Value.Contains(reject, StringComparison.Ordinal)),
    },
});

await using TransferSession session = await host.LoginAsync(new PasswordCredential("test", ""), new TransferConnection("sftp", null, isEncrypted: true));
await using Stream input = Console.OpenStandardInput();
await using Stream output = Console.OpenStandardOutput();
await SftpServerChannel.ServeAsync(session, input, output);
return 0;

internal sealed class Everyone(User user) : IUserAuthenticator
{
    public ValueTask<User?> AuthenticateAsync(Credential credential, TransferConnection connection, CancellationToken cancellationToken) => new(user);
}
