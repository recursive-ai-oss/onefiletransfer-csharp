using System.Security.Cryptography;

namespace RecursiveAI.OneFileTransfer.Users;

/// <summary>
/// Users from a password file an operator can edit: one line each, <c>name:hash [option=value ...]</c>. The file is read again
/// when it changes. Replace it by writing a new file beside it and renaming it over the old one; editing in place also works.
/// A file that does not read cleanly is reported and the users read last stay in force.
/// </summary>
/// <remarks>
/// A changed file is taken once it has been left alone for <see cref="SettleTime"/> and ends with a line end, so that one
/// still being written is not used. No check can tell a complete file from one whose writer stopped at a line end for longer
/// than that: only replacing the file by renaming rules it out. A deleted file revokes nobody.
/// </remarks>
public sealed class PasswordFileUserProvider : IUserAuthenticator, IAccessKeyProvider
{
    /// <summary>The largest password file read, in bytes.</summary>
    public const int MaxFileBytes = 16 * 1024 * 1024;

    private readonly string _path;
    private readonly Dictionary<string, Storage> _targets;
    private readonly Lock _lock = new();
    private UserSet _users;

    // The version of the file last dealt with, whether it was taken or refused.
    private Stamp _seen;

    // The version last reported as unreadable, so that one problem is reported once.
    private Stamp? _unreadable;

    /// <summary>Reads the file.</summary>
    /// <param name="path">
    /// The file. It holds password hashes and possibly access-key secrets: let only the server's account and the operator read it.
    /// </param>
    /// <param name="targets">
    /// The storage targets lines may name with <c>storage=</c>. A line that names none gets the one called <c>default</c>.
    /// </param>
    /// <exception cref="UserConfigurationException">The content is not valid; <see cref="UserConfigurationException.Line"/> says where.</exception>
    /// <exception cref="IOException">The file cannot be read.</exception>
    public PasswordFileUserProvider(string path, IReadOnlyDictionary<string, Storage> targets)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);
        ArgumentNullException.ThrowIfNull(targets);
        _path = Path.GetFullPath(path);
        _targets = new Dictionary<string, Storage>(targets, StringComparer.Ordinal);
        _seen = ReadStamp();
        _users = Load();
    }

    /// <summary>Reads the file, with every user on one storage target, which is the one called <c>default</c>.</summary>
    /// <param name="path">The file.</param>
    /// <param name="storage">Where the users' files live.</param>
    public PasswordFileUserProvider(string path, Storage storage)
        : this(path, new Dictionary<string, Storage> { [UserSettingsReader.DefaultTarget] = storage ?? throw new ArgumentNullException(nameof(storage)) })
    {
    }

    /// <summary>How long a changed file must have been left alone before it is read. The default is one second.</summary>
    public TimeSpan SettleTime { get; init; } = TimeSpan.FromSeconds(1);

    /// <summary>
    /// Called when a changed file cannot be taken, with the reason, on the thread of the login that noticed it. The users read
    /// last stay in force.
    /// </summary>
    public Action<Exception>? OnReloadFailed { get; init; }

    /// <summary>The clock for the file's age, certificate dates and key expiry.</summary>
    public TimeProvider TimeProvider { get; init; } = TimeProvider.System;

    /// <summary>Why the file as it is now is not in force, or null when the last read succeeded.</summary>
    public Exception? LastReloadError { get; private set; }

    // Lets tests count the hashing done.
    internal Action<HashAlgorithmName, long>? WorkDone { get; set; }

    /// <summary>Reads the file now, however recently it changed, for an operator who knows it is complete.</summary>
    /// <exception cref="UserConfigurationException">The content is not valid. The users read before stay in force.</exception>
    /// <exception cref="IOException">The file cannot be read.</exception>
    public void Reload()
    {
        lock (_lock)
        {
            Stamp stamp = ReadStamp();
            _users = Load();
            _seen = stamp;
            _unreadable = null;
            LastReloadError = null;
        }
    }

    internal PasswordCheckGate PasswordChecks { get; init; } = PasswordCheckGate.Shared;

    /// <inheritdoc/>
    public ValueTask<User?> AuthenticateAsync(Credential credential, TransferConnection connection, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(credential);
        cancellationToken.ThrowIfCancellationRequested();
        ArgumentNullException.ThrowIfNull(connection);
        return Current().AuthenticateAsync(credential, connection, TimeProvider, WorkDone, PasswordChecks, cancellationToken);
    }

    /// <inheritdoc/>
    public ValueTask<AccessKey?> FindAccessKeyAsync(string accessKeyId, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(accessKeyId);
        cancellationToken.ThrowIfCancellationRequested();
        return new(Current().FindAccessKey(accessKeyId));
    }

    // The users to answer with, after taking a changed file if there is one.
    private UserSet Current()
    {
        Exception? failure = null;
        UserSet users;
        lock (_lock)
        {
            Stamp stamp = default;
            try
            {
                stamp = ReadStamp();
                if (stamp != _seen && !IsStillChanging(stamp))
                {
                    UserSet loaded = Load();

                    // Changed while it was being read: leave it for the next login.
                    if (ReadStamp() == stamp)
                    {
                        _users = loaded;
                        _seen = stamp;
                        _unreadable = null;
                        LastReloadError = null;
                    }
                }
            }
            catch (UserConfigurationException e)
            {
                _seen = stamp;
                _unreadable = null;
                LastReloadError = failure = e;
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                // Forgotten, not remembered as dealt with: restoring a file or access to it need not change its time.
                _seen = default;
                if (_unreadable != stamp)
                {
                    _unreadable = stamp;
                    LastReloadError = failure = e;
                }
            }

            users = _users;
        }

        if (failure is not null)
        {
            try
            {
                OnReloadFailed?.Invoke(failure);
            }
            catch (Exception)
            {
                // The report must not fail the login.
            }
        }

        return users;
    }

    private bool IsStillChanging(Stamp stamp) =>
        stamp.Length >= 0 && (TimeProvider.GetUtcNow().UtcDateTime - stamp.Written).Duration() < SettleTime;

    // A missing file has a stamp of its own, so that it is reported once.
    private Stamp ReadStamp()
    {
        var file = new FileInfo(_path);

        // Through a link, it is the file pointed at that gets edited.
        if (file.LinkTarget is not null && file.ResolveLinkTarget(returnFinalTarget: true) is FileInfo target)
        {
            file = target;
        }

        return file.Exists ? new Stamp(file.FullName, file.LastWriteTimeUtc, file.Length) : new Stamp(_path, default, -1);
    }

    private UserSet Load()
    {
        using var file = new FileStream(_path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete);
        return PasswordFile.Parse(BoundedRead.All(file, MaxFileBytes), _targets);
    }

    private readonly record struct Stamp(string File, DateTime Written, long Length);
}
