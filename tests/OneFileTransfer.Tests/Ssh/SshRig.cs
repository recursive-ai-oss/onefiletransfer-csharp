using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Wire.Ssh;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Auditing;
using RecursiveAI.OneFileTransfer.Events;
using RecursiveAI.OneFileTransfer.Limits;
using RecursiveAI.OneFileTransfer.Sessions;
using RecursiveAI.OneFileTransfer.Sftp;
using RecursiveAI.OneFileTransfer.Users;
using RecursiveAI.OneSsh;
using RecursiveAI.OneSsh.Client;
using RecursiveAI.OneSsh.Server;

namespace OneFileTransfer.Tests;

/// <summary>A server on loopback over a memory target, with everything it reports kept.</summary>
internal sealed class SshRig : IAsyncDisposable
{
    public const string Password = "test-password-not-a-secret";

    private readonly List<string> _events = [];
    private readonly List<AuditEvent> _audit = [];
    private readonly List<object> _sshAudit = [];

    public SshRig(
        TransferLimits? limits = null,
        Func<SftpServerSettings, SftpServerSettings>? configure = null,
        IUserAuthenticator? authenticator = null,
        Storage? storage = null)
    {
        Storage = storage ?? Storage.Memory();
        HostKey = NewKey();
        ClientKey = NewKey();
        Host = new TransferHost(new TransferHostSettings
        {
            Authenticator = authenticator ?? Users(),
            Limits = limits ?? new TransferLimits(),
            Audit = record => Add(_audit, record),
            Events = new TransferEvents
            {
                OnUpload = (e, _) =>
                {
                    Add(_events, "upload " + e.Path);
                    return default;
                },
                OnLogin = (e, _) =>
                {
                    Add(_events, "login " + e.User.Name);
                    return default;
                },
            },
        });
        var settings = new SftpServerSettings
        {
            Host = Host,
            EndPoint = new IPEndPoint(IPAddress.Loopback, 0),
            HostKeys = [new SshHostKey(HostKey)],
            SshAudit = new Sink(this),
        };
        Server = SftpServer.Start(configure?.Invoke(settings) ?? settings);
    }

    public Storage Storage { get; }

    public ISigningKey HostKey { get; }

    public ISigningKey ClientKey { get; }

    public TransferHost Host { get; }

    public SftpServer Server { get; }

    /// <summary>What the user may do; applies to logins from now on.</summary>
    public Permissions Permissions { get; set; } = Permissions.All;

    public int Port => Server.LocalEndPoint.Port;

    public List<string> Events => Copy(_events);

    public List<AuditEvent> Audit => Copy(_audit);

    public List<object> SshAudit => Copy(_sshAudit);

    public static ISigningKey NewKey() => PrivateKey.FromECDsa(ECDsa.Create(ECCurve.NamedCurves.nistP256), ownsKey: true);

    public static string PublicKeyLine(ISigningKey key) =>
        "ecdsa-sha2-nistp256 " + Convert.ToBase64String(SshPublicKey.FromPublicKeyInfo(key.PublicKey).Blob.Span);

    public SftpConnectionSettings Connection(string? password = Password, ISigningKey? key = null, string user = "alice") => new()
    {
        Host = "127.0.0.1",
        Port = Port,
        UserName = user,
        Password = password,
        PrivateKey = key,
        HostKeyVerifier = SshHostKeyVerifiers.PublicKey(SshPublicKey.FromPublicKeyInfo(HostKey.PublicKey)),
    };

    public Task<SftpClient> ConnectAsync(string? password = Password, ISigningKey? key = null, string user = "alice") =>
        SftpClient.ConnectAsync(Connection(password, key, user));

    /// <summary>A logged-in client, or null while the server will not have one.</summary>
    public SftpClient? TryOpen()
    {
        try
        {
            return ConnectAsync().GetAwaiter().GetResult();
        }
        catch (Exception e) when (e is RecursiveAI.OneSsh.SshException or IOException or SocketException or AuthenticationFailedException)
        {
            return null;
        }
    }

    /// <summary>Whether a client can log in and leave again now.</summary>
    public bool TryConnect()
    {
        SftpClient? client = TryOpen();
        client?.DisposeAsync().AsTask().GetAwaiter().GetResult();
        return client is not null;
    }

    /// <summary>
    /// An SSH connection whose TCP socket the test holds, so that it can cut the connection as a killed client would.
    /// </summary>
    public async Task<(SshConnection Connection, Socket Socket)> ConnectSshAsync()
    {
        var socket = new Socket(SocketType.Stream, ProtocolType.Tcp);
        await socket.ConnectAsync(IPAddress.Loopback, Port);
        SshConnection connection = await SshConnection.ConnectAsync(
            new NetworkStream(socket, ownsSocket: true),
            new SshClientSettings
            {
                Host = "127.0.0.1",
                Port = Port,
                UserName = "alice",
                Credentials = [SshCredential.Password(Password)],
                HostKeyVerifier = SshHostKeyVerifiers.PublicKey(SshPublicKey.FromPublicKeyInfo(HostKey.PublicKey)),
            });
        return (connection, socket);
    }

    /// <summary>A password login over a connection the test holds, to whatever server is at the other end.</summary>
    public async Task LogInAsync(Stream transport, CancellationToken cancellationToken) =>
        await (await SshConnection.ConnectAsync(
            transport,
            new SshClientSettings
            {
                Host = "127.0.0.1",
                Port = Port,
                UserName = "alice",
                Credentials = [SshCredential.Password(Password)],
                HostKeyVerifier = SshHostKeyVerifiers.PublicKey(SshPublicKey.FromPublicKeyInfo(HostKey.PublicKey)),
            },
            cancellationToken)).DisposeAsync();

    public static async Task EventuallyAsync(Func<bool> condition, string what)
    {
        var clock = Stopwatch.StartNew();
        while (!condition())
        {
            Assert.True(clock.Elapsed < TimeSpan.FromSeconds(10), "Timed out waiting: " + what);
            await Task.Delay(20);
        }
    }

    public async ValueTask DisposeAsync()
    {
        await Server.DisposeAsync();
        (HostKey as IDisposable)?.Dispose();
        (ClientKey as IDisposable)?.Dispose();
    }

    private StaticUserProvider Users()
    {
        var one = new StaticUser("alice", Storage)
        {
            PasswordHash = PasswordHash.Create(Password, iterations: 100_000),
            AuthorizedKeys = [PublicKeyLine(ClientKey)],
        };
        return new StaticUserProvider([one]);
    }

    private static void Add<T>(List<T> list, T item)
    {
        lock (list)
        {
            list.Add(item);
        }
    }

    private static List<T> Copy<T>(List<T> list)
    {
        lock (list)
        {
            return [.. list];
        }
    }

    private sealed class Sink(SshRig rig) : ISshAuditSink
    {
        public void Record(SshAuditEvent auditEvent) => Add(rig._sshAudit, auditEvent);
    }
}

/// <summary>A source that hands over some bytes and then waits, so that an upload stays open.</summary>
internal sealed class StallingStream(int length) : Stream
{
    private readonly TaskCompletionSource _stalled = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly TaskCompletionSource _release = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private int _sent;

    public Task Stalled => _stalled.Task;

    public override bool CanRead => true;

    public override bool CanSeek => false;

    public override bool CanWrite => false;

    public override long Length => throw new NotSupportedException();

    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    /// <summary>Ends the file.</summary>
    public void Release() => _release.TrySetResult();

    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        if (_sent < length)
        {
            int count = Math.Min(buffer.Length, length - _sent);
            buffer.Span[..count].Fill(7);
            _sent += count;
            return count;
        }

        _stalled.TrySetResult();
        await _release.Task.WaitAsync(cancellationToken);
        return 0;
    }

    public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

    public override void Flush()
    {
    }

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
}
