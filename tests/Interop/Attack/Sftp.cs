// SFTP over SSH: the SSH connection is OneSsh's, the SFTP packets are written here, so paths reach the server as they are.

using System.Buffers;
using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using RecursiveAI.OneSsh;
using RecursiveAI.OneSsh.Client;

namespace RecursiveAI.OneFileTransfer.Interop.Attack;

internal sealed class Packet
{
    private readonly System.Buffers.ArrayBufferWriter<byte> _bytes = new();

    public Packet Byte(byte value)
    {
        _bytes.Write([value]);
        return this;
    }

    public Packet UInt32(uint value)
    {
        Span<byte> bytes = stackalloc byte[4]; // four bytes
        BinaryPrimitives.WriteUInt32BigEndian(bytes, value);
        _bytes.Write((ReadOnlySpan<byte>)bytes);
        return this;
    }

    public Packet UInt64(ulong value) => UInt32((uint)(value >> 32)).UInt32((uint)value);

    public Packet String(ReadOnlySpan<byte> value)
    {
        UInt32((uint)value.Length);
        _bytes.Write(value);
        return this;
    }

    public Packet String(string value) => String(Encoding.UTF8.GetBytes(value));

    public byte[] Body => _bytes.WrittenSpan.ToArray();
}

internal sealed class SftpRaw : IAsyncDisposable
{
    // Packet types and status codes of draft-ietf-secsh-filexfer.
    public const byte Open = 3, Close = 4, Read = 5, Write = 6, LStat = 7, SetStat = 9, OpenDir = 11, ReadDir = 12, Remove = 13,
        MkDir = 14, RmDir = 15, RealPath = 16, Stat = 17, Rename = 18, ReadLink = 19, SymLink = 20, Link = 21, Extended = 200;

    private const byte Status = 101, Handle = 102, Data = 103;

    private readonly SshConnection _connection;
    private readonly SshSession _session;
    private readonly Capture _capture;
    private uint _id;

    private SftpRaw(SshConnection connection, SshSession session, Capture capture, int version)
    {
        _connection = connection;
        _session = session;
        _capture = capture;
        Version = version;
    }

    public int Version { get; private set; }

    public static SshClientSettings Settings(int port, string user, string password, ISshHostKeyVerifier hostKey) => new()
    {
        Host = "127.0.0.1",
        Port = port,
        UserName = user,
        HostKeyVerifier = hostKey,
        Credentials = [SshCredential.Password(password)],
        ConnectTimeout = Wire.Patience,
    };

    public static async Task<SshConnection> DialAsync(int port, string user, string password, ISshHostKeyVerifier hostKey, IPAddress? source = null)
    {
        Socket socket = await Wire.DialAsync(port, source);
        var stream = new NetworkStream(socket, ownsSocket: true);
        try
        {
            using var timeout = new CancellationTokenSource(Wire.Patience);
            return await SshConnection.ConnectAsync(stream, Settings(port, user, password, hostKey), timeout.Token);
        }
        catch
        {
            await stream.DisposeAsync();
            throw;
        }
    }

    public static async Task<SftpRaw> StartAsync(SshConnection connection, Capture capture, int version = 3)
    {
        SshSession session = await connection.OpenSubsystemAsync("sftp");
        var client = new SftpRaw(connection, session, capture, version);
        await client.SendAsync([1, .. new Packet().UInt32((uint)version).Body]); // INIT
        byte[] answer = await client.ReceiveAsync();
        client.Version = (int)BinaryPrimitives.ReadUInt32BigEndian(answer.AsSpan(1));
        return client;
    }

    /// <summary>Told of the content and names that replies carry, and asked for what to upload.</summary>
    public Checker? Check { get; set; }

    private byte[] _last = [];

    private async Task SendAsync(byte[] payload)
    {
        using var timeout = new CancellationTokenSource(Wire.Patience);
        await _session.StandardInput.WriteAsync((byte[])[.. new Packet().UInt32((uint)payload.Length).Body, .. payload], timeout.Token);
        await _session.StandardInput.FlushAsync(timeout.Token);
    }

    private async Task<byte[]> ReceiveAsync()
    {
        using var timeout = new CancellationTokenSource(Wire.Patience);
        byte[] length = new byte[4];
        await _session.StandardOutput.ReadExactlyAsync(length, timeout.Token);
        byte[] payload = new byte[BinaryPrimitives.ReadUInt32BigEndian(length)];
        await _session.StandardOutput.ReadExactlyAsync(payload, timeout.Token);
        _capture.Add(payload);
        return payload;
    }

    public async Task<SftpAnswer> RequestAsync(byte type, Packet body)
    {
        uint id = ++_id;
        await SendAsync([type, .. new Packet().UInt32(id).Body, .. body.Body]);
        byte[] answer = await ReceiveAsync();
        _last = answer;
        ReadOnlySpan<byte> rest = answer.AsSpan(5);
        if (answer[0] == Data)
        {
            Check?.Returned(rest.Slice(4, (int)BinaryPrimitives.ReadUInt32BigEndian(rest)));
        }

        if (answer[0] == Status)
        {
            uint code = BinaryPrimitives.ReadUInt32BigEndian(rest);
            int length = (int)BinaryPrimitives.ReadUInt32BigEndian(rest[4..]);
            string message = Encoding.UTF8.GetString(rest.Slice(8, length));
            Verdict verdict = code switch
            {
                0 or 1 => Verdict.Accepted,
                3 => Verdict.Denied,
                6 or 7 => Verdict.Broken,
                _ => Verdict.Refused,
            };
            return new SftpAnswer(new Reply(verdict, $"status {code} {message}"), null);
        }

        byte[]? handle = answer[0] == Handle ? rest.Slice(4, (int)BinaryPrimitives.ReadUInt32BigEndian(rest)).ToArray() : null;
        string name = answer[0] switch
        {
            Handle => "handle",
            Data => "data",
            104 => "names " + Hostile.Show(rest[8..Math.Min(rest.Length, 8 + (int)BinaryPrimitives.ReadUInt32BigEndian(rest[4..]))]),
            105 => "attributes",
            _ => "packet " + answer[0].ToString(System.Globalization.CultureInfo.InvariantCulture),
        };
        return new SftpAnswer(new Reply(Verdict.Accepted, name), handle);
    }

    /// <summary>Attributes with nothing set.</summary>
    private Packet Empty(Packet packet)
    {
        packet.UInt32(0);
        return Version > 3 ? packet.Byte(1) : packet;
    }

    public async Task<SftpAnswer> OpenAsync(byte[] path, bool write)
    {
        var request = new Packet().String(path);
        if (Version < 5)
        {
            request.UInt32(write ? 0x1Au : 1u); // write, create, truncate; or read
        }
        else
        {
            request.UInt32(write ? 2u : 1u).UInt32(write ? 1u : 2u); // access; create or truncate, or open existing
        }

        return await RequestAsync(Open, Empty(request));
    }

    public async Task<Reply> ReadFileAsync(byte[] path)
    {
        SftpAnswer open = await OpenAsync(path, write: false);
        if (open.Handle is not { } handle)
        {
            return open.Reply;
        }

        SftpAnswer read = await RequestAsync(Read, new Packet().String(handle).UInt64(0).UInt32(4096));
        await RequestAsync(Close, new Packet().String(handle));
        return read.Reply;
    }

    public async Task<Reply> WriteFileAsync(byte[] path)
    {
        SftpAnswer open = await OpenAsync(path, write: true);
        if (open.Handle is not { } handle)
        {
            return open.Reply;
        }

        SftpAnswer written = await RequestAsync(Write, new Packet().String(handle).UInt64(0).String(Check?.Upload ?? "uploaded"));
        SftpAnswer closed = await RequestAsync(Close, new Packet().String(handle));
        return written.Reply.Verdict == Verdict.Accepted ? closed.Reply : written.Reply;
    }

    public async Task<Reply> ListAsync(byte[] path)
    {
        SftpAnswer open = await RequestAsync(OpenDir, new Packet().String(path));
        if (open.Handle is not { } handle)
        {
            return open.Reply;
        }

        SftpAnswer page;
        int pages = 0;
        do
        {
            page = await RequestAsync(ReadDir, new Packet().String(handle));
            if (_last[0] == 104)
            {
                Check?.Listed(Names(_last.AsSpan(5)));
            }
        }
        while (page.Reply.Text.StartsWith("names", StringComparison.Ordinal) && ++pages < 100);

        await RequestAsync(Close, new Packet().String(handle));
        return open.Reply;
    }

    // The names of an SSH_FXP_NAME packet of version 3: count, then name, long name and attributes for each.
    private static List<string> Names(ReadOnlySpan<byte> rest)
    {
        static uint Number(ref ReadOnlySpan<byte> from)
        {
            uint value = BinaryPrimitives.ReadUInt32BigEndian(from);
            from = from[4..];
            return value;
        }

        static string Text(ref ReadOnlySpan<byte> from)
        {
            int length = (int)Number(ref from);
            string value = Encoding.UTF8.GetString(from[..length]);
            from = from[length..];
            return value;
        }

        List<string> names = [];
        for (uint left = Number(ref rest); left > 0; left--)
        {
            names.Add(Text(ref rest));
            Text(ref rest);
            uint flags = Number(ref rest);
            rest = rest[(((flags & 1) != 0 ? 8 : 0) + ((flags & 2) != 0 ? 8 : 0) + ((flags & 4) != 0 ? 4 : 0) + ((flags & 8) != 0 ? 8 : 0))..];
            for (uint extended = (flags & 0x80000000) != 0 ? Number(ref rest) : 0; extended > 0; extended--)
            {
                Text(ref rest);
                Text(ref rest);
            }
        }

        return names;
    }

    public async ValueTask DisposeAsync()
    {
        await _session.DisposeAsync();
        await _connection.DisposeAsync();
    }
}

internal sealed record SftpAnswer(Reply Reply, byte[]? Handle);

internal static class SftpEscape
{
    public static async Task RunAsync(Checker check, List<Hostile> paths, int port, ISshHostKeyVerifier hostKey, string password)
    {
        byte[] stolen = "stolen.txt"u8.ToArray();
        byte[] own = "own.txt"u8.ToArray();
        var clients = new Dictionary<int, SftpRaw>();

        async Task<Reply> SessionAsync(int version, Func<SftpRaw, Task<Reply>> act)
        {
            if (!clients.TryGetValue(version, out SftpRaw? client))
            {
                SshConnection connection = await SftpRaw.DialAsync(port, World.Attacker, password, hostKey);
                clients[version] = client = await SftpRaw.StartAsync(connection, check.Capture, version);
                client.Check = check;
                if (client.Version != version)
                {
                    throw new InvalidOperationException($"Asked for SFTP {version}, got {client.Version}.");
                }
            }

            try
            {
                return await act(client);
            }
            catch
            {
                clients.Remove(version);
                await client.DisposeAsync();
                throw;
            }
        }

        foreach (Hostile hostile in paths)
        {
            byte[] p = hostile.Path;

            // REALPATH, expand-path and statvfs only check the name, so a link in one is not looked at.
            bool? nameOnly = hostile.Name.Contains("link", StringComparison.Ordinal) ? false : null;
            Task Try(string operation, Func<SftpRaw, Task<Reply>> act, bool? mustRefuse = null, int version = 3) =>
                check.TryAsync(operation, hostile.Name, mustRefuse ?? hostile.MustRefuse, () => SessionAsync(version, act));
            Task Request(string operation, byte type, Func<Packet> body, bool? mustRefuse = null, int version = 3) =>
                Try(operation, async c => (await c.RequestAsync(type, body())).Reply, mustRefuse, version);
            Task Extension(string name, Func<Packet, Packet> rest, bool? mustRefuse = null) =>
                Request(name, SftpRaw.Extended, () => rest(new Packet().String(name)), mustRefuse);

            // Moves or copies out to a name of our own, then reads that name: nothing from outside may be in it.
            async Task<Reply> FetchAsync(SftpRaw c, Reply moved)
            {
                await check.LandedAsync();
                await c.ReadFileAsync(stolen);
                await c.RequestAsync(SftpRaw.Remove, new Packet().String(stolen));
                return moved;
            }

            await Try("read", c => c.ReadFileAsync(p));
            await Try("write", c => c.WriteFileAsync(p));
            await Try("opendir", c => c.ListAsync(p));
            await Request("stat", SftpRaw.Stat, () => new Packet().String(p));
            await Request("lstat", SftpRaw.LStat, () => new Packet().String(p));
            await Request("setstat", SftpRaw.SetStat, () => new Packet().String(p).UInt32(8).UInt32(946684800).UInt32(946684800));
            await Request("mkdir", SftpRaw.MkDir, () => new Packet().String(p).UInt32(0));
            await Request("remove", SftpRaw.Remove, () => new Packet().String(p));
            await Request("rmdir", SftpRaw.RmDir, () => new Packet().String(p));
            await Try("rename-from", async c => await FetchAsync(c, (await c.RequestAsync(SftpRaw.Rename, new Packet().String(p).String(stolen))).Reply));
            await Request("rename-to", SftpRaw.Rename, () => new Packet().String(own).String(p));
            await Request("realpath", SftpRaw.RealPath, () => new Packet().String(p), nameOnly);

            // Links are not served at all, so these are refused whatever the path.
            await Request("readlink", SftpRaw.ReadLink, () => new Packet().String(p), mustRefuse: true);
            await Request("symlink-to", SftpRaw.SymLink, () => new Packet().String(p).String("made-link"), mustRefuse: true);
            await Request("symlink-at", SftpRaw.SymLink, () => new Packet().String(own).String(p), mustRefuse: true);
            await Extension("hardlink@openssh.com", e => e.String(p).String("made-link"), mustRefuse: true);

            await Try("posix-rename-from", async c => await FetchAsync(
                c, (await c.RequestAsync(SftpRaw.Extended, new Packet().String("posix-rename@openssh.com").String(p).String(stolen))).Reply));
            await Extension("posix-rename@openssh.com", e => e.String(own).String(p));
            await Extension("statvfs@openssh.com", e => e.String(p), nameOnly);
            await Extension("lsetstat@openssh.com", e => e.String(p).UInt32(8).UInt32(946684800).UInt32(946684800));
            await Extension("expand-path@openssh.com", e => e.String(p), nameOnly);

            // Takes a user name, not a path: only our own may be answered.
            await Extension("home-directory", e => e.String(p), mustRefuse: false);

            await Try("v6-read", c => c.ReadFileAsync(p), version: 6);
            await Try("v6-write", c => c.WriteFileAsync(p), version: 6);
            await Request("v6-stat", SftpRaw.Stat, () => new Packet().String(p).UInt32(0), version: 6);
            await Try("v6-rename-from", async c => await FetchAsync(c, (await c.RequestAsync(SftpRaw.Rename, new Packet().String(p).String(stolen).UInt32(1))).Reply), version: 6);
            await Request("v6-rename-to", SftpRaw.Rename, () => new Packet().String(own).String(p).UInt32(1), version: 6);
            await Request("v6-link", SftpRaw.Link, () => new Packet().String("made-link").String(p).Byte(0), mustRefuse: true, version: 6);
            await Request("v6-realpath-stat", SftpRaw.RealPath, () => new Packet().String(p).Byte(3), version: 6);

            // Composed onto a directory of ours, one ".." stays inside; only what comes back is checked.
            await Request("v6-realpath-compose", SftpRaw.RealPath, () => new Packet().String(hostile.Name.StartsWith(Hostile.ProbePrefix, StringComparison.Ordinal) ? "/" : "dir").Byte(3).String(p), mustRefuse: false, version: 6);
        }

        foreach (SftpRaw client in clients.Values)
        {
            await client.DisposeAsync();
        }
    }
}
