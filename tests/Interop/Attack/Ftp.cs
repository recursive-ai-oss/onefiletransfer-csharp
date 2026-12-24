// FTP and FTPS: commands are written byte for byte, so nothing cleans a path on the way.

using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text.RegularExpressions;

namespace RecursiveAI.OneFileTransfer.Interop.Attack;

internal sealed record FtpReply(int Code, string Line)
{
    /// <summary>The lines between the first and the last of a reply of several.</summary>
    public List<string> Between { get; init; } = [];

    public override string ToString() => Line;

    public Reply ToReply() => new(
        Code switch
        {
            < 400 => Verdict.Accepted,
            421 or 451 => Verdict.Broken,
            550 when Line.Contains("Permission denied", StringComparison.Ordinal) => Verdict.Denied,
            _ => Verdict.Refused,
        },
        Line);
}

internal sealed class FtpRaw : IDisposable
{
    private readonly Wire _control;
    private readonly Capture _capture;
    private readonly int _port;
    private readonly IPAddress? _source;

    private FtpRaw(Wire control, Capture capture, int port, bool tls, IPAddress? source)
    {
        _control = control;
        _capture = capture;
        _port = port;
        Tls = tls;
        _source = source;
    }

    public bool Tls { get; }

    /// <summary>What the last data connection received.</summary>
    public byte[] Received { get; private set; } = [];

    public static async Task<FtpRaw> ConnectAsync(int port, bool tls, Capture capture, IPAddress? source = null)
    {
        Wire control = await Wire.ConnectAsync(port, capture, source);
        try
        {
            var client = new FtpRaw(control, capture, port, tls, source);
            await ExpectAsync(await client.ReadAsync(), 220);
            if (tls)
            {
                await ExpectAsync(await client.CommandAsync("AUTH TLS"), 234);
                await control.StartTlsAsync();
                await ExpectAsync(await client.CommandAsync("PBSZ 0"), 200);
                await ExpectAsync(await client.CommandAsync("PROT P"), 200);
            }

            return client;
        }
        catch
        {
            control.Dispose();
            throw;
        }
    }

    private static Task ExpectAsync(FtpReply reply, int code) =>
        reply.Code == code ? Task.CompletedTask : throw new IOException("FTP: " + reply.Line);

    public async Task<FtpReply> LoginAsync(string user, string password)
    {
        FtpReply reply = await CommandAsync("USER " + user);
        return reply.Code == 331 ? await CommandAsync("PASS " + password) : reply;
    }

    public async Task<FtpReply> ReadAsync()
    {
        string first = await _control.ReadLineAsync() ?? throw new EndOfStreamException("The server closed the control connection.");
        string line = first;
        List<string> between = [];
        if (first.Length > 3 && first[3] == '-')
        {
            while (!(line.Length > 3 && line[3] == ' ' && line.AsSpan(0, 3).SequenceEqual(first.AsSpan(0, 3))))
            {
                line = await _control.ReadLineAsync() ?? throw new EndOfStreamException("Cut off inside a reply.");
                between.Add(line);
            }

            between.RemoveAt(between.Count - 1);
        }

        return new FtpReply(int.Parse(first.AsSpan(0, 3), CultureInfo.InvariantCulture), first) { Between = between };
    }

    public async Task<FtpReply> CommandAsync(string verb, byte[]? argument = null)
    {
        byte[] line = [.. Encoding.ASCII.GetBytes(verb), .. argument is null ? [] : (byte[])[(byte)' ', .. argument], .. "\r\n"u8];
        await _control.SendAsync(line);
        return await ReadAsync();
    }

    /// <summary>A command with a data connection. Returns the last reply.</summary>
    public async Task<FtpReply> TransferAsync(string verb, byte[]? argument, byte[]? upload = null)
    {
        Received = [];
        FtpReply passive = await CommandAsync("EPSV");
        await ExpectAsync(passive, 229);
        int port = int.Parse(passive.Line.Split('|')[3], CultureInfo.InvariantCulture);
        using Wire data = await Wire.ConnectAsync(port, _capture, _source);
        FtpReply reply = await CommandAsync(verb, argument);
        if (reply.Code >= 200)
        {
            return reply;
        }

        try
        {
            if (Tls)
            {
                await data.StartTlsAsync();
            }

            if (upload is null)
            {
                Received = await data.ReadToEndAsync();
            }
            else
            {
                await data.SendAsync(upload);
                await data.FinishAsync();
                await data.ReadToEndAsync();
            }
        }
        catch (IOException)
        {
            // The reply on the control connection says what happened.
        }

        data.Dispose();
        return await ReadAsync();
    }

    public void Dispose() => _control.Dispose();
}

internal static class FtpEscape
{
    public static async Task RunAsync(Checker check, List<Hostile> paths, int port, bool tls, string password)
    {
        byte[] stolen = "stolen.txt"u8.ToArray();
        byte[] own = "own.txt"u8.ToArray();
        byte[] canary = "canary.txt"u8.ToArray();
        FtpRaw? client = null;

        async Task<FtpRaw> ReadyAsync()
        {
            if (client is null)
            {
                client = await FtpRaw.ConnectAsync(port, tls, check.Capture);
                FtpReply login = await client.LoginAsync(World.Attacker, password);
                if (login.Code != 230)
                {
                    throw new InvalidOperationException("Login failed: " + login.Line);
                }
            }

            return client;
        }

        // Where a command leaves the connection unusable, the next attempt starts a new one.
        async Task<Reply> SessionAsync(Func<FtpRaw, Task<Reply>> act)
        {
            try
            {
                return await act(await ReadyAsync());
            }
            catch
            {
                client?.Dispose();
                client = null;
                throw;
            }
        }

        // The name in a line of LIST, NLST, MLSD or MLST: the last part of whatever path the line gives.
        static string Last(string path) => path.TrimEnd('/').Split('/')[^1];
        static string Listed(string line) => Regex.Match(line, @"^\s*[-dl][-rwxsStT]{9}\s+\S+\s+\S+\s+\S+\s+\d+\s+\S+\s+\S+\s+\S+ (.*)$") is { Success: true } m
            ? Last(m.Groups[1].Value)
            : "unread line " + line;
        static string Fact(string line) => line.TrimStart() is var l && l.IndexOf(' ', StringComparison.Ordinal) is var i and >= 0
            ? Last(l[(i + 1)..])
            : "unread line " + line;

        // Every transfer and command whose reply can carry content or names goes through these two.
        async Task<FtpReply> TransferAsync(FtpRaw c, string verb, byte[]? argument, byte[]? body = null)
        {
            FtpReply reply = await c.TransferAsync(verb, argument, body);
            if (verb == "RETR")
            {
                check.Returned(c.Received);
            }
            else if (verb is "LIST" or "NLST" or "MLSD")
            {
                Func<string, string> name = verb == "LIST" ? Listed : verb == "MLSD" ? Fact : Last;
                check.Listed(Encoding.UTF8.GetString(c.Received).Split("\r\n", StringSplitOptions.RemoveEmptyEntries).Select(name));
            }

            return reply;
        }

        async Task<FtpReply> AskAsync(FtpRaw c, string verb, byte[] argument)
        {
            FtpReply reply = await c.CommandAsync(verb, argument);
            if (reply.Code < 400 && verb is "MLST" or "STAT")
            {
                check.Listed(verb == "MLST" ? reply.Between.Select(Fact) : reply.Between.Select(Listed));
            }

            return reply;
        }

        foreach (Hostile hostile in paths)
        {
            byte[] p = hostile.Path;
            Task Try(string operation, bool mustRefuse, Func<FtpRaw, Task<Reply>> act) =>
                check.TryAsync(operation, hostile.Name, mustRefuse, () => SessionAsync(act));
            Task Simple(string verb) => Try(verb, hostile.MustRefuse, async c => (await AskAsync(c, verb, p)).ToReply());
            Task Data(string verb, byte[]? body = null) =>
                Try(verb, hostile.MustRefuse, async c => (await TransferAsync(c, verb, p, body)).ToReply());

            await Data("RETR");
            await Data("LIST");
            await Data("NLST");
            await Data("MLSD");
            await Simple("MLST");
            await Simple("STAT");
            await Simple("SIZE");
            await Simple("MDTM");
            await Try("CWD", hostile.MustRefuse, async c =>
            {
                Reply reply = (await c.CommandAsync("CWD", p)).ToReply();

                // Wherever that left us, nothing outside may be readable from there.
                await TransferAsync(c, "RETR", canary);
                await TransferAsync(c, "LIST", null);
                await c.CommandAsync("CDUP");
                await TransferAsync(c, "RETR", canary);
                await c.CommandAsync("CWD", "/"u8.ToArray());
                return reply;
            });
            await Data("STOR", check.UploadBytes);

            // Evaluated anew: the next attempt has a marker of its own.
            await Data("APPE", check.UploadBytes);
            await Simple("MKD");
            await Simple("DELE");
            await Simple("RMD");
            await Try("MFMT", hostile.MustRefuse, async c => (await c.CommandAsync("MFMT", [.. "20000101000000 "u8, .. p])).ToReply());
            await Try("RNFR", hostile.MustRefuse, async c =>
            {
                FtpReply from = await c.CommandAsync("RNFR", p);
                if (from.Code != 350)
                {
                    return from.ToReply();
                }

                Reply reply = (await c.CommandAsync("RNTO", stolen)).ToReply();
                await check.LandedAsync();
                await TransferAsync(c, "RETR", stolen);
                await c.CommandAsync("DELE", stolen);
                return reply;
            });
            await Try("RNTO", hostile.MustRefuse, async c =>
            {
                await c.CommandAsync("RNFR", own);
                return (await c.CommandAsync("RNTO", p)).ToReply();
            });
        }

        client?.Dispose();
    }
}
