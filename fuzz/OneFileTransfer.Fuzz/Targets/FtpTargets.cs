using System.Globalization;
using System.Net;
using System.Net.Sockets;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Clients;
using RecursiveAI.OneFileTransfer.Ftp;
using RecursiveAI.OneFileTransfer.Ftp.Client;
using RecursiveAI.OneFileTransfer.Ftp.Server;

namespace OneFileTransfer.Fuzz;

internal static class FtpTargets
{
    public static IEnumerable<FuzzTarget> All =>
    [
        new("ftp-commands", Commands, CommandSeeds),
        new("ftp-server", Server, ServerSeeds),
        new("ftp-replies", Replies, ReplySeeds),
        new("ftp-client", Client, ClientSeeds),
    ];

    private static readonly string[] CommandLines =
        ["USER alice\r\nPASS x\r\nRETR a b\r\n", "\u00ff\u00f4\u00ff\u00f2ABOR\r\n", "noop\n\r\nSTOR \u00e9\r\0\r\n"];

    private static IEnumerable<byte[]> CommandSeeds() => CommandLines.Select(Encoding.Latin1.GetBytes);

    private static void Commands(byte[] data) => Fuzzing.Wait(Task.Run(async () =>
    {
        var reader = new CommandReader(new MemoryStream(data), 512);
        for (int i = 0; i <= data.Length; i++)
        {
            CommandLine line = await reader.ReadAsync(default);
            // The server closes the connection on a line that is too long.
            if (line.Status is CommandLineStatus.EndOfStream or CommandLineStatus.TooLong)
            {
                return;
            }

            Fuzzing.Require(line.Verb.Length + line.Argument.Length <= 512, "a command over the limit");
            if (line.Status == CommandLineStatus.Line)
            {
                Fuzzing.Require(!line.Argument.Contains('\n', StringComparison.Ordinal), "two commands in one");
            }
        }

        Fuzzing.Require(false, "the reader does not end");
    }));

    private static IEnumerable<byte[]> ServerSeeds() => ((string[])[
        "USER alice\nPASS " + Sandbox.Password + "\nSYST\nFEAT\nPWD\nTYPE I\nCWD d\nCDUP\nMKD n\nRMD n\nSIZE f\nMDTM f\nMFMT 20200101000000 f\nSTAT\nHELP\nQUIT",
        "USER alice\nPASS " + Sandbox.Password + "\nOPTS UTF8 ON\nOPTS MLST type;size;modify;\nEPSV\nMLSD\nMLST f\nEPSV\nLIST -a d\nPASV\nNLST\nEPSV\nRETR f\nREST 2\nEPSV\nRETR f",
        "USER alice\nPASS " + Sandbox.Password + "\nEPSV\nSTOR new.filepart\nRNFR new.filepart\nRNTO new\nEPSV\nAPPE new\nREST 3\nEPSV\nSTOR new\nEPSV\nSTOU\nALLO 100\nDELE new",
        "USER alice\nPASS " + Sandbox.Password + "\nPORT 10,0,0,1,4,1\nEPRT |1|127.0.0.1|1|\nEPRT |2|::1|50000|\nPORT 127,0,0,1,195,80\nRETR f\nABOR\nCWD ../../other\nRETR /../secret\nSIZE ..\\x\nNOOP",
        "AUTH TLS\nUSER anonymous\nPASS x\nPBSZ 0\nPROT P\nCCC\nUSER alice\nPASS wrong\nREIN\nLIST",
    ]).Select(Fuzzing.Bytes);

    // A control connection, one command a line, with the data connections the replies ask for.
    private static void Server(byte[] data)
    {
        var sandbox = new Sandbox();
        Fuzzing.Wait(Task.Run(async () =>
        {
            await using var server = FtpServer.Start(new FtpServerSettings
            {
                Host = sandbox.Host,
                EndPoint = new IPEndPoint(IPAddress.Loopback, 0),
                AllowPlaintextLogin = true,

                // PORT and EPRT are still read; a fuzzer must not have the server connect to whatever listens here.
                AllowActiveMode = false,
                DataConnectionTimeout = TimeSpan.FromSeconds(1),
            });
            await ConverseAsync(server.LocalEndPoint, Fuzzing.Split(data, "\n", 48));
        }));
        sandbox.Check();
    }

    private static async Task ConverseAsync(IPEndPoint server, List<byte[]> lines)
    {
        using TcpClient control = Loopback.Connect(server);
        NetworkStream stream = control.GetStream();
        var replies = new FtpReplyReader(stream, 1 << 16);
        TcpClient? data = null;
        using var limit = new CancellationTokenSource(Fuzzing.Patience);

        // Null once the server has closed the connection.
        async Task<FtpReply?> ReplyAsync()
        {
            try
            {
                return await replies.ReadAsync(limit.Token);
            }
            catch (Exception e) when (e is IOException or FileTransferException)
            {
                return null;
            }
            catch (OperationCanceledException)
            {
                throw new FindingException("a command got no reply");
            }
        }

        try
        {
            FtpReply? reply = await ReplyAsync();
            foreach (byte[] line in lines)
            {
                if (reply is null || reply.Code == 421)
                {
                    break;
                }

                await stream.WriteAsync((byte[])[.. line, (byte)'\r', (byte)'\n'], limit.Token);
                reply = await ReplyAsync();
                if (reply?.Code is 227 or 229)
                {
                    data?.Dispose();
                    string text = reply.Lines[^1];
                    int port = reply.Code == 227
                        ? FtpParsers.ParsePassive(text).Port
                        : FtpParsers.ParseExtendedPassive(text);
                    data = Loopback.Connect(new IPEndPoint(IPAddress.Loopback, port));
                }
                else if (reply is { Code: >= 100 and < 200 })
                {
                    if (data is not null)
                    {
                        await TransferAsync(data, line, limit.Token);
                        data = null;
                    }

                    reply = await ReplyAsync();
                }
            }

            control.Client.Shutdown(SocketShutdown.Send);
            while (await ReplyAsync() is not null)
            {
            }
        }
        catch (Exception e) when (e is IOException or SocketException)
        {
            // The server closed first.
        }
        finally
        {
            data?.Dispose();
        }
    }

    private static async Task TransferAsync(TcpClient data, byte[] command, CancellationToken cancellationToken)
    {
        using (data)
        {
            // Taken now: shutting down the sending side makes the client call itself disconnected.
            NetworkStream stream = data.GetStream();
            // As the server reads it: Telnet commands within the line do not count.
            string verb = CommandReader.Parse([.. command]).Verb;
            try
            {
                if (verb is "STOR" or "APPE" or "STOU")
                {
                    await stream.WriteAsync("uploaded bytes"u8.ToArray(), cancellationToken);
                    data.Client.Shutdown(SocketShutdown.Send);
                }

                var received = new MemoryStream();
                await stream.CopyToAsync(received, cancellationToken);

                // What the server lists, the client can read.
                if (verb == "MLSD")
                {
                    foreach (string line in Fuzzing.Text(received.ToArray()).Split("\r\n", StringSplitOptions.RemoveEmptyEntries))
                    {
                        Fuzzing.Require(FtpParsers.ParseFacts(line).Name.Length > 0, "a listing line without a name");
                    }
                }
            }
            catch (IOException)
            {
            }
        }
    }

    private static IEnumerable<byte[]> ReplySeeds() => ((string[])[
        "220 ready\r\n", "211-Features:\r\n MLSD\r\n211 End\r\n", "227 Entering Passive Mode (127,0,0,1,200,1).\r\n", "229 ok (|||50000|)\r\n",
        "213 20200101000000.123\r\n", "type=file;size=12;modify=20200101000000; a name\r\n", "-rw-r--r--    1 owner group       12 Jan 02  2020 a name\r\n",
        "drwxr-xr-x 2 0 0 4096 Mar  3 12:34 dir\r\n", "01-02-20  03:04PM       <DIR>          dir\r\n",
    ]).Select(Fuzzing.Bytes);

    private static void Replies(byte[] data)
    {
        Fuzzing.Wait(Task.Run(async () =>
        {
            var reader = new FtpReplyReader(new MemoryStream(data), 4096);
            for (int i = 0; i <= data.Length; i++)
            {
                if (!await Fuzzing.TypedAsync<Exception>(async () => await reader.ReadAsync(default).AsTask().ContinueWith(
                    static read => read.Exception?.InnerException is { } e and not (FileTransferException or IOException) ? throw new FindingException("reading a reply: " + e, e) : read.GetAwaiter().GetResult(),
                    TaskScheduler.Default)))
                {
                    return;
                }
            }

            Fuzzing.Require(false, "the reader does not end");
        }));

        var now = new DateTimeOffset(2030, 6, 1, 0, 0, 0, TimeSpan.Zero);
        foreach (string line in Fuzzing.Text(data).Split('\n', 32))
        {
            string text = line.TrimEnd('\r');
            Fuzzing.Typed(() => FtpParsers.ParsePassive(text));
            Fuzzing.Typed(() => Fuzzing.Require(FtpParsers.ParseExtendedPassive(text) is > 0 and <= 65535, "not a port"));
            Fuzzing.Typed(() => FtpParsers.ParseTime(text));
            Fuzzing.Typed(() => FtpParsers.ParseFacts(text));
            Fuzzing.Typed(() => FtpParsers.ParseList(text, now));
        }
    }

    // A server that says whatever it likes: the greeting, then the next part for each command. After a 150 the part that
    // follows goes over the data connection, unless the command sends a file, and the one after that ends the transfer.
    private static IEnumerable<byte[]> ClientSeeds()
    {
        const string Passive = "229 ok (|||{port}|)";
        string[] script =
        [
            "220 ready", "331 password", "230 in", "211-Features:\r\n MLST type*;size*;modify*;\r\n UTF8\r\n SIZE\r\n REST STREAM\r\n211 End", "200 utf8",
            "200 binary", "257 \"/\" is here",
            Passive, "150 here", "type=file;size=6;modify=20200101000000; f\r\ntype=dir;modify=20200101000000; d\r\n", "226 done",
            "250-entry\r\n type=file;size=6; f\r\n250 end",
            Passive, "150 here", "type=file;size=3; g\r\n", "226 done",
            "213 3", Passive, "150 here", "abc", "226 done",
            Passive, "150 send", "226 done", "213 3", "257 \"/n\" made", "550 none", "350 to", "250 renamed", "250 deleted", "221 bye",
        ];
        yield return Fuzzing.Bytes(string.Join("\n~\n", script));

        // A listing that names something outside the directory.
        yield return Fuzzing.Bytes(string.Join("\n~\n", [.. script[..7], Passive, "150 here", "type=file;size=1; ../x\r\ntype=file;size=1; a/b\r\n", "226 done"]));
        yield return Fuzzing.Bytes(string.Join("\n~\n", "220 ready", "230 in", "502 no", "200 ok", "257 \"/a\"\"b\"", "500 no", "227 ok (10,0,0,1,4,1)", "150 here", "-rw-r--r-- 1 o g 3 Jan 1 2020 g\r\n", "226 done"));
    }

    private static void Client(byte[] data)
    {
        var sandbox = new Sandbox();
        List<byte[]> parts = Fuzzing.Split(data, "\n~\n", 64);
        Fuzzing.Wait(Task.Run(async () =>
        {
            using var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            var port = (IPEndPoint)listener.LocalEndpoint;
            using var over = new CancellationTokenSource();
            Task serving = ServeAsync(listener, parts, over.Token);
            var settings = new FtpClientSettings
            {
                Host = "127.0.0.1",
                Port = port.Port,
                UserName = "alice",
                Password = Sandbox.Password,
                Security = FtpSecurity.UnencryptedPlaintext,
                MaxReplyBytes = 4096,
                MaxListingEntries = 100,
                MaxListingBytes = 64 * 1024,
                MaxFileBytes = Sandbox.MaxFileBytes,
                MaxDirectoryDepth = 3,
                MaxConnections = 1,
                ReplyTimeout = TimeSpan.FromMilliseconds(500),
                DataTimeout = TimeSpan.FromMilliseconds(500),
            };
            FtpClient? client = null;
            if (await Fuzzing.TypedAsync(async () => client = await FtpClient.ConnectAsync(settings)))
            {
                await using (client!)
                {
                    await Fuzzing.TypedAsync(() => client!.ListAsync(""));
                    await Fuzzing.TypedAsync(() => client!.GetEntryAsync("f"));
                    await Fuzzing.TypedAsync(() => client!.DownloadDirectoryAsync("d", Storage.Custom(sandbox.Store, "home/u"), "copy"));
                    await Fuzzing.TypedAsync(() => client!.UploadAsync(TransferSource.FromStream(new MemoryStream([1, 2, 3])), "up"));
                    await Fuzzing.TypedAsync(() => client!.CreateDirectoryAsync("n"));
                    await Fuzzing.TypedAsync(() => client!.RenameAsync("up", "n/up"));
                    await Fuzzing.TypedAsync(() => client!.DeleteFileAsync("n/up"));
                }
            }

            await over.CancelAsync();
            await serving;
        }));
        sandbox.Check();
    }

    private static async Task ServeAsync(TcpListener listener, List<byte[]> parts, CancellationToken over)
    {
        using var passive = new TcpListener(IPAddress.Loopback, 0);
        passive.Start();
        int port = ((IPEndPoint)passive.LocalEndpoint).Port;
        int next = 0;
        try
        {
            using TcpClient control = await listener.AcceptTcpClientAsync(over);
            control.LingerState = new LingerOption(true, 0);
            NetworkStream stream = control.GetStream();
            using var commands = new StreamReader(stream, Encoding.UTF8);

            async Task<bool> SayAsync()
            {
                if (next >= parts.Count)
                {
                    return false;
                }

                string part = Encoding.Latin1.GetString(parts[next++]).Replace("{port}", port.ToString(CultureInfo.InvariantCulture), StringComparison.Ordinal);
                await stream.WriteAsync(Encoding.Latin1.GetBytes(part + "\r\n"), over);
                return true;
            }

            string command = "";
            while (await SayAsync())
            {
                // What was just said, to see whether a transfer follows.
                if (parts[next - 1].AsSpan().StartsWith("150"u8))
                {
                    // None comes when the client refused what led here.
                    using var waiting = CancellationTokenSource.CreateLinkedTokenSource(over);
                    waiting.CancelAfter(TimeSpan.FromMilliseconds(200));
                    TcpClient data;
                    try
                    {
                        data = await passive.AcceptTcpClientAsync(waiting.Token);
                    }
                    catch (OperationCanceledException)
                    {
                        return;
                    }

                    if (command.StartsWith("STOR", StringComparison.Ordinal) || command.StartsWith("APPE", StringComparison.Ordinal))
                    {
                        await data.GetStream().CopyToAsync(Stream.Null, over);
                    }
                    else if (next < parts.Count)
                    {
                        await data.GetStream().WriteAsync(parts[next++], over);
                    }

                    data.Dispose();
                    await SayAsync();
                }

                if (await commands.ReadLineAsync(over) is not { } line)
                {
                    return;
                }

                command = line;
            }
        }
        catch (Exception e) when (e is IOException or SocketException or OperationCanceledException)
        {
        }
        finally
        {
            // A client that connects again is refused at once, not left waiting for a greeting.
            listener.Stop();
        }
    }
}
