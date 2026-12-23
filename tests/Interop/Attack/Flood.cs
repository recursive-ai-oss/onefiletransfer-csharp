// A flood against one server, which runs in a process of its own so that its memory, sockets and threads can be measured.
// The flood comes from 127.0.0.1; a user who has done nothing wrong works from 127.0.0.2 the whole time.

using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using RecursiveAI.OneFileTransfer.As2;
using RecursiveAI.OneFileTransfer.Auditing;
using RecursiveAI.OneFileTransfer.Limits;
using RecursiveAI.OneFileTransfer.Sessions;
#if SFTP_SSH
using RecursiveAI.OneSsh.Client;
#endif

namespace RecursiveAI.OneFileTransfer.Interop.Attack;

/// <summary>What the flood is run with; the server is given the limits, and the checks hold it to them.</summary>
internal sealed record FloodPlan(int Connections, int Seconds, int TimeoutSeconds, int PerAddress, int Sessions, int MaxGrowthMegabytes, string? Break)
{
    public TransferLimits Limits => new()
    {
        MaxConnectionsPerAddress = PerAddress,
        MaxSessionsPerUser = Sessions,
        LoginTimeout = TimeSpan.FromSeconds(TimeoutSeconds),
        RequestHeaderTimeout = TimeSpan.FromSeconds(TimeoutSeconds),
    };
}

internal static class Flood
{
    private static readonly IPAddress Attacker = IPAddress.Parse("127.0.0.1");
    private static readonly IPAddress Bystander = IPAddress.Parse("127.0.0.2");
    private static readonly IPAddress Holder = IPAddress.Parse("127.0.0.3");

    private static FloodPlan Plan(Options o)
    {
        int connections = o.Number("--connections", 200);
        return new FloodPlan(
            connections,
            o.Number("--seconds", 30),
            o.Number("--timeout", 20),
            o.Number("--per-address", Math.Min(64, connections * 2 / 5)),
            o.Number("--sessions", 8),
            o.Number("--max-growth-mb", 400),
            o.Get("--break"));
    }

    // ---- The server's process ----

    public static async Task<int> ServeAsync(Options options)
    {
        FloodPlan plan = Plan(options);
        string protocol = options.Get("--protocol")!;
        TransferLimits limits = plan.Limits;

        // Deliberate breakage: the server is given looser limits than the checks expect, so the run has to fail.
        if (plan.Break == "limit")
        {
            limits = limits with { MaxConnectionsPerAddress = limits.MaxConnectionsPerAddress * 2 };
        }
        else if (plan.Break == "backoff")
        {
            limits = limits with { MaxLoginFailuresPerAddress = 1_000_000, MaxLoginFailuresPerUser = 1_000_000 };
        }

        int failedLogins = 0, backedOff = 0, turnedAway = 0, faults = 0;
        var storage = Storage.Memory();
        var host = new TransferHost(new TransferHostSettings
        {
            Authenticator = Accounts.Provider(storage, World.Attacker, "u10"),
            Limits = limits,
            Audit = e =>
            {
                if (e is { Action: AuditAction.Login, Outcome: AuditOutcome.Denied })
                {
                    Interlocked.Increment(ref e.Detail == "backing off" ? ref backedOff : ref failedLogins);
                }
                else if (e is { Action: AuditAction.Connect, Outcome: AuditOutcome.Denied })
                {
                    Interlocked.Increment(ref turnedAway);
                }
            },
        });
        await using RunningServer server = RunningServer.Start(protocol, host, options.Work, e =>
        {
            Interlocked.Increment(ref faults);
            Console.Error.WriteLine($"server error: {e.GetType().Name}: {e.Message}");
        });
        Console.WriteLine($"READY {server.Port} {server.HostKeyBlob}");
        while (await Console.In.ReadLineAsync() is { } command && command != "quit")
        {
            GC.Collect();
            GC.WaitForPendingFinalizers();
            long heap = GC.GetTotalMemory(forceFullCollection: true);
            Dictionary<string, string> status = File.Exists("/proc/self/status")
                ? File.ReadAllLines("/proc/self/status").Select(l => l.Split(':', 2)).ToDictionary(p => p[0], p => p[1].Trim())
                : [];
            string[] descriptors = Directory.Exists("/proc/self/fd") ? Directory.GetFileSystemEntries("/proc/self/fd") : [];
            int sockets = descriptors.Count(d => new FileInfo(d).LinkTarget?.StartsWith("socket:", StringComparison.Ordinal) == true);
            long Kilobytes(string name) => status.TryGetValue(name, out string? value) ? long.Parse(value.Split(' ')[0], CultureInfo.InvariantCulture) : 0;
            Console.WriteLine(
                $"STATS heap={heap >> 10} rss={Kilobytes("VmRSS")} peak={Kilobytes("VmHWM")} fds={descriptors.Length} sockets={sockets} "
                + $"threads={Kilobytes("Threads")} failed={failedLogins} backedoff={backedOff} turnedaway={turnedAway} faults={faults}");
        }

        return 0;
    }

    private sealed class Server : IAsyncDisposable
    {
        private readonly Process _process;

        private Server(Process process, int port, string hostKey)
        {
            _process = process;
            Port = port;
            HostKey = hostKey;
        }

        public int Port { get; }

        public string HostKey { get; }

        public static async Task<Server> StartAsync(string protocol, string work, string[] args)
        {
            var start = new ProcessStartInfo(Environment.ProcessPath!) { RedirectStandardInput = true, RedirectStandardOutput = true };

            // Run as "dotnet the.dll", the program has to be named again.
            if (Path.GetFileNameWithoutExtension(Environment.ProcessPath!) == "dotnet")
            {
                start.ArgumentList.Add(typeof(Flood).Assembly.Location);
            }

            foreach (string argument in (string[])["serve", "--protocol", protocol, .. args, "--work", work])
            {
                start.ArgumentList.Add(argument);
            }

            Process process = Process.Start(start)!;
            string[] ready = (await process.StandardOutput.ReadLineAsync().WaitAsync(Wire.Patience))?.Split(' ')
                ?? throw new IOException("The server process did not start.");
            return new Server(process, int.Parse(ready[1], CultureInfo.InvariantCulture), ready[2]);
        }

        public async Task<Dictionary<string, long>> StatsAsync()
        {
            await _process.StandardInput.WriteLineAsync("stats");
            await _process.StandardInput.FlushAsync();
            string line = await _process.StandardOutput.ReadLineAsync().WaitAsync(Wire.Patience)
                ?? throw new IOException("The server process is gone.");
            return line.Split(' ').Skip(1).Select(p => p.Split('=')).ToDictionary(p => p[0], p => long.Parse(p[1], CultureInfo.InvariantCulture));
        }

        /// <summary>How long stopping took, and the exit code.</summary>
        public async Task<(TimeSpan, int)> StopAsync()
        {
            var clock = Stopwatch.StartNew();
            await _process.StandardInput.WriteLineAsync("quit");
            await _process.StandardInput.FlushAsync();
            await _process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(60));
            return (clock.Elapsed, _process.ExitCode);
        }

        public async ValueTask DisposeAsync()
        {
            if (!_process.HasExited)
            {
                _process.Kill();
                await _process.WaitForExitAsync();
            }

            _process.Dispose();
        }
    }

    // ---- The clients ----

    public static async Task<int> RunAsync(Options options)
    {
        FloodPlan plan = Plan(options);
        if (plan.Break is not (null or "limit" or "backoff"))
        {
            throw new ArgumentException("--break takes limit or backoff.");
        }

        ThreadPool.SetMinThreads(64, 64);
        int failures = 0;
        List<string> summary = [];
        foreach (string protocol in options.List("--protocols", RunningServer.Protocols))
        {
            string work = Path.Combine(options.Work, "flood-" + protocol + "-" + Guid.NewGuid().ToString("N"));
            string[] args =
            [
                "--connections", Text(plan.Connections), "--seconds", Text(plan.Seconds), "--timeout", Text(plan.TimeoutSeconds),
                "--per-address", Text(plan.PerAddress), "--sessions", Text(plan.Sessions), .. plan.Break is null ? [] : (string[])["--break", plan.Break],
            ];
            await using Server server = await Server.StartAsync(protocol, work, args);
            var run = new FloodRun(protocol, plan, Peer.Create(protocol, server.Port, server.HostKey, work), server.Port);
            try
            {
                await run.RunAsync(server.StatsAsync);
                (TimeSpan stopping, int exit) = await server.StopAsync();
                run.Check("stop", exit == 0 && stopping < TimeSpan.FromSeconds(15), $"exit {exit} after {stopping.TotalSeconds:F1} s");
            }
            catch (Exception e)
            {
                run.Check("run", false, $"{e.GetType().Name}: {e.Message}");
            }

            failures += run.Failures;
            summary.Add($"{protocol,-7} failed {run.Failures}  {run.Numbers}");
        }

        Console.WriteLine("== summary");
        summary.ForEach(Console.WriteLine);
        Console.WriteLine(failures == 0 ? "PASS: limits and back-off held." : $"FAIL: {failures} checks failed.");
        return failures == 0 ? 0 : 1;

        static string Text(int value) => value.ToString(CultureInfo.InvariantCulture);
    }

    private sealed class FloodRun(string protocol, FloodPlan plan, Peer peer, int port)
    {
        public int Failures { get; private set; }

        public string Numbers { get; private set; } = "";

        public void Check(string name, bool holds, string seen)
        {
            if (!holds)
            {
                Failures++;
            }

            Console.WriteLine($"{(holds ? "ok  " : "FAIL")} {protocol} memory {name} -> {Hostile.Show(seen)}");
        }

        public async Task RunAsync(Func<Task<Dictionary<string, long>>> stats)
        {
            await peer.ServedAsync(Bystander);
            await Task.Delay(1000);
            Dictionary<string, long> before = await stats();

            using var stop = new CancellationTokenSource();
            var served = new ConcurrentQueue<double>();
            var refused = new ConcurrentQueue<string>();
            Task legitimate = Task.Run(async () =>
            {
                while (!stop.IsCancellationRequested)
                {
                    var clock = Stopwatch.StartNew();
                    try
                    {
                        await peer.ServedAsync(Bystander).WaitAsync(Wire.Patience);
                        served.Enqueue(clock.Elapsed.TotalMilliseconds);
                    }
                    catch (Exception e)
                    {
                        refused.Enqueue($"{e.GetType().Name}: {e.Message}");
                    }

                    await Task.Delay(250);
                }
            });

            await ConnectionLimitAsync("connection-limit", slow: true);
            Dictionary<string, long> middle = await LoginFloodAsync(stats);
            await SessionLimitAsync();

            await stop.CancelAsync();
            await legitimate;
            double[] times = [.. served.Order()];
            Check(
                "legitimate-user",
                refused.IsEmpty && times.Length > 0,
                $"served {times.Length}, failed {refused.Count}, median {(times.Length > 0 ? times[times.Length / 2] : 0):F0} ms, "
                + $"slowest {(times.Length > 0 ? times[^1] : 0):F0} ms {refused.FirstOrDefault()}");

            Dictionary<string, long> after = await SettledAsync(stats, before["sockets"]);
            long growth = (middle["peak"] - before["rss"]) / 1024;
            Check("memory-bound", growth <= plan.MaxGrowthMegabytes, $"resident {before["rss"] / 1024} MiB before, peak {middle["peak"] / 1024} MiB (+{growth})");
            Check(
                "memory-returns",
                after["heap"] - before["heap"] <= 32 * 1024,
                $"managed heap {before["heap"]} KiB before, {after["heap"]} KiB after; resident {after["rss"] / 1024} MiB after");
            Check("sockets-returned", after["sockets"] <= before["sockets"] + 2, $"{before["sockets"]} before, {after["sockets"]} after; descriptors {before["fds"]} and {after["fds"]}");

            // Were a connection still counted against the address, fewer than the limit would be let in now.
            await ConnectionLimitAsync("connections-recounted", slow: false);
            Dictionary<string, long> last = await SettledAsync(stats, before["sockets"]);
            Check("sockets-returned-again", last["sockets"] <= before["sockets"] + 2, $"{last["sockets"]}");
            Check("server-errors", last["faults"] == 0, $"{last["faults"]}");
            Numbers = $"failed-logins {last["failed"]} backed-off {last["backedoff"]} turned-away {last["turnedaway"]} "
                + $"rss {before["rss"] / 1024}/{middle["peak"] / 1024}/{after["rss"] / 1024} MiB heap {before["heap"]}/{after["heap"]} KiB "
                + $"sockets {before["sockets"]}/{after["sockets"]} threads {before["threads"]}/{last["threads"]} legitimate {times.Length}";
        }

        private static async Task<Dictionary<string, long>> SettledAsync(Func<Task<Dictionary<string, long>>> stats, long sockets)
        {
            Dictionary<string, long> now = await stats();
            for (int i = 0; i < 20 && now["sockets"] > sockets + 2; i++)
            {
                await Task.Delay(500);
                now = await stats();
            }

            return now;
        }

        // Silent and trickling connections up to the limit, then more. With "slow", waits for the server to drop them all.
        private async Task ConnectionLimitAsync(string name, bool slow)
        {
            int extra = Math.Max(5, plan.Connections - plan.PerAddress);
            var clock = Stopwatch.StartNew();
            var held = new List<Idle>();
            try
            {
                for (int i = 0; i < plan.PerAddress; i++)
                {
                    held.Add(await Idle.OpenAsync(port, Attacker, slow && i % 2 == 1 ? peer.SlowStart : null));
                }

                await Task.Delay(1500);
                int open = held.Count(c => !c.Closed.IsCompleted);
                Check(name, open == plan.PerAddress, $"{open} of {plan.PerAddress} connections let in");

                Idle[] more = await Task.WhenAll(Enumerable.Range(0, extra).Select(_ => Idle.OpenAsync(port, Attacker, null)));
                held.AddRange(more);
                await Task.WhenAny(Task.WhenAll(more.Select(c => c.Closed)), Task.Delay(3000));
                int turned = more.Count(c => c.Closed.IsCompleted);
                Check(name + "-excess", turned == extra, $"{turned} of {extra} further connections refused");

                if (slow)
                {
                    TimeSpan patience = TimeSpan.FromSeconds(plan.TimeoutSeconds + 10) - clock.Elapsed;
                    Task all = Task.WhenAll(held.Select(c => c.Closed));
                    await Task.WhenAny(all, Task.Delay(patience > TimeSpan.Zero ? patience : TimeSpan.Zero));
                    int left = held.Count(c => !c.Closed.IsCompleted);
                    Check(
                        "slow-and-silent-dropped",
                        left == 0,
                        $"{held.Count - left} closed by the server, {left} still open after {clock.Elapsed.TotalSeconds:F0} s (time to log in {plan.TimeoutSeconds} s)");
                }
            }
            finally
            {
                held.ForEach(c => c.Dispose());
                await Task.Delay(500);
            }
        }

        private async Task<Dictionary<string, long>> LoginFloodAsync(Func<Task<Dictionary<string, long>>> stats)
        {
            Dictionary<string, long> before = await stats();
            var clock = Stopwatch.StartNew();
            var until = TimeSpan.FromSeconds(plan.Seconds);
            int tried = 0, answered = 0, dropped = 0, let = 0;
            await Task.WhenAll(Enumerable.Range(0, plan.Connections).Select(worker => Task.Run(async () =>
            {
                while (clock.Elapsed < until)
                {
                    int n = Interlocked.Increment(ref tried);
                    try
                    {
                        if (await peer.BadLoginAsync(Attacker, n).WaitAsync(Wire.Patience))
                        {
                            Interlocked.Increment(ref let);
                        }
                        else
                        {
                            Interlocked.Increment(ref answered);
                        }
                    }
                    catch
                    {
                        // Turned away before an answer: the connection limit.
                        Interlocked.Increment(ref dropped);
                        await Task.Delay(100);
                    }
                }
            })));
            Dictionary<string, long> after = await stats();
            long checkedLogins = after["failed"] - before["failed"];
            long waited = after["backedoff"] - before["backedoff"];

            // The logins that may be in progress at once before the first failure, then one each time a wait that doubles runs out.
            var limits = new TransferLimits();
            int bound = limits.MaxConcurrentLoginsPerAddress + (int)Math.Log2((plan.Seconds / limits.LoginBackoff.TotalSeconds) + 1) + 1;
            Check("flood-let-nobody-in", let == 0, $"{tried} attempts, {answered} refused by reply, {dropped} dropped, {let} let in");
            Check("back-off-starts", waited > 0, $"{waited} refused without a look while backing off");
            Check("back-off-holds", checkedLogins <= bound, $"{checkedLogins} credentials checked in {plan.Seconds} s, at most {bound} expected");

            // A wait may be just running out. Two more bad attempts leave a fresh one running, unless back-off is broken.
            for (int i = 1; i <= 2; i++)
            {
                try
                {
                    await peer.BadLoginAsync(Attacker, i);
                }
                catch (Exception e) when (e is not OutOfMemoryException)
                {
                }
            }

            bool correct = false;
            try
            {
                correct = await peer.LoginAsync(Attacker);
            }
            catch (Exception e) when (e is not OutOfMemoryException)
            {
            }

            Check("right-password-from-flooding-address", !correct, correct ? "let in" : "refused while backing off");
            return after;
        }

        private async Task SessionLimitAsync()
        {
            if (!peer.HoldsSessions)
            {
                Console.WriteLine($"ok   {protocol} memory session-limit -> not applicable: a session lasts one message");
                return;
            }

            var held = new List<IDisposable>();
            try
            {
                for (int i = 0; i < plan.Sessions; i++)
                {
                    if (await peer.HoldSessionAsync(Holder) is { } session)
                    {
                        held.Add(session);
                    }
                }

                Check("sessions-up-to-limit", held.Count == plan.Sessions, $"{held.Count} of {plan.Sessions} held");
                using IDisposable? over = await peer.HoldSessionAsync(Holder);
                Check("session-limit", over is null, over is null ? "one more refused" : "one more let in");
            }
            finally
            {
                held.ForEach(s => s.Dispose());
            }

            await Task.Delay(1500);
            using IDisposable? again = await peer.HoldSessionAsync(Holder);
            Check("sessions-released", again is not null, again is null ? "still refused" : "a new one let in");
        }
    }

    /// <summary>A connection that never gets as far as logging in: silent, or sending a byte a second.</summary>
    private sealed class Idle : IDisposable
    {
        private readonly Socket _socket;

        private Idle(Socket socket, byte[]? trickle)
        {
            _socket = socket;
            Closed = WatchAsync();
            if (trickle is not null)
            {
                _ = TrickleAsync(trickle);
            }
        }

        /// <summary>Ends when the server closes the connection.</summary>
        public Task Closed { get; }

        public static async Task<Idle> OpenAsync(int port, IPAddress source, byte[]? trickle) => new(await Wire.DialAsync(port, source), trickle);

        private async Task WatchAsync()
        {
            byte[] buffer = new byte[1024];
            try
            {
                while (await _socket.ReceiveAsync(buffer) > 0)
                {
                }
            }
            catch (Exception e) when (e is SocketException or ObjectDisposedException)
            {
            }
        }

        private async Task TrickleAsync(byte[] bytes)
        {
            try
            {
                for (int i = 0; !Closed.IsCompleted; i++)
                {
                    await _socket.SendAsync(bytes.AsMemory(i % bytes.Length, 1));
                    await Task.Delay(1000);
                }
            }
            catch (Exception e) when (e is SocketException or ObjectDisposedException)
            {
            }
        }

        public void Dispose() => _socket.Dispose();
    }

    /// <summary>One protocol's way of logging in badly, logging in well, working and holding a session.</summary>
    private abstract class Peer
    {
        public static Peer Create(string protocol, int port, string hostKey, string work) => protocol switch
        {
            "ftp" or "ftps" => new FtpPeer(port, protocol == "ftps"),
#if SFTP_SSH
            "sftp" => new SftpPeer(port, hostKey),
#endif
            "webdav" => new WebDavPeer(port),
            "s3" => new S3Peer(port),
            "as2" => new As2Peer(port, work),
            _ => throw new ArgumentException("This build cannot attack " + protocol),
        };

        public virtual bool HoldsSessions => true;

        /// <summary>Bytes that start a conversation and never finish it.</summary>
        public abstract byte[] SlowStart { get; }

        /// <summary>One attempt with a wrong credential; true if it got in. Throws if the server gave no answer.</summary>
        public abstract Task<bool> BadLoginAsync(IPAddress source, int n);

        public abstract Task<bool> LoginAsync(IPAddress source);

        /// <summary>A whole piece of work by a user in good standing; throws if any step fails.</summary>
        public abstract Task ServedAsync(IPAddress source);

        public abstract Task<IDisposable?> HoldSessionAsync(IPAddress source);

        // Mostly names that do not exist; now and then the real user's, with a wrong password.
        protected static string Name(int n) => n % 10 == 0 ? World.Attacker : "nobody-" + n.ToString(CultureInfo.InvariantCulture);

        protected static void Expect(bool holds, string what)
        {
            if (!holds)
            {
                throw new IOException(what);
            }
        }
    }

    private sealed class FtpPeer(int port, bool tls) : Peer
    {
        public override byte[] SlowStart => tls ? [0x16, 0x03, 0x01, 0x02, 0x00, 0x01, 0x00, 0x01, 0xfc, 0x03, 0x03] : "USER slowly"u8.ToArray();

        // The one that holds sessions is another user, so the worker's own sessions do not count against the limit.
        private async Task<(FtpRaw, FtpReply)> OpenAsync(IPAddress source, string user, string password)
        {
            FtpRaw client = await FtpRaw.ConnectAsync(port, tls, new Capture(), source);
            try
            {
                return (client, await client.LoginAsync(user, password));
            }
            catch
            {
                client.Dispose();
                throw;
            }
        }

        public override async Task<bool> BadLoginAsync(IPAddress source, int n)
        {
            (FtpRaw client, FtpReply reply) = await OpenAsync(source, Name(n), "wrong");
            client.Dispose();
            return reply.Code == 230;
        }

        public override async Task<bool> LoginAsync(IPAddress source)
        {
            (FtpRaw client, FtpReply reply) = await OpenAsync(source, World.Attacker, Accounts.Password);
            client.Dispose();
            return reply.Code == 230;
        }

        public override async Task ServedAsync(IPAddress source)
        {
            (FtpRaw client, FtpReply reply) = await OpenAsync(source, World.Attacker, Accounts.Password);
            using (client)
            {
                Expect(reply.Code == 230, reply.Line);
                byte[] name = "served.txt"u8.ToArray();
                FtpReply stored = await client.TransferAsync("STOR", name, "served"u8.ToArray());
                Expect(stored.Code == 226, stored.Line);
                FtpReply read = await client.TransferAsync("RETR", name);
                Expect(read.Code == 226, read.Line);
                FtpReply deleted = await client.CommandAsync("DELE", name);
                Expect(deleted.Code == 250, deleted.Line);
                await client.CommandAsync("QUIT");
            }
        }

        public override async Task<IDisposable?> HoldSessionAsync(IPAddress source)
        {
            (FtpRaw client, FtpReply reply) = await OpenAsync(source, "u10", Accounts.Password);
            if (reply.Code == 230)
            {
                return client;
            }

            client.Dispose();
            return null;
        }
    }

#if SFTP_SSH
    private sealed class SftpPeer(int port, string fingerprint) : Peer
    {
        private readonly ISshHostKeyVerifier _hostKey = SshHostKeyVerifiers.Fingerprint(fingerprint);

        public override byte[] SlowStart => "SSH-2.0-slow"u8.ToArray();

        public override async Task<bool> BadLoginAsync(IPAddress source, int n)
        {
            try
            {
                await using var connection = await SftpRaw.DialAsync(port, Name(n), "wrong", _hostKey, source);
                return true;
            }
            catch (RecursiveAI.OneSsh.SshAuthenticationException)
            {
                return false;
            }
        }

        public override async Task<bool> LoginAsync(IPAddress source)
        {
            try
            {
                await using var connection = await SftpRaw.DialAsync(port, World.Attacker, Accounts.Password, _hostKey, source);
                return true;
            }
            catch (RecursiveAI.OneSsh.SshAuthenticationException)
            {
                return false;
            }
        }

        public override async Task ServedAsync(IPAddress source)
        {
            var connection = await SftpRaw.DialAsync(port, World.Attacker, Accounts.Password, _hostKey, source);
            await using SftpRaw client = await SftpRaw.StartAsync(connection, new Capture());
            byte[] name = "served.txt"u8.ToArray();
            Reply written = await client.WriteFileAsync(name);
            Expect(written.Verdict == Verdict.Accepted, written.Text);
            Reply read = await client.ReadFileAsync(name);
            Expect(read.Verdict == Verdict.Accepted, read.Text);
            SftpAnswer removed = await client.RequestAsync(SftpRaw.Remove, new Packet().String(name));
            Expect(removed.Reply.Verdict == Verdict.Accepted, removed.Reply.Text);
        }

        public override async Task<IDisposable?> HoldSessionAsync(IPAddress source)
        {
            try
            {
                var connection = await SftpRaw.DialAsync(port, "u10", Accounts.Password, _hostKey, source);
                try
                {
                    return new Held(await SftpRaw.StartAsync(connection, new Capture()));
                }
                catch
                {
                    await connection.DisposeAsync();
                    throw;
                }
            }
            catch (Exception e) when (e is RecursiveAI.OneSsh.SshException or IOException)
            {
                return null;
            }
        }

        private sealed class Held(SftpRaw client) : IDisposable
        {
            public void Dispose() => client.DisposeAsync().AsTask().GetAwaiter().GetResult();
        }
    }
#endif

    // A request whose body does not arrive keeps its session for as long as the body is waited for.
    private static async Task<IDisposable?> HoldPutAsync(Wire wire, string head)
    {
        await wire.SendAsync(Encoding.Latin1.GetBytes(head + "Content-Length: 100000\r\n\r\npart"));
        Task<string?> answer = wire.ReadLineAsync();
        if (await Task.WhenAny(answer, Task.Delay(2000)) != answer)
        {
            // Left reading; disposing the connection ends it.
            _ = answer.ContinueWith(t => t.Exception, TaskScheduler.Default);
            return wire;
        }

        wire.Dispose();
        return null;
    }

    private sealed class WebDavPeer(int port) : Peer
    {
        private int _held;

        public override byte[] SlowStart => [0x16, 0x03, 0x01, 0x02, 0x00, 0x01, 0x00, 0x01, 0xfc, 0x03, 0x03];

        private string Head(string method, string target, string user, string password) =>
            $"{method} {target} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Basic "
            + Convert.ToBase64String(Encoding.UTF8.GetBytes(user + ":" + password)) + "\r\n";

        private async Task<HttpAnswer> SendAsync(IPAddress source, string method, string target, string user, string password, string body = "")
        {
            byte[] request = Encoding.Latin1.GetBytes(Head(method, target, user, password) + $"Content-Length: {body.Length}\r\nConnection: close\r\n\r\n{body}");
            return await Http.SendAsync(port, tls: true, request, new Capture(), source);
        }

        public override async Task<bool> BadLoginAsync(IPAddress source, int n) =>
            (await SendAsync(source, "GET", "/x", Name(n), "wrong")).Status is not (401 or 429 or 503);

        public override async Task<bool> LoginAsync(IPAddress source) =>
            (await SendAsync(source, "PROPFIND", "/", World.Attacker, Accounts.Password)).Status is not (401 or 429 or 503);

        public override async Task ServedAsync(IPAddress source)
        {
            foreach ((string method, int expected, string body) in new[] { ("PUT", 201, "served"), ("GET", 200, ""), ("DELETE", 204, "") })
            {
                HttpAnswer answer = await SendAsync(source, method, "/served.txt", World.Attacker, Accounts.Password, body);
                Expect(answer.Status == expected, $"{method} {answer.Status}");
            }
        }

        public override async Task<IDisposable?> HoldSessionAsync(IPAddress source)
        {
            Wire wire = await Wire.ConnectAsync(port, new Capture(), source);
            await wire.StartTlsAsync();
            return await HoldPutAsync(wire, Head("PUT", $"/held-{Interlocked.Increment(ref _held)}", "u10", Accounts.Password));
        }
    }

    private sealed class S3Peer(int port) : Peer
    {
        private int _held;

        public override byte[] SlowStart => "GET / HTTP/1.1\r\nHost: slow\r\nX-Slow: "u8.ToArray();

        private string Head(string method, string path, string keyId, string secret)
        {
            var scope = new CredentialScope(DateTimeOffset.UtcNow, "us-east-1");
            List<KeyValuePair<string, string>> fields =
            [
                new("host", "127.0.0.1:" + port.ToString(CultureInfo.InvariantCulture)),
                new("x-amz-content-sha256", CanonicalRequest.UnsignedPayload),
                new("x-amz-date", scope.AmzDate),
            ];
            var canonical = new CanonicalRequest(method, path, [], fields, CanonicalRequest.UnsignedPayload);
            string signature = AwsSignatureV4.AuthorizationHeader(new AwsCredentials(keyId, secret), scope, canonical);
            return $"{method} {path} HTTP/1.1\r\n{string.Concat(fields.Select(f => $"{f.Key}: {f.Value}\r\n"))}Authorization: {signature}\r\n";
        }

        private async Task<HttpAnswer> SendAsync(IPAddress source, string method, string path, string keyId, string secret, string body = "")
        {
            byte[] request = Encoding.Latin1.GetBytes(Head(method, path, keyId, secret) + $"Content-Length: {body.Length}\r\nConnection: close\r\n\r\n{body}");
            return await Http.SendAsync(port, tls: false, request, new Capture(), source);
        }

        // Unknown key ids, and for the real user's a wrong signature.
        public override async Task<bool> BadLoginAsync(IPAddress source, int n) =>
            (await SendAsync(source, "GET", "/", Accounts.KeyId(Name(n)), "wrong")).Status is < 400;

        public override async Task<bool> LoginAsync(IPAddress source) =>
            (await SendAsync(source, "GET", "/", Accounts.KeyId(World.Attacker), Accounts.Secret)).Status is < 400;

        public override async Task ServedAsync(IPAddress source)
        {
            string key = Accounts.KeyId(World.Attacker);
            HttpAnswer made = await SendAsync(source, "PUT", "/served", key, Accounts.Secret);
            Expect(made.Status is 200 or 409, $"PUT bucket {made.Status} {made.ErrorCode}");
            foreach ((string method, int expected, string body) in new[] { ("PUT", 200, "served"), ("GET", 200, ""), ("DELETE", 204, "") })
            {
                HttpAnswer answer = await SendAsync(source, method, "/served/file.txt", key, Accounts.Secret, body);
                Expect(answer.Status == expected, $"{method} {answer.Status} {answer.ErrorCode}");
            }
        }

        public override async Task<IDisposable?> HoldSessionAsync(IPAddress source)
        {
            await SendAsync(source, "PUT", "/held", Accounts.KeyId("u10"), Accounts.Secret);
            Wire wire = await Wire.ConnectAsync(port, new Capture(), source);
            string head = Head("PUT", $"/held/{Interlocked.Increment(ref _held)}", Accounts.KeyId("u10"), Accounts.Secret);
            return await HoldPutAsync(wire, head);
        }
    }

    // A forger signs with a key the server does not know, in a partner's name.
    private sealed class As2Peer : Peer, IDisposable
    {
        private readonly X509Certificate2 _partner;
        private readonly X509Certificate2 _forger;
        private readonly Uri _url;

        public As2Peer(int port, string work)
        {
            string pem = Path.Combine(work, "partner.pem");
            _partner = X509Certificate2.CreateFromPemFile(pem, pem);
            using var rsa = System.Security.Cryptography.RSA.Create(2048);
            _forger = new CertificateRequest(
                "CN=forger", rsa, System.Security.Cryptography.HashAlgorithmName.SHA256, System.Security.Cryptography.RSASignaturePadding.Pkcs1)
                .CreateSelfSigned(DateTimeOffset.UtcNow.AddHours(-1), DateTimeOffset.UtcNow.AddDays(1));
            _url = new Uri($"http://127.0.0.1:{port}/");
        }

        public override bool HoldsSessions => false;

        public override byte[] SlowStart => "POST / HTTP/1.1\r\nHost: slow\r\nX-Slow: "u8.ToArray();

        private async Task<As2SendResult> SendAsync(IPAddress source, X509Certificate2 key)
        {
            using var handler = new SocketsHttpHandler
            {
                UseProxy = false,
                ConnectCallback = async (_, _) => new NetworkStream(await Wire.DialAsync(_url.Port, source), ownsSocket: true),
            };
            using var client = new As2Client(new As2ClientSettings
            {
                Identity = new As2Identity { Name = As2Escape.Partner, Keys = [new As2KeyPair(key)] },
                Partner = new As2Partner { Name = As2Escape.Us, SigningCertificates = [_partner], Url = _url },
                HttpHandler = handler,
                MaxAttempts = 1,
                Timeout = Wire.Patience,
            });
            return await client.SendAsync(new MemoryStream("served"u8.ToArray()), "served.edi");
        }

        private async Task<bool> DeliveredAsync(IPAddress source, X509Certificate2 key) =>
            (await SendAsync(source, key)).Receipt?.IsDelivered == true;

        public override async Task<bool> BadLoginAsync(IPAddress source, int n)
        {
            try
            {
                return await DeliveredAsync(source, _forger);
            }
            catch (RecursiveAI.OneFileTransfer.FileTransferException e) when (e is not RemoteStorageException || e.ErrorCode is not null || e.ReplyCode is not null)
            {
                return false;
            }
        }

        public override Task<bool> LoginAsync(IPAddress source) => DeliveredAsync(source, _partner);

        public override async Task ServedAsync(IPAddress source) => Expect(await DeliveredAsync(source, _partner), "not delivered");

        public override Task<IDisposable?> HoldSessionAsync(IPAddress source) => Task.FromResult<IDisposable?>(null);

        public void Dispose()
        {
            _partner.Dispose();
            _forger.Dispose();
        }
    }
}
