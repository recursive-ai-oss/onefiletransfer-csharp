// Attacks on our own servers over loopback. See README.md.

using System.Globalization;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Interop.Attack;
using RecursiveAI.OneFileTransfer.Limits;
using RecursiveAI.OneFileTransfer.Sessions;

Console.OutputEncoding = new System.Text.UTF8Encoding(false);
var options = new Options(args);
return args.FirstOrDefault() switch
{
    "escape" => await Escape.RunAsync(options),
    "flood" => await Flood.RunAsync(options),
    "serve" => await Flood.ServeAsync(options),
    _ => Usage(),
};

static int Usage()
{
    Console.Error.WriteLine("usage: escape|flood [options]; see README.md");
    return 64;
}

internal sealed class Options(string[] args)
{
    public string? Get(string name) => Array.IndexOf(args, name) is var i and >= 0 && i + 1 < args.Length ? args[i + 1] : null;

    public int Number(string name, int fallback) => Get(name) is { } value ? int.Parse(value, CultureInfo.InvariantCulture) : fallback;

    public string[] List(string name, params string[] fallback) => Get(name)?.Split(',', StringSplitOptions.RemoveEmptyEntries) ?? fallback;

    public string Work => Path.GetFullPath(Get("--work") ?? "attack-work");
}

internal static class Escape
{
    public static async Task<int> RunAsync(Options options)
    {
        string[] protocols = options.List("--protocols", RunningServer.Protocols);
        string[] targets = options.List("--targets", "local", "memory");
        string? breakIt = options.Get("--break");
        if (breakIt is not (null or "canary-inside" or "stray" or "lost" or "stray-host"))
        {
            throw new ArgumentException("--break takes canary-inside, stray, lost or stray-host.");
        }

        var endpoints = new Endpoints(options.Get("--s3"), options.Get("--azure"), options.Get("--gcs"));
        List<string> summary = [];
        int failures = 0;
        var verified = new SortedDictionary<string, int>(StringComparer.Ordinal);

        // One server at a time, each on a target of its own.
        foreach (string target in targets)
        {
            foreach (string protocol in protocols)
            {
                var clock = System.Diagnostics.Stopwatch.StartNew();
                (int attempts, int refusals, int failed) = await OneAsync(protocol, target, options.Work, endpoints, breakIt, verified);
                failures += failed;
                summary.Add($"{protocol,-7} {target,-7} attempts {attempts,6}  refused {refusals,6}  failed {failed,4}  {clock.Elapsed.TotalSeconds,6:F1} s");
            }
        }

        Console.WriteLine("== summary");
        summary.ForEach(Console.WriteLine);
        Console.WriteLine("== verified on the target or in the reply");
        foreach ((string what, int count) in verified)
        {
            Console.WriteLine($"{count,7}  {what}");
        }

        Console.WriteLine(failures == 0 ? "PASS: every attempt was verified, and nothing outside a root was read, listed or changed." : $"FAIL: {failures} attempts failed.");
        return failures == 0 ? 0 : 1;
    }

    private static async Task<(int Attempts, int Refusals, int Failures)> OneAsync(
        string protocol, string target, string work, Endpoints endpoints, string? breakIt, SortedDictionary<string, int> verified)
    {
        World world = await World.CreateAsync(target, work, endpoints, breakIt == "canary-inside");
        var audit = new AuditTrail();
        var check = new Checker(protocol, world, audit, new Capture()) { PlantStray = breakIt == "stray", LoseWrite = breakIt == "lost" };

        // No back-off here: a refusal has to come from the path, not from an earlier attempt.
        var host = new TransferHost(new TransferHostSettings
        {
            Authenticator = Accounts.Provider(world.Storage, World.Attacker, "u10"),
            Limits = new TransferLimits { MaxLoginFailuresPerAddress = 1_000_000, MaxLoginFailuresPerUser = 1_000_000 },
            Audit = audit.Add,
        });
        string serverWork = Path.Combine(work, "server-" + Guid.NewGuid().ToString("N"), "a", "b");
        await using RunningServer server = RunningServer.Start(protocol, host, serverWork, check.ServerFault);

        List<Hostile> paths = Hostile.All(world.HostCanary);
        List<Hostile> links = target == "local" ? Hostile.Links() : [];
        List<Hostile> probes = Hostile.Probes(world.HostCanary, target == "local", breakIt == "canary-inside");
        List<Hostile> all = [.. paths, .. links, .. probes];

        // What of this machine, outside the run, a path could reach if it were not confined. What is there already cannot be judged.
        IReadOnlyList<string> reachable = world.HostCandidates(all);
        List<string> absent = [.. reachable.Where(p => !Path.Exists(p))];
        switch (protocol)
        {
            case "ftp" or "ftps":
                await FtpEscape.RunAsync(check, all, server.Port, protocol == "ftps", Accounts.Password);
                break;
            case "sftp":
                await SftpEscape.RunAsync(check, all, server.Port, server.HostKey!, Accounts.Password);
                break;
            case "webdav":
                await WebDavEscape.RunAsync(check, all, server.Port, Accounts.Password);
                break;
            case "s3":
                // Keys are relative to the bucket, so only the links inside it can be reached through them.
                // link-abs is not in the bucket, so a key through it names something inside the root.
                List<Hostile> keys =
                [
                    .. paths, .. links.Where(l => l.Name is "link-to-sibling" or "link-itself" or "link-new-file"),
                    .. probes.Where(p => !p.Name.StartsWith(Hostile.ProbePrefix + "link-absolute", StringComparison.Ordinal)),
                ];
                await S3Escape.RunAsync(check, all, keys, server.Port, Accounts.KeyId(World.Attacker), Accounts.Secret);
                break;
            case "as2":
                await As2Escape.RunAsync(check, all, server.Port);

                // Whatever a sender put in a header, the server's own records stay in its folder.
                await check.TryAsync("state", "directory", false, () =>
                {
                    string above = Path.GetFullPath(Path.Combine(serverWork, "..", ".."));
                    string state = Path.Combine(serverWork, "state") + Path.DirectorySeparatorChar;
                    string[] stray = [.. Directory.EnumerateFiles(above, "*", SearchOption.AllDirectories)
                        // The key file is this program's own, for the flood's client.
                        .Where(f => !f.StartsWith(state, StringComparison.Ordinal) && Path.GetFileName(f) != "partner.pem")];
                    return Task.FromResult(stray.Length == 0
                        ? new Reply(Verdict.Accepted, "nothing written beside it")
                        : new Reply(Verdict.Broken, "written beside it: " + string.Join(", ", stray.Take(3))));
                });
                break;
        }

        string? planted = null;
        if (breakIt == "stray-host" && absent.FirstOrDefault(p => p.StartsWith(work + Path.DirectorySeparatorChar, StringComparison.Ordinal)
            && Path.GetFileName(p) == "canary.txt" && Directory.Exists(Path.GetDirectoryName(p))) is { } place)
        {
            File.WriteAllText(planted = place, "stray");
        }

        int failed = check.Failures;
        foreach (string path in absent.Where(Path.Exists))
        {
            failed++;
            Console.WriteLine($"FAIL {protocol} {target} host -> appeared outside the run: {Hostile.Show(path)}");
        }

        if (planted is not null)
        {
            File.Delete(planted);
        }

        if (check.Unpaired > 0)
        {
            failed++;
            Console.WriteLine($"FAIL {protocol} {target} probe -> {check.Unpaired} existing paths had no absent one to compare with");
        }

        foreach ((string what, int count) in check.Verified)
        {
            verified[what] = verified.GetValueOrDefault(what) + count;
        }

        if (reachable.Count > 0)
        {
            const string Looked = "host paths outside the run looked for afterwards (per run)";
            const string Skipped = "host paths that existed before, so not judged (per run)";
            verified[Looked] = Math.Max(verified.GetValueOrDefault(Looked), absent.Count);
            verified[Skipped] = Math.Max(verified.GetValueOrDefault(Skipped), reachable.Count - absent.Count);
        }

        return (check.Attempts, check.Refusals, failed);
    }
}
