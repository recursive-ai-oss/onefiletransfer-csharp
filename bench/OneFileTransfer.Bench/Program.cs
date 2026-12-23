// The speed comparison. See ../README.md.

using System.Globalization;
using System.Linq;
using System.Security.Cryptography;
using OneFileTransfer.Bench;
using RecursiveAI.OneFileTransfer.Tls;

if (args is ["serve", var protocol, var side, var directory])
{
    return await Servers.RunAsync(protocol, side, directory);
}

string? Option(string name) => Array.IndexOf(args, name) is var i and >= 0 && i + 1 < args.Length ? args[i + 1] : null;
int Number(string name, int fallback) => Option(name) is { } text ? int.Parse(text, CultureInfo.InvariantCulture) : fallback;

if (args is not ["run", ..] || Option("--group") is not { } groupName || !Groups.Names.Contains(groupName))
{
    Console.Error.WriteLine($"usage: run --group {string.Join('|', Groups.Names)} [--row {string.Join('|', Harness.Rows)}] [--out DIR] [--data DIR]");
    Console.Error.WriteLine("       [--large-mb N] [--small-count N] [--list-count N] [--reps N] [--warmups N] [--sshd PATH] [--minio PATH] [--sshnet-async] [--source TEXT]");
    return 64;
}

var options = new Options();
options = options with
{
    LargeMegabytes = Number("--large-mb", options.LargeMegabytes),
    SmallCount = Number("--small-count", options.SmallCount),
    ListCount = Number("--list-count", options.ListCount),
    Repetitions = Number("--reps", options.Repetitions),
    Warmups = Number("--warmups", options.Warmups),
};

string[] rows = Option("--row") is { } only ? [only] : Harness.Rows;
if (rows.Except(Harness.Rows).Any())
{
    Console.Error.WriteLine($"Rows are {string.Join(", ", Harness.Rows)}.");
    return 64;
}

// A directory held in memory keeps the disk out of the comparison, where the system has one.
string parent = Option("--data") ?? (Directory.Exists("/dev/shm") ? "/dev/shm" : Path.GetTempPath());
parent = Path.GetFullPath(parent);
string work = Directory.CreateDirectory(Path.Combine(parent, $"oft-bench-{Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(4))}")).FullName;
string output = Directory.CreateDirectory(Option("--out") ?? "bench-results").FullName;
try
{
    var setup = new Setup(work, Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16)), Path.GetFullPath(Option("--sshd") ?? "/usr/sbin/sshd"),
        Option("--minio"), args.Contains("--sshnet-async"));
    SelfSignedCertificate.LoadOrCreate(Path.Combine(work, "server.pem"), Path.Combine(work, "server.key")).Dispose();
    await using GroupRun run = await Groups.StartAsync(groupName, setup);
    Machine machine = Machine.Describe(parent, Option("--source") ?? "not given");
    string stem = Path.Combine(output, rows.Length == 1 ? $"{groupName}-{rows[0]}" : groupName);
    var results = new List<RowResult>();
    foreach (string row in rows)
    {
        results.Add(await Harness.RunRowAsync(run.Group, row, options));

        // Written after every row, so a run that is cut short keeps what it measured.
        Harness.WriteJson($"{stem}.json", machine, options, results, run.Group.Notes);
        File.WriteAllText($"{stem}.md", Report(machine, run.Group, results));
        Console.WriteLine(Harness.Table([results[^1]]));
    }

    Console.WriteLine(Report(machine, run.Group, results));
    return 0;
}
catch (Exception e)
{
    // Caught here so that the files are removed below.
    Console.Error.WriteLine(e);
    return 1;
}
finally
{
    Directory.Delete(work, recursive: true);
}

static string Report(Machine machine, Group group, IReadOnlyList<RowResult> results) =>
    string.Join('\n', machine.Facts.Select(f => $"{f.Name}: {f.Value}"))
    + "\n\n" + string.Join('\n', results[0].Sides.Select(s => $"{s.Side}: {s.Library}"))
    + "\n\n" + string.Join('\n', group.Notes.Select(n => $"- {n}"))
    + "\n\n" + Harness.Table(results)
    + "\n" + string.Join('\n', results.Select(r => string.Create(CultureInfo.InvariantCulture,
        $"{r.Group} {r.Row}: {r.Workload}; load before {r.LoadBefore}, during {r.LoadDuringMin:F2} to {r.LoadDuringMax:F2}, after {r.LoadAfter}; TLS {r.Tls}"))) + "\n";
