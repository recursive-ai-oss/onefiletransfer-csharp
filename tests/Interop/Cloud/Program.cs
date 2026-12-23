// gate <aws|r2|azure|gcs> run                against the real service, or an emulator when OFT_GATE_EMULATOR is set
// gate <aws|r2|azure|gcs> cleanup [prefix]   removes what a killed run left under its prefix; without one, only lists
// README.md says what each service needs. The shell scripts beside this file are the way to run it.
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.RegularExpressions;

string? command = args.Length >= 2 ? args[1] : null;
bool hold = command == "run" && args.Length == 3 && args[2] == "--hold";
if (!(command == "run" && (args.Length == 2 || hold)) && !(command == "cleanup" && args.Length <= 3))
{
    Console.Error.WriteLine("usage: aws.sh|r2.sh|azure.sh|gcs.sh [run | cleanup [prefix]]");
    return 64;
}

var interrupted = new CancellationTokenSource();
void Interrupt(PosixSignalContext context)
{
    // Stay alive: what was written has to be deleted first. A second signal changes nothing; only SIGKILL stops that.
    context.Cancel = true;
    if (!interrupted.IsCancellationRequested)
    {
        Out.Line("Interrupted. Deleting what this run wrote; please wait.");
        interrupted.Cancel();
    }
}

using PosixSignalRegistration sigint = PosixSignalRegistration.Create(PosixSignal.SIGINT, Interrupt);
using PosixSignalRegistration sigterm = PosixSignalRegistration.Create(PosixSignal.SIGTERM, Interrupt);
using PosixSignalRegistration sighup = PosixSignalRegistration.Create(PosixSignal.SIGHUP, Interrupt);

try
{
    Net.Configure(Env.Optional("OFT_GATE_EMULATOR"), Env.Optional("OFT_GATE_EMULATOR_CERTIFICATE"));
    Service service = args[0] switch
    {
        "aws" => S3Service.Aws(),
        "r2" => S3Service.R2(),
        "azure" => new AzureService(),
        "gcs" => new GcsService(),
        _ => throw new GateException("The service is aws, r2, azure or gcs."),
    };

    return command == "run"
        ? await Gate.RunAsync(service, hold, interrupted.Token)
        : await Gate.CleanupAsync(service, args.Length == 3 ? args[2] : null);
}
catch (Exception exception)
{
    Out.Line($"Failed: {Out.Describe(exception)}");
    return 1;
}

internal sealed class GateException(string message) : Exception(message);

internal static partial class Gate
{
    // Every object of a run lies under one of these.
    [GeneratedRegex("^oft-gate-[0-9a-f]{16}$")]
    private static partial Regex RunPrefix();

    // Enough to say how much is in a bucket that was named by mistake, without reading all of it.
    private const int CountLimit = 1000;

    public static async Task<int> RunAsync(Service service, bool hold, CancellationToken interrupted)
    {
        Announce();
        (int objects, int uploads) = await CountAsync(service);
        if (objects + uploads > 0)
        {
            Out.Line($"Refusing to start: the {service.Noun} is not empty. It holds {Describe(objects, uploads)}. Nothing was written or deleted.");
            return 1;
        }

        string prefix = "oft-gate-" + Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(8));
        Out.Line($"Run prefix: {prefix}");
        Out.Line($"This run writes into the {service.Noun} {service.Name}, under {prefix}/ only, and deletes only that. It creates nothing else.");
        Out.Line($"It transfers at most {Net.Cap:N0} bytes (planned: about 150,000,000) and stores at most as much, while it runs. Prices: README.md.");
        Out.Line($"If it is killed: cleanup {prefix}");

        var report = new Report(interrupted);
        bool clean;
        try
        {
            await service.CheckAsync(prefix, report, interrupted);
            if (hold)
            {
                await service.LeaveUnfinishedUploadAsync(prefix);
                Out.Line("holding");
                await Task.Delay(Timeout.Infinite, interrupted);
            }
        }
        catch (OperationCanceledException) when (interrupted.IsCancellationRequested)
        {
            report.Fail("run", "interrupted");
        }
        catch (Exception exception)
        {
            report.Fail("run", Out.Describe(exception));
        }
        finally
        {
            clean = await RemoveAsync(service, prefix);
        }

        Out.Line($"{report.Passed} passed, {report.Failed} failed, {report.Skipped} not shown. {Net.Requests:N0} requests, {Net.Transferred:N0} bytes transferred.");
        return report.Failed == 0 && clean ? 0 : 1;
    }

    public static async Task<int> CleanupAsync(Service service, string? prefix)
    {
        Net.EndCap();
        Announce();
        if (prefix is not null)
        {
            prefix = prefix.TrimEnd('/');
            if (!RunPrefix().IsMatch(prefix))
            {
                throw new GateException("Not a run's prefix: oft-gate- and 16 hex digits, as the run printed it. Nothing was deleted.");
            }

            return await RemoveAsync(service, prefix) ? 0 : 1;
        }

        // Only names that match the pattern are written out: the rest of the bucket is nobody's business here.
        var found = new SortedDictionary<string, int>(StringComparer.Ordinal);
        await foreach ((string key, _) in service.ListAsync(""))
        {
            string first = key.Split('/')[0];
            if (key.Contains('/') && RunPrefix().IsMatch(first))
            {
                found[first] = found.GetValueOrDefault(first) + 1;
            }
        }

        foreach ((string run, int count) in found)
        {
            Out.Line($"Left by a run: {run} ({count} objects or unfinished uploads)");
        }

        Out.Line(found.Count == 0
            ? "Nothing matches oft-gate- and 16 hex digits."
            : "Nothing was deleted. To delete one of these, when its run is over: cleanup <prefix>");
        return 0;
    }

    private static void Announce()
    {
        if (Net.Emulator is not null)
        {
            Out.Line($"EMULATOR {Net.Emulator}: no real service is contacted.");
        }
    }

    private static async Task<(int Objects, int Uploads)> CountAsync(Service service)
    {
        int objects = 0, uploads = 0;
        await foreach ((_, string? uploadId) in service.ListAsync(""))
        {
            _ = uploadId is null ? objects++ : uploads++;
            if (objects + uploads >= CountLimit)
            {
                break;
            }
        }

        return (objects, uploads);
    }

    private static string Describe(int objects, int uploads) =>
        $"{(objects + uploads >= CountLimit ? "at least " : "")}{objects} objects and {uploads} unfinished uploads";

    // Deletes what lies under the run's prefix, then looks that the whole bucket is empty, as it was.
    private static async Task<bool> RemoveAsync(Service service, string prefix)
    {
        Net.EndCap();
        string under = prefix + "/";
        try
        {
            var doomed = new List<(string Key, string? UploadId)>();
            await foreach ((string key, string? uploadId) in service.ListAsync(under))
            {
                // The listing was asked for this prefix; nothing outside it is deleted even if the answer holds more.
                if (key.StartsWith(under, StringComparison.Ordinal))
                {
                    doomed.Add((key, uploadId));
                }
            }

            Out.Line($"Deleting {doomed.Count} objects and unfinished uploads under {under}");
            var failures = new List<string>();
            foreach ((string key, string? uploadId) in doomed)
            {
                try
                {
                    await service.DeleteAsync(key, uploadId);
                }
                catch (Exception exception)
                {
                    failures.Add(Out.Describe(exception));
                }
            }

            int left = 0;
            await foreach ((string key, _) in service.ListAsync(under))
            {
                left += key.StartsWith(under, StringComparison.Ordinal) ? 1 : 0;
            }

            if (left > 0 || failures.Count > 0)
            {
                Out.Line($"LEFT BEHIND: {left} under {under}. {failures.FirstOrDefault()} Run: cleanup {prefix}");
                return false;
            }

            (int objects, int uploads) = await CountAsync(service);
            if (objects + uploads > 0)
            {
                Out.Line($"Nothing of {prefix} is left, but the {service.Noun} is not empty: {Describe(objects, uploads)} outside this run's prefix, not touched.");
                return false;
            }

            Out.Line($"Checked: the {service.Noun} is empty again.");
            return true;
        }
        catch (Exception exception)
        {
            Out.Line($"LEFT BEHIND: could not finish or check: {Out.Describe(exception)} Run: cleanup {prefix}");
            return false;
        }
    }
}

internal static class Env
{
    public static string? Optional(string name) => Environment.GetEnvironmentVariable(name) is { Length: > 0 } value ? value : null;

    public static string Required(string name) =>
        Optional(name) ?? throw new GateException($"Set {name} (see README.md). The usual credential variables and files are not read.");

    public static string Secret(string name) => Out.Hide(Required(name));
}

internal static class Out
{
    private static readonly List<string> Secrets = [];

    /// <summary>Remembers a secret, so that no line written afterwards can hold it.</summary>
    public static string Hide(string secret)
    {
        lock (Secrets)
        {
            if (secret.Length >= 8)
            {
                Secrets.Add(secret);
            }
        }

        return secret;
    }

    public static void Line(string text)
    {
        lock (Secrets)
        {
            foreach (string secret in Secrets)
            {
                text = text.Replace(secret, "[secret]", StringComparison.Ordinal)
                    .Replace(Uri.EscapeDataString(secret), "[secret]", StringComparison.Ordinal);
            }
        }

        Console.WriteLine(text);
    }

    // No stack traces and no inner exceptions' request details: messages only.
    public static string Describe(Exception exception) =>
        $"{exception.GetType().Name}: {exception.Message}" + (exception.InnerException is { } inner ? $" ({inner.GetType().Name}: {inner.Message})" : "");
}
