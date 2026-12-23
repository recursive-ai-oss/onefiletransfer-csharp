// gate <aws|r2|azure|gcs> run|cleanup    against the real service, or an emulator when OFT_GATE_EMULATOR is set
// gate fake-admin <port>                 stands in for the account management APIs, which the emulators do not have
// README.md says what each service needs. The shell scripts beside this file are the way to run it.
using System.Runtime.InteropServices;
using System.Security.Cryptography;

if (args is ["fake-admin", var port])
{
    // It talks to the emulator itself, for the S3 requests behind R2's bucket API and for temporary credentials.
    Net.Configure(Env.Required("OFT_GATE_EMULATOR"), Env.Required("OFT_GATE_FAKE_ADMIN"), Env.Optional("OFT_GATE_EMULATOR_CERTIFICATE"));
    await FakeAdmin.RunAsync(int.Parse(port, System.Globalization.CultureInfo.InvariantCulture));
    return 0;
}

if (args.Length is < 2 or > 3 || args[1] is not ("run" or "cleanup") || (args.Length == 3 && args[2] != "--hold"))
{
    Console.Error.WriteLine("usage: aws.sh|r2.sh|azure.sh|gcs.sh [run|cleanup]");
    return 64;
}

var interrupted = new CancellationTokenSource();
void Interrupt(PosixSignalContext context)
{
    // Stay alive: what was created has to be deleted first. A second signal changes nothing; only SIGKILL stops that.
    context.Cancel = true;
    if (!interrupted.IsCancellationRequested)
    {
        Out.Line("Interrupted. Deleting what was created; please wait.");
        interrupted.Cancel();
    }
}

using PosixSignalRegistration sigint = PosixSignalRegistration.Create(PosixSignal.SIGINT, Interrupt);
using PosixSignalRegistration sigterm = PosixSignalRegistration.Create(PosixSignal.SIGTERM, Interrupt);
using PosixSignalRegistration sighup = PosixSignalRegistration.Create(PosixSignal.SIGHUP, Interrupt);

try
{
    Net.Configure(Env.Optional("OFT_GATE_EMULATOR"), Env.Optional("OFT_GATE_FAKE_ADMIN"), Env.Optional("OFT_GATE_EMULATOR_CERTIFICATE"));
    Service service = args[0] switch
    {
        "aws" => new AwsService(),
        "r2" => new R2Service(),
        "azure" => new AzureService(),
        "gcs" => new GcsService(),
        _ => throw new GateException("The service is aws, r2, azure or gcs."),
    };

    return args[1] == "run"
        ? await Gate.RunAsync(service, hold: args.Length == 3, interrupted.Token)
        : await Gate.CleanupAsync(service);
}
catch (Exception exception)
{
    Out.Line($"Failed: {Out.Describe(exception)}");
    return 1;
}

internal sealed class GateException(string message) : Exception(message);

internal static class Gate
{
    public static async Task<int> RunAsync(Service service, bool hold, CancellationToken interrupted)
    {
        string name = service.NewName(Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(8)));
        if (Net.Emulator is not null)
        {
            Out.Line($"EMULATOR {Net.Emulator}: no real service is contacted.");
        }

        Out.Line("This run will create:");
        foreach (string line in service.Plan(name))
        {
            Out.Line($"  {line}");
        }

        Out.Line($"It transfers at most {Net.Cap:N0} bytes (planned: about 150,000,000) and stores at most as much,");
        Out.Line("for as long as the run lasts. Everything is deleted at the end. Prices: README.md.");

        var report = new Report(interrupted);
        bool clean;
        try
        {
            await service.CreateAsync(name, interrupted);
            await service.CheckAsync(name, report, interrupted);
            if (hold)
            {
                await service.LeaveUnfinishedUploadAsync(name);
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
            clean = await RemoveAsync(service, [name]);
        }

        Out.Line($"{report.Passed} passed, {report.Failed} failed, {report.Skipped} not shown. {Net.Requests:N0} requests, {Net.Transferred:N0} bytes transferred.");
        return report.Failed == 0 && clean ? 0 : 1;
    }

    public static async Task<int> CleanupAsync(Service service)
    {
        Net.EndCap();
        IReadOnlyCollection<string> found = await service.DiscoverAsync();
        if (found.Count == 0)
        {
            Out.Line($"Nothing is named like {service.Pattern}. Nothing to delete.");
            return 0;
        }

        Out.Line($"Left behind by earlier runs: {string.Join(", ", found)}");
        bool clean = await RemoveAsync(service, found);
        IReadOnlyCollection<string> again = await service.DiscoverAsync();
        if (again.Count != 0)
        {
            Out.Line($"Still listed: {string.Join(", ", again)}");
        }

        return clean && again.Count == 0 ? 0 : 1;
    }

    private static async Task<bool> RemoveAsync(Service service, IEnumerable<string> names)
    {
        Net.EndCap();
        bool clean = true;
        foreach (string name in names)
        {
            Out.Line($"Deleting {name}.");
            List<string> left = [];
            try
            {
                await service.DeleteAsync(name);
                left.AddRange(await service.LeftoversAsync(name));
            }
            catch (Exception exception)
            {
                left.Add($"could not finish or check: {Out.Describe(exception)}");
            }

            if (left.Count == 0)
            {
                Out.Line($"Checked: nothing of {name} is left.");
                continue;
            }

            clean = false;
            Out.Line($"LEFT BEHIND for {name}: {string.Join("; ", left)}. Run the cleanup command, and look in the account.");
        }

        return clean;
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
