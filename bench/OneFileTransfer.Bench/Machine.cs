using System.Diagnostics;
using System.Globalization;
using System.Linq;
using System.Runtime;
using System.Runtime.InteropServices;

namespace OneFileTransfer.Bench;

internal sealed record Machine(IReadOnlyList<(string Name, string Value)> Facts)
{
    public static Machine Describe(string dataDirectory, string source) => new(
    [
        ("source", source),
        ("name", Environment.MachineName),
        ("os", RuntimeInformation.OSDescription),
        ("architecture", RuntimeInformation.ProcessArchitecture.ToString()),
        ("cpu", Cpu()),
        ("coresAvailableToDotNet", Environment.ProcessorCount.ToString(CultureInfo.InvariantCulture)),
        ("runtime", RuntimeInformation.FrameworkDescription),
        ("serverGarbageCollector", GCSettings.IsServerGC.ToString()),
        ("data", dataDirectory),
        ("time", DateTimeOffset.UtcNow.ToString("u", CultureInfo.InvariantCulture)),
    ]);

    /// <summary>The one, five and fifteen minute load averages.</summary>
    public static string Load() => File.Exists("/proc/loadavg")
        ? string.Join(' ', File.ReadAllText("/proc/loadavg").Split(' ').Take(3))
        : Run("sysctl", "-n vm.loadavg").Trim(' ', '{', '}', '\n');

    public static double LoadOneMinute() =>
        double.TryParse(Load().Split(' ')[0], CultureInfo.InvariantCulture, out double load) ? load : double.NaN;

    /// <summary>The first line a program prints, or "unknown".</summary>
    public static string Run(string program, string arguments)
    {
        try
        {
            using var process = Process.Start(new ProcessStartInfo(program, arguments)
            {
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            })!;
            string output = process.StandardOutput.ReadToEnd();
            string error = process.StandardError.ReadToEnd();
            process.WaitForExit();
            return (output.Length > 0 ? output : error).Split('\n')[0];
        }
        catch (System.ComponentModel.Win32Exception)
        {
            return "unknown";
        }
    }

    private static string Cpu()
    {
        if (!File.Exists("/proc/cpuinfo"))
        {
            return Run("sysctl", "-n machdep.cpu.brand_string");
        }

        string[] lines = File.ReadAllLines("/proc/cpuinfo");
        string? model = lines.FirstOrDefault(l => l.StartsWith("model name", StringComparison.Ordinal));
        int threads = lines.Count(l => l.StartsWith("processor", StringComparison.Ordinal));
        return $"{model?.Split(':', 2)[1].Trim() ?? Run("uname", "-m")}, {threads} hardware threads";
    }
}
