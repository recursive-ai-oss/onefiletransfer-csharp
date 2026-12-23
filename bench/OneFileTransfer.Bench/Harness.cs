using System.Diagnostics;
using System.Globalization;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;

namespace OneFileTransfer.Bench;

internal sealed record Options
{
    public int LargeMegabytes { get; init; } = 512;

    public int SmallCount { get; init; } = 200;

    public int SmallBytes { get; init; } = 4096;

    public int ListCount { get; init; } = 10_000;

    public int ListRepeat { get; init; } = 3;

    public int Repetitions { get; init; } = 9;

    public int Warmups { get; init; } = 2;
}

/// <summary>Processor time and allocations of the process under test, both since it started.</summary>
internal readonly record struct Usage(double CpuMilliseconds, long AllocatedBytes)
{
    public static Usage OfThisProcess() =>
        new(Environment.CpuUsage.TotalTime.TotalMilliseconds, GC.GetTotalAllocatedBytes(precise: false));
}

/// <summary>One thing being measured: a server, or a client library.</summary>
internal sealed class Side : IAsyncDisposable
{
    public required string Name { get; init; }

    public required string Library { get; init; }

    public required Func<Task<IBenchClient>> ConnectAsync { get; init; }

    public required IBenchStore Store { get; init; }

    public required Func<Task<Usage>> UsageAsync { get; init; }

    public IAsyncDisposable? Process { get; init; }

    public ValueTask DisposeAsync() => Process?.DisposeAsync() ?? default;
}

/// <summary>The three series of a group: ours, the other one, and ours again to show the noise.</summary>
internal sealed record Group(string Name, bool InformationOnly, IReadOnlyList<Side> Sides, Tls? Tls, IReadOnlyList<string> Notes);

internal sealed record Sample(double Milliseconds, double CpuMilliseconds, long AllocatedBytes);

internal sealed record Summary(string Side, string Library, double Median, double Min, double Max, double RelativeSpread, double CpuMedian, double AllocatedMedian, IReadOnlyList<Sample> Samples);

internal sealed record RowResult(string Group, string Row, string Workload, bool InformationOnly, double Ratio, double Noise, string Verdict, string Tls, string LoadBefore, double LoadDuringMin, double LoadDuringMax, string LoadAfter, IReadOnlyList<Summary> Sides);

internal static class Harness
{
    public static readonly string[] Rows = ["large-upload", "large-download", "small-upload", "small-download", "list"];

    // Every order of the three series, so that none of them always runs first or always follows the same one.
    private static readonly int[][] Orders = [[0, 1, 2], [1, 2, 0], [2, 0, 1], [0, 2, 1], [2, 1, 0], [1, 0, 2]];

    public static async Task<RowResult> RunRowAsync(Group group, string row, Options options)
    {
        byte[] large = row.StartsWith("large", StringComparison.Ordinal) ? RandomNumberGenerator.GetBytes(options.LargeMegabytes << 20) : [];
        byte[][] small = row.StartsWith("small", StringComparison.Ordinal)
            ? [.. Enumerable.Range(0, options.SmallCount).Select(_ => RandomNumberGenerator.GetBytes(options.SmallBytes))]
            : [];
        byte[] received = row == "large-download" ? new byte[large.Length] : [];
        byte[][] receivedSmall = row == "small-download" ? [.. small.Select(_ => new byte[options.SmallBytes])] : [];

        foreach (Side side in group.Sides)
        {
            await side.Store.ResetAsync("warm", asDirectory: true);
            await side.Store.WriteAsync("warm/one", new byte[1]);
            switch (row)
            {
                case "large-download":
                    await side.Store.WriteAsync("large.bin", large);
                    break;
                case "small-download":
                    await side.Store.ResetAsync("small", asDirectory: true);
                    for (int i = 0; i < small.Length; i++)
                    {
                        await side.Store.WriteAsync($"small/{i:D5}", small[i]);
                    }

                    break;
                case "list":
                    await side.Store.ResetAsync("list", asDirectory: true);
                    for (int i = 0; i < options.ListCount; i++)
                    {
                        await side.Store.WriteAsync($"list/file-{i:D6}.dat", default);
                    }

                    break;
            }
        }

        var samples = group.Sides.Select(_ => new List<Sample>()).ToArray();
        var during = new List<double>();
        string before = Machine.Load();
        group.Tls?.TakeNegotiated();
        var tls = new string[group.Sides.Count];
        for (int repetition = -options.Warmups; repetition < options.Repetitions; repetition++)
        {
            foreach (int index in Orders[(repetition + options.Warmups) % Orders.Length])
            {
                Side side = group.Sides[index];
                if (row == "large-upload")
                {
                    await side.Store.ResetAsync("large.bin", asDirectory: false);
                }
                else if (row == "small-upload")
                {
                    await side.Store.ResetAsync("small-up", asDirectory: true);
                }

                await using IBenchClient client = await side.ConnectAsync();

                // Logging in, and whatever the first request sets up, is not timed.
                await client.ListAsync("warm");
                GC.Collect();
                Usage start = await side.UsageAsync();
                long clock = Stopwatch.GetTimestamp();
                switch (row)
                {
                    case "large-upload":
                        await client.UploadAsync("large.bin", large);
                        break;
                    case "large-download":
                        Expect(await client.DownloadAsync("large.bin", received), large.Length);
                        break;
                    case "small-upload":
                        for (int i = 0; i < small.Length; i++)
                        {
                            await client.UploadAsync($"small-up/{i:D5}", small[i]);
                        }

                        break;
                    case "small-download":
                        for (int i = 0; i < small.Length; i++)
                        {
                            Expect(await client.DownloadAsync($"small/{i:D5}", receivedSmall[i]), options.SmallBytes);
                        }

                        break;
                    default:
                        for (int i = 0; i < options.ListRepeat; i++)
                        {
                            Expect(await client.ListAsync("list"), options.ListCount);
                        }

                        break;
                }

                double elapsed = Stopwatch.GetElapsedTime(clock).TotalMilliseconds;
                Usage end = await side.UsageAsync();
                during.Add(Machine.LoadOneMinute());

                // Outside the timed part: what arrived is what was sent.
                switch (row)
                {
                    case "large-upload":
                        Check(await side.Store.ReadAsync("large.bin"), large, side, "large.bin");
                        break;
                    case "large-download":
                        Check(received, large, side, "large.bin");
                        Array.Clear(received);
                        break;
                    case "small-upload":
                        for (int i = 0; i < small.Length; i++)
                        {
                            Check(await side.Store.ReadAsync($"small-up/{i:D5}"), small[i], side, $"small-up/{i:D5}");
                        }

                        break;
                    case "small-download":
                        for (int i = 0; i < small.Length; i++)
                        {
                            Check(receivedSmall[i], small[i], side, $"small/{i:D5}");
                            Array.Clear(receivedSmall[i]);
                        }

                        break;
                }

                if (group.Tls is not null)
                {
                    tls[index] = group.Tls.TakeNegotiated();
                }

                if (repetition >= 0)
                {
                    samples[index].Add(new Sample(elapsed, end.CpuMilliseconds - start.CpuMilliseconds, end.AllocatedBytes - start.AllocatedBytes));
                }
            }
        }

        Summary[] sides = [.. group.Sides.Select((side, i) => Summarize(side, samples[i]))];
        double ratio = sides[0].Median / sides[1].Median;
        double noise = Math.Max(Math.Abs((sides[0].Median / sides[2].Median) - 1), Math.Max(sides[0].RelativeSpread, sides[1].RelativeSpread));
        string verdict = group.InformationOnly ? "information"
            : ratio > 1 + noise ? "slower"
            : ratio < 1 / (1 + noise) ? "faster"
            : "within noise";
        string workload = row switch
        {
            "large-upload" or "large-download" => $"{options.LargeMegabytes} MiB, one file",
            "small-upload" or "small-download" => $"{options.SmallCount} files of {options.SmallBytes} bytes, one at a time",
            _ => $"{options.ListCount} entries, listed {options.ListRepeat} times",
        };
        string negotiated = group.Tls is null ? "none" : string.Join(" | ", group.Sides.Select((side, i) => $"{side.Name}: {tls[i]}"));
        return new RowResult(group.Name, row, workload, group.InformationOnly, ratio, noise, verdict, negotiated, before,
            during.Min(), during.Max(), Machine.Load(), sides);
    }

    public static string Table(IReadOnlyList<RowResult> results)
    {
        var table = new StringBuilder();
        table.AppendLine("| group | row | ours ms (spread) | other ms (spread) | ours/other | noise | verdict | server or client CPU ms, ours/other | allocated MiB, ours/other |");
        table.AppendLine("|---|---|---|---|---|---|---|---|---|");
        foreach (RowResult result in results)
        {
            Summary ours = result.Sides[0];
            Summary other = result.Sides[1];
            table.AppendLine(CultureInfo.InvariantCulture,
                $"| {result.Group} | {result.Row} | {ours.Median:F1} ({ours.RelativeSpread:P0}) | {other.Median:F1} ({other.RelativeSpread:P0}) | {result.Ratio:F2} | {result.Noise:P1} | {result.Verdict} | {ours.CpuMedian:F0}/{other.CpuMedian:F0} | {ours.AllocatedMedian / 1048576:F1}/{other.AllocatedMedian / 1048576:F1} |");
        }

        return table.ToString();
    }

    public static void WriteJson(string path, Machine machine, Options options, IReadOnlyList<RowResult> results, IReadOnlyList<string> notes)
    {
        using FileStream file = File.Create(path);
        using var json = new Utf8JsonWriter(file, new JsonWriterOptions { Indented = true });
        json.WriteStartObject();
        json.WriteStartObject("machine");
        foreach ((string name, string value) in machine.Facts)
        {
            json.WriteString(name, value);
        }

        json.WriteEndObject();
        json.WriteStartObject("options");
        json.WriteNumber("largeMegabytes", options.LargeMegabytes);
        json.WriteNumber("smallCount", options.SmallCount);
        json.WriteNumber("smallBytes", options.SmallBytes);
        json.WriteNumber("listCount", options.ListCount);
        json.WriteNumber("listRepeat", options.ListRepeat);
        json.WriteNumber("repetitions", options.Repetitions);
        json.WriteNumber("warmups", options.Warmups);
        json.WriteNumber("concurrency", 1);
        json.WriteEndObject();
        json.WriteStartArray("notes");
        foreach (string note in notes)
        {
            json.WriteStringValue(note);
        }

        json.WriteEndArray();
        json.WriteStartArray("rows");
        foreach (RowResult row in results)
        {
            json.WriteStartObject();
            json.WriteString("group", row.Group);
            json.WriteString("row", row.Row);
            json.WriteString("workload", row.Workload);
            json.WriteBoolean("informationOnly", row.InformationOnly);
            json.WriteNumber("ratioOursToOther", row.Ratio);
            json.WriteNumber("noise", row.Noise);
            json.WriteString("verdict", row.Verdict);
            json.WriteString("tls", row.Tls);
            json.WriteString("loadBefore", row.LoadBefore);
            json.WriteNumber("loadDuringMin", row.LoadDuringMin);
            json.WriteNumber("loadDuringMax", row.LoadDuringMax);
            json.WriteString("loadAfter", row.LoadAfter);
            json.WriteStartArray("sides");
            foreach (Summary side in row.Sides)
            {
                json.WriteStartObject();
                json.WriteString("side", side.Side);
                json.WriteString("library", side.Library);
                json.WriteNumber("medianMs", side.Median);
                json.WriteNumber("minMs", side.Min);
                json.WriteNumber("maxMs", side.Max);
                json.WriteNumber("relativeInterquartileRange", side.RelativeSpread);
                json.WriteNumber("cpuMedianMs", side.CpuMedian);
                json.WriteNumber("allocatedMedianBytes", side.AllocatedMedian);
                json.WriteStartArray("samplesMs");
                foreach (Sample sample in side.Samples)
                {
                    json.WriteNumberValue(Math.Round(sample.Milliseconds, 3));
                }

                json.WriteEndArray();
                json.WriteEndObject();
            }

            json.WriteEndArray();
            json.WriteEndObject();
        }

        json.WriteEndArray();
        json.WriteEndObject();
    }

    private static Summary Summarize(Side side, List<Sample> samples)
    {
        double[] times = [.. samples.Select(s => s.Milliseconds).Order()];
        double median = Quantile(times, 0.5);
        return new Summary(side.Name, side.Library, median, times[0], times[^1], (Quantile(times, 0.75) - Quantile(times, 0.25)) / median,
            Quantile([.. samples.Select(s => s.CpuMilliseconds).Order()], 0.5),
            Quantile([.. samples.Select(s => (double)s.AllocatedBytes).Order()], 0.5), samples);
    }

    private static double Quantile(double[] sorted, double q)
    {
        double position = q * (sorted.Length - 1);
        int low = (int)position;
        int high = Math.Min(low + 1, sorted.Length - 1);
        return sorted[low] + ((position - low) * (sorted[high] - sorted[low]));
    }

    private static void Expect(int actual, int expected)
    {
        if (actual != expected)
        {
            throw new InvalidDataException($"Expected {expected}, got {actual}.");
        }
    }

    private static void Check(byte[] actual, byte[] expected, Side side, string path)
    {
        if (!actual.AsSpan().SequenceEqual(expected))
        {
            throw new InvalidDataException($"{side.Name}: {path} did not arrive intact.");
        }
    }
}
