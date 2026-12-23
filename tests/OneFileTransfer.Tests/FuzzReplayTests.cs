using System.Runtime.CompilerServices;
using OneFileTransfer.Fuzz;

namespace OneFileTransfer.Tests;

// Alone, because a target measures what the whole process allocates.
[CollectionDefinition(nameof(FuzzReplayTests), DisableParallelization = true)]
public sealed class FuzzReplayGroup;

/// <summary>Every fuzz target over its seeds and over the inputs saved from earlier findings.</summary>
[Collection(nameof(FuzzReplayTests))]
public sealed class FuzzReplayTests
{
    public static TheoryData<string> Targets => [.. Fuzzing.Targets.Select(t => t.Name)];

    private static string Saved([CallerFilePath] string here = "") =>
        Path.Combine(Path.GetDirectoryName(here)!, "..", "..", "fuzz", "regressions");

    [Theory]
    [MemberData(nameof(Targets))]
    public void SeedsAndSavedInputsPass(string name)
    {
        FuzzTarget target = Fuzzing.Find(name);
        List<byte[]> inputs = [.. target.Seeds()];
        Assert.NotEmpty(inputs);
        string folder = Path.Combine(Saved(), name);
        if (Directory.Exists(folder))
        {
            inputs.AddRange(Directory.GetFiles(folder).Order(StringComparer.Ordinal).Select(File.ReadAllBytes));
        }

        for (int i = 0; i < inputs.Count; i++)
        {
            Assert.True(inputs[i].Length <= Fuzzing.MaxInputBytes, $"input {i} is longer than the fuzzer is given");
            try
            {
                Fuzzing.Execute(target, inputs[i]);
            }
            catch (Exception e)
            {
                Assert.Fail($"input {i}: {e}");
            }
        }
    }

    [Fact]
    public void EverySavedFolderNamesATarget()
    {
        foreach (string folder in Directory.Exists(Saved()) ? Directory.GetDirectories(Saved()) : [])
        {
            Fuzzing.Find(Path.GetFileName(folder));
        }
    }
}
