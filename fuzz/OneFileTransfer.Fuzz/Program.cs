using OneFileTransfer.Fuzz;
using SharpFuzz;

// Run by fuzz/run.sh under libFuzzer, which passes no arguments of its own: the target is named in FUZZ_TARGET.
//   list                         the targets
//   seeds <target> <directory>   write the seeds; before instrumenting, as writing them runs the library
//   replay <target> <file>...    run saved inputs
switch (args)
{
    case ["list"]:
        foreach (FuzzTarget each in Fuzzing.Targets)
        {
            Console.WriteLine(each.Name);
        }

        return 0;
    case ["seeds", var name, var directory]:
        Directory.CreateDirectory(directory);
        int number = 0;
        foreach (byte[] seed in Fuzzing.Find(name).Seeds())
        {
            File.WriteAllBytes(Path.Combine(directory, $"seed-{number++:d3}"), seed);
        }

        return 0;
    case ["replay", var name, .. var files] when files.Length > 0:
        foreach (string file in files)
        {
            Fuzzing.Execute(Fuzzing.Find(name), File.ReadAllBytes(file));
            Console.WriteLine("ok " + file);
        }

        return 0;
    case [] when Environment.GetEnvironmentVariable("FUZZ_TARGET") is { Length: > 0 } name:
        FuzzTarget target = Fuzzing.Find(name);
        Fuzzer.LibFuzzer.Run(data => Fuzzing.Execute(target, data.ToArray()));
        return 0;
    default:
        Console.Error.WriteLine("list | seeds <target> <directory> | replay <target> <file>...");
        return 2;
}
