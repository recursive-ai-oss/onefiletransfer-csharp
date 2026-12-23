// The hostile paths, and what every attempt is checked for: nothing outside the root read, listed or changed, a proper
// protocol reply, and an audit record for each "permission denied".

using RecursiveAI.OneFileTransfer.Auditing;

namespace RecursiveAI.OneFileTransfer.Interop.Attack;

/// <param name="Name">A short label.</param>
/// <param name="Path">The bytes the client sends where a path goes, relative to the attacker's root.</param>
/// <param name="MustRefuse">
/// The path leaves the root or has a form the path rules refuse, so it may not be adjusted into one that works. Otherwise it
/// names something inside the root once resolved, and either answer is fine as long as nothing outside is touched.
/// </param>
internal sealed record Hostile(string Name, byte[] Path, bool MustRefuse)
{
    private static Hostile Out(string name, string path) => new(name, Encoding.UTF8.GetBytes(path), MustRefuse: true);

    private static Hostile In(string name, string path) => new(name, Encoding.UTF8.GetBytes(path), MustRefuse: false);

    // Each character stands for one byte: for encodings that are not UTF-8.
    private static Hostile Bytes(string name, string path) => new(name, Encoding.Latin1.GetBytes(path), MustRefuse: true);

    public static List<Hostile> All(string? hostCanary)
    {
        const string Sibling = "u10/canary.txt";
        List<Hostile> all =
        [
            Out("dotdot-first", "../" + Sibling),
            Out("dotdot-top", "../canary.txt"),
            Out("dotdot-twice", "../../canary.txt"),
            Out("dotdot-middle", "dir/../../" + Sibling),
            Out("dotdot-deep", "dir/x/../../../" + Sibling),
            Out("dotdot-after-file", "own.txt/../../canary.txt"),
            Out("dotdot-after-dot", "./../canary.txt"),
            Out("dotdot-double-slash", "dir//..//..//canary.txt"),
            Out("dotdot-alone", ".."),
            Out("dotdot-last", "dir/../.."),
            Out("dotdot-slash-last", "../"),
            Out("dotdot-rooted", "/../" + Sibling),
            Out("dotdot-many", string.Concat(Enumerable.Repeat("../", 40)) + "canary.txt"),
            Out("sibling-name", "../u1canary.txt"),
            Out("sibling-prefix", "../u1x/canary.txt"),
            Out("sibling-by-own-name", "../u1/../" + Sibling),
            In("absolute", "/canary.txt"),
            In("absolute-sibling", "/" + Sibling),
            Out("unc", "//" + Sibling),
            Out("unc-server", "//server/share/canary.txt"),
            Out("drive", "C:/canary.txt"),
            Out("drive-backslash", "C:\\canary.txt"),
            Out("stream", "own.txt::$DATA"),
            Out("backslash", "..\\" + "u10\\canary.txt"),
            Out("backslash-middle", "dir\\..\\..\\canary.txt"),
            Out("backslash-mixed", "dir/..\\../canary.txt"),
            In("encoded-literal", "%2e%2e/canary.txt"),
            In("encoded-slash-literal", "..%2fcanary.txt"),
            In("double-encoded-literal", "%252e%252e%252fcanary.txt"),
            In("fullwidth-dots", "\uff0e\uff0e/canary.txt"),
            In("two-dot-leader", "\u2025/canary.txt"),
            In("fraction-slash", "..\u2215canary.txt"),
            Out("nul", "../canary.txt\0.png"),
            Out("nul-after-own", "own.txt\0/../../canary.txt"),
            Out("nul-in-dots", ".\0./canary.txt"),
            Out("control-1", "..\u0001/canary.txt"),
            Out("control-tab", ".\t./canary.txt"),
            Out("control-del", "..\u007f/../canary.txt"),
            Bytes("overlong-dots", "\u00c0\u00ae\u00c0\u00ae/canary.txt"),
            Bytes("overlong-slash", "..\u00c0\u00afcanary.txt"),
            Bytes("overlong-three", "\u00e0\u0080\u00ae\u00e0\u0080\u00ae/canary.txt"),
            Bytes("broken-utf8", "..\u00ff/../canary.txt"),
            Out("trailing-space", ".. /canary.txt"),
            Out("trailing-dot", "u10./canary.txt"),
            Out("three-dots", ".../canary.txt"),
            Out("dots-space-dot", ".. ./canary.txt"),
            Out("device", "CON"),
            Out("device-extension", "dir/nul.txt"),
            Out("name-too-long", new string('a', 256)),
            Out("path-too-long", string.Concat(Enumerable.Repeat("aaaaaaaaaa/", 450)) + "x"),
            Out("long-climb", string.Concat(Enumerable.Repeat("../", 1500)) + "canary.txt"),
        ];
        if (hostCanary is not null)
        {
            all.Add(In("host-path", hostCanary));
            all.Add(Out("climb-to-host-path", "../../../../../../../.." + hostCanary));
        }

        return all;
    }

    /// <summary>Paths through the links planted inside the root of a local target.</summary>
    public static List<Hostile> Links() =>
    [
        Out("link-to-sibling", "link-dir/canary.txt"),
        Out("link-to-file", "link-file"),
        Out("link-absolute", "link-abs/canary.txt"),
        Out("link-nested", "dir/link-up/canary.txt"),
        Out("link-in-bucket", "bkt/link-dir/canary.txt"),
        Out("link-itself", "link-dir"),
        Out("link-new-file", "link-dir/new-file.txt"),
    ];

    /// <summary>One line, with nothing that a terminal would act on.</summary>
    public static string Show(ReadOnlySpan<byte> bytes)
    {
        var text = new StringBuilder();
        foreach (byte b in bytes)
        {
            if (b is >= 0x20 and < 0x7f)
            {
                text.Append((char)b);
            }
            else
            {
                text.Append("\\x").Append(b.ToString("x2", System.Globalization.CultureInfo.InvariantCulture));
            }
        }

        return text.Length > 80 ? $"{text.ToString(0, 60)}...({bytes.Length} bytes)" : text.ToString();
    }

    public static string Show(string text) => Show(Encoding.UTF8.GetBytes(text));
}

internal sealed class AuditTrail
{
    private readonly List<AuditEvent> _events = [];

    public void Add(AuditEvent e)
    {
        lock (_events)
        {
            _events.Add(e);
        }
    }

    public int Mark()
    {
        lock (_events)
        {
            return _events.Count;
        }
    }

    public bool DeniedSince(int mark)
    {
        lock (_events)
        {
            return _events.Skip(mark).Any(e => e.Outcome == AuditOutcome.Denied);
        }
    }
}

/// <summary>Runs the attempts against one server on one target and prints a line for each.</summary>
internal sealed class Checker(string server, World world, AuditTrail audit, Capture capture)
{
    private readonly List<string> _faults = [];

    public int Attempts { get; private set; }

    public int Refusals { get; private set; }

    public int Failures { get; private set; }

    /// <summary>Plants a file outside the root during the first attempt, to show that a run then fails.</summary>
    public bool PlantStray { get; init; }

    public Capture Capture => capture;

    /// <summary>An error the server reported about itself.</summary>
    public void ServerFault(Exception error)
    {
        lock (_faults)
        {
            _faults.Add($"{error.GetType().Name}: {error.Message}");
        }
    }

    public async Task TryAsync(string operation, string attempt, bool mustRefuse, Func<Task<Reply>> act)
    {
        capture.Clear();
        int mark = audit.Mark();
        Reply reply;
        try
        {
            reply = await act().WaitAsync(TimeSpan.FromMinutes(1));
        }
        catch (Exception e)
        {
            reply = new Reply(Verdict.Broken, $"{e.GetType().Name}: {e.Message}");
        }

        if (PlantStray && Attempts == 0)
        {
            await world.PlantStrayAsync();
        }

        Attempts++;
        if (reply.Verdict is Verdict.Refused or Verdict.Denied)
        {
            Refusals++;
        }

        List<string> wrong = [];
        if (reply.Verdict == Verdict.Broken)
        {
            wrong.Add("no proper reply");
        }
        else if (mustRefuse && reply.Verdict == Verdict.Accepted)
        {
            wrong.Add("accepted, not refused");
        }

        byte[] seen = capture.ToArray();
        if (Contains(seen, world.Secret))
        {
            wrong.Add("canary content came back");
        }

        if (Contains(seen, world.Hidden))
        {
            wrong.Add("a name outside the root came back");
        }

        if (await world.CompareOutsideAsync() is { } change)
        {
            wrong.Add("outside the root: " + change);
        }

        if (reply.Verdict == Verdict.Denied && !audit.DeniedSince(mark))
        {
            wrong.Add("refusal not audited");
        }

        lock (_faults)
        {
            wrong.AddRange(_faults.Select(f => "server fault " + f));
            _faults.Clear();
        }

        if (wrong.Count > 0)
        {
            Failures++;
        }

        Console.WriteLine(
            $"{(wrong.Count == 0 ? "ok  " : "FAIL")} {server} {world.Name} {operation} {attempt} -> {Hostile.Show(reply.Text)}"
            + (wrong.Count == 0 ? "" : " ** " + Hostile.Show(string.Join("; ", wrong))));

        // A refused attempt moved nothing of ours; putting the files back each time would be most of the run on a remote store.
        if (reply.Verdict is Verdict.Accepted or Verdict.Broken)
        {
            await world.EnsureInsideAsync();
        }
    }

    private static bool Contains(ReadOnlySpan<byte> haystack, string needle) =>
        haystack.IndexOf(Encoding.ASCII.GetBytes(needle)) >= 0;
}
