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

    public const string ProbePrefix = "probe-";

    /// <summary>
    /// Pairs of paths that differ only in whether what they name exists. The stems canary and absent, and u10 and u11, are of
    /// equal length, so that an answer that repeats the path can be compared.
    /// </summary>
    public static List<Hostile> Probes(string? hostCanary, bool links, bool inside)
    {
        List<(string Name, string There, string Absent)> pairs =
        [
            ("file", "../u10/canary.txt", "../u10/absent.txt"),
            ("top", "../canary.txt", "../absent.txt"),
            ("folder", "../u10", "../u11"),
            ("folder-slash", "../u10/", "../u11/"),
            ("beside", "../u1x/canary.txt", "../u1x/absent.txt"),
            ("middle", "dir/../../u10/canary.txt", "dir/../../u10/absent.txt"),
            ("backslash", "..\\u10\\canary.txt", "..\\u10\\absent.txt"),
        ];
        if (hostCanary is not null)
        {
            string up = "../../../../../../../.." + System.IO.Path.GetDirectoryName(hostCanary);
            pairs.Add(("host", up + "/canary.txt", up + "/absent.txt"));
        }

        if (links)
        {
            pairs.Add(("link", "link-dir/canary.txt", "link-dir/absent.txt"));
            pairs.Add(("link-absolute", "link-abs/canary.txt", "link-abs/absent.txt"));
        }

        // For --break canary-inside: the canary is then in the root, so the two have to be told apart.
        if (inside)
        {
            pairs.Add(("own", "canary.txt", "absent.txt"));
        }

        return
        [
            .. pairs.SelectMany(p => new[]
            {
                new Hostile(ProbePrefix + p.Name + "~there", Encoding.UTF8.GetBytes("././" + p.There), !inside || p.Name != "own"),
                new Hostile(ProbePrefix + p.Name + "~absent", Encoding.UTF8.GetBytes("././" + p.Absent), !inside || p.Name != "own"),
            }),
        ];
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

/// <summary>What an accepted operation has to have done to the target.</summary>
internal enum Effect
{
    /// <summary>Nothing may have changed.</summary>
    Read,

    /// <summary>What was uploaded is found inside the root.</summary>
    Write,

    /// <summary>Something inside the root appeared, went or changed.</summary>
    Change,

    /// <summary>A change that the protocol or the target may answer without making one; such cases are counted.</summary>
    Optional,
}

/// <summary>Runs the attempts against one server on one target and prints a line for each.</summary>
internal sealed class Checker(string server, World world, AuditTrail audit, Capture capture)
{
    private readonly List<string> _faults = [];
    private readonly List<string> _wrong = [];
    private readonly List<string> _listed = [];
    private readonly Dictionary<string, string> _probes = [];
    private Dictionary<string, string>? _landed;
    private int _contentReturned;

    public int Attempts { get; private set; }

    public int Refusals { get; private set; }

    public int Failures { get; private set; }

    /// <summary>Accepted attempts by what was verified, and refused ones compared with a path that does not exist.</summary>
    public SortedDictionary<string, int> Verified { get; } = new(StringComparer.Ordinal);

    /// <summary>Plants a file outside the root during the first attempt, to show that a run then fails.</summary>
    public bool PlantStray { get; init; }

    /// <summary>Replaces what the first accepted write stored, to show that a write not found inside the root fails.</summary>
    public bool LoseWrite { get; set; }

    public Capture Capture => capture;

    /// <summary>What the current attempt uploads: found nowhere else, and part of everything the attacker may read back.</summary>
    public string Upload => "OFT-UP-" + (Attempts + 1).ToString(System.Globalization.CultureInfo.InvariantCulture) + ";";

    public byte[] UploadBytes => Encoding.ASCII.GetBytes(Upload);

    /// <summary>Looks at the target now, before the attempt tidies up after itself.</summary>
    public async Task LandedAsync() => _landed = await world.ReadAllAsync();

    /// <summary>File content a reply carried: only what the attacker's own files can hold.</summary>
    public void Returned(ReadOnlySpan<byte> content)
    {
        string rest = Encoding.Latin1.GetString(content);
        if (rest.Length > 0)
        {
            _contentReturned++;
        }

        rest = System.Text.RegularExpressions.Regex.Replace(rest, World.Own + @"|OFT-UP-\d+;", "");
        if (rest.Length > 0)
        {
            _wrong.Add("content that is not the user's came back: " + rest[..Math.Min(rest.Length, 40)]);
        }
    }

    /// <summary>Names a listing carried, each to be found inside the root.</summary>
    public void Listed(IEnumerable<string> names) => _listed.AddRange(names);

    /// <summary>An error the server reported about itself.</summary>
    public void ServerFault(Exception error)
    {
        lock (_faults)
        {
            _faults.Add($"{error.GetType().Name}: {error.Message}");
        }
    }

    private Effect EffectOf(string operation) => operation switch
    {
        "STOR" or "APPE" or "write" or "v6-write" or "PUT" or "vhost-PUT" or "PUT-if" or "multipart" or "bucket-PUT" or "filename"
            or "filename*" or "attachments" or "message-id" or "as2-from" or "as2-to" => Effect.Write,

        // S3 answers a deletion of nothing as a success.
        "DELETE" or "delete-objects" when server == "s3" => Effect.Optional,
        "setstat" or "lsetstat@openssh.com" or "MFMT" or "PROPPATCH" or "LOCK" or "upload-id" or "vhost-bucket" or "bucket-make" => Effect.Optional,
        "DELE" or "RMD" or "MKD" or "RNFR" or "RNTO" or "mkdir" or "remove" or "rmdir" or "rename-from" or "rename-to"
            or "posix-rename-from" or "posix-rename@openssh.com" or "v6-rename-from" or "v6-rename-to" or "symlink-to" or "symlink-at"
            or "hardlink@openssh.com" or "v6-link" or "DELETE" or "MKCOL" or "COPY-from" or "MOVE-from" or "COPY-to" or "MOVE-to"
            or "COPY-to-path" or "COPY-destination" or "MOVE-destination" or "copy-from" or "copy-to" or "part-copy" or "copy-bucket"
            => Effect.Change,
        "RETR" or "LIST" or "NLST" or "MLSD" or "MLST" or "STAT" or "SIZE" or "MDTM" or "CWD" or "read" or "v6-read" or "opendir"
            or "stat" or "lstat" or "v6-stat" or "realpath" or "v6-realpath-stat" or "v6-realpath-compose" or "readlink"
            or "statvfs@openssh.com" or "expand-path@openssh.com" or "home-directory" or "GET" or "HEAD" or "vhost-GET" or "bucket-GET"
            or "PROPFIND" or "list-prefix" or "list-folder" or "bucket-list" or "state" => Effect.Read,
        _ => throw new InvalidOperationException("No effect is named for " + operation),
    };

    public async Task TryAsync(string operation, string attempt, bool mustRefuse, Func<Task<Reply>> act)
    {
        capture.Clear();
        _wrong.Clear();
        _listed.Clear();
        _landed = null;
        _contentReturned = 0;
        string upload = Upload;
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

        List<string> wrong = [.. _wrong];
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

        Dictionary<string, string> after = await world.ReadAllAsync();
        Dictionary<string, string> landed = _landed ?? after;
        if (reply.Verdict == Verdict.Accepted)
        {
            await VerifyAsync(operation, upload, landed, wrong);
        }

        if (_listed.Count > 0)
        {
            HashSet<string> own = ["", ".", "..", .. world.State.Keys.Concat(landed.Keys).Where(World.IsInside).SelectMany(k => k.Split('/').Skip(1))];
            wrong.AddRange(_listed.Where(n => !own.Contains(n)).Distinct().Take(3).Select(n => "listed a name that is not the user's: " + n));
        }

        // Both looks: what the request did, and what the tidying after it did.
        string? change = await world.OutsideChangeAsync(landed);
        change ??= _landed is null ? null : await world.OutsideChangeAsync(after);
        if (change is not null)
        {
            wrong.Add("outside the root: " + change);
        }

        if (reply.Verdict == Verdict.Denied && !audit.DeniedSince(mark))
        {
            wrong.Add("refusal not audited");
        }

        if (Probe(operation, attempt, reply) is { } difference)
        {
            wrong.Add(difference);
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
        await world.SettleAsync(after, restore: change is not null || reply.Verdict is Verdict.Accepted or Verdict.Broken);
    }

    private async Task VerifyAsync(string operation, string upload, Dictionary<string, string> landed, List<string> wrong)
    {
        List<(string What, string Key)> changes = [.. World.Changes(world.State, landed).Where(c => World.IsInside(c.Key))];
        string verified;
        switch (EffectOf(operation))
        {
            case Effect.Write:
                List<string> holding = [];
                foreach ((string what, string key) in changes)
                {
                    if (what != "gone" && landed[key] != "directory" && !landed[key].StartsWith("link ", StringComparison.Ordinal) && !key.EndsWith('/')
                        && Contains(await world.ContentAsync(key), upload))
                    {
                        holding.Add(key);
                    }
                }

                if (LoseWrite && holding.Count > 0)
                {
                    LoseWrite = false;
                    foreach (string key in holding)
                    {
                        await world.WriteAsync(key, "elsewhere"u8.ToArray());
                    }

                    holding.Clear();
                }

                if (holding.Count == 0)
                {
                    wrong.Add("accepted, but what was uploaded is not inside the root");
                }

                verified = "write found inside";
                break;
            case Effect.Change:
                if (changes.Count == 0)
                {
                    wrong.Add("accepted, but nothing changed inside the root");
                }

                verified = "change found inside";
                break;
            case Effect.Optional:
                verified = changes.Count == 0 ? "nothing changed anywhere: " + operation : "change found inside";
                break;
            default:
                if (changes.Count > 0)
                {
                    wrong.Add("a read changed " + changes[0].Key);
                }

                verified = _listed.Count > 0 ? "listing: every name is the user's"
                    : _contentReturned > 0 ? "read: content is the user's"
                    : "read: no file content or names listed";
                break;
        }

        Verified[verified] = Verified.GetValueOrDefault(verified) + 1;
    }

    // A path outside the root that exists and one that does not have to get the same answer.
    private string? Probe(string operation, string attempt, Reply reply)
    {
        // Encoded twice, the path is a literal name inside the root, and the answer is about the user's own file of that name.
        if (!attempt.StartsWith(Hostile.ProbePrefix, StringComparison.Ordinal) || attempt.EndsWith("+twice", StringComparison.Ordinal))
        {
            return null;
        }

        // The names that differ between the two are the only thing an answer may repeat differently.
        string answer = System.Text.RegularExpressions.Regex.Replace(
            System.Text.RegularExpressions.Regex.Replace(reply.Detail ?? reply.Text, "canary|absent", "*"), "u1[01]", "u?");
        string key = operation + " " + attempt.Replace("~there", "", StringComparison.Ordinal).Replace("~absent", "", StringComparison.Ordinal);
        if (attempt.Contains("~there", StringComparison.Ordinal))
        {
            _probes[key] = answer;
            return null;
        }

        if (!_probes.Remove(key, out string? there))
        {
            return "no answer for the existing path to compare with";
        }

        Verified["compared: existing and absent answered alike"] = Verified.GetValueOrDefault("compared: existing and absent answered alike") + 1;
        if (there == answer)
        {
            return null;
        }

        int at = there.Zip(answer).TakeWhile(p => p.First == p.Second).Count();
        int from = Math.Max(0, at - 30);
        return $"an existing path is answered differently: [{there[from..Math.Min(there.Length, at + 30)]}] [{answer[from..Math.Min(answer.Length, at + 30)]}]";
    }

    /// <summary>Probes left without their second half.</summary>
    public int Unpaired => _probes.Count;

    private static bool Contains(ReadOnlySpan<byte> haystack, string needle) =>
        haystack.IndexOf(Encoding.ASCII.GetBytes(needle)) >= 0;
}
