using System.Globalization;
using System.Linq;
using System.Text;
using RecursiveAI.OneFileTransfer.Stores;

namespace RecursiveAI.OneFileTransfer.S3;

// The local disk target keeps a pending multipart upload across restarts, so what this server learned about it is kept there
// too: the algorithm named when it was created and the checksum of each part. Without them a checksum of the whole object could
// not be verified afterwards. The other built-in targets forget the upload itself on a restart, so have nothing to keep.
public sealed partial class S3RequestHandler
{
    // Before the first use of an upload this process does not know.
    private async ValueTask RecallAsync(S3Request request, VirtualPath path, string id)
    {
        User user = request.Session.User;
        if (user.Store is LocalFileStore store && !_uploads.IsLoaded(id)
            && await store.GetMultipartNotesAsync(user.Root.Combine(path), id, request.Aborted).ConfigureAwait(false) is { } notes)
        {
            _uploads.Restore(
                id,
                user.Name,
                notes.Upload is null ? null : SavedUpload.Read(notes.Upload),
                notes.Parts.Select(p => (p.Number, SavedPart.Read(p.ETag, p.Note))));
        }
    }

    private static async ValueTask KeepAsync(S3Request request, VirtualPath path, string id, UploadPart? part, byte[] note)
    {
        User user = request.Session.User;
        if (user.Store is LocalFileStore store)
        {
            _ = await InUploadAsync(async () =>
            {
                await store.SetMultipartNoteAsync(user.Root.Combine(path), id, part, note, request.Aborted).ConfigureAwait(false);
                return true;
            }).ConfigureAwait(false);
        }
    }
}

// What the creation request of an upload said, as lines: algorithm, type, modification time, when (in ticks).
internal sealed record SavedUpload(string? Algorithm, string? Type, string? ModificationTime, DateTimeOffset Initiated)
{
    public byte[] Write() => Encoding.UTF8.GetBytes(string.Create(
        CultureInfo.InvariantCulture, $"{Algorithm}\n{Type}\n{ModificationTime}\n{Initiated.UtcTicks}"));

    // Null for a note that is not one of these, as a write cut short by a crash may leave.
    public static SavedUpload? Read(byte[] note)
    {
        string[] lines = Encoding.UTF8.GetString(note).Split('\n');
        if (lines.Length != 4 || Ticks(lines[3]) is not { } initiated)
        {
            return null;
        }

        string? algorithm = Array.IndexOf(Checksum.Algorithms, lines[0]) >= 0 ? lines[0] : null;
        string? type = algorithm is not null && MultipartChecksums.Supports(algorithm, lines[1]) ? lines[1] : null;
        return new(algorithm, type, lines[2].Length > 0 ? lines[2] : null, initiated);
    }

    internal static DateTimeOffset? Ticks(string text) =>
        long.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out long ticks) && ticks <= DateTimeOffset.MaxValue.Ticks
            ? new DateTimeOffset(ticks, TimeSpan.Zero)
            : null;
}

// The checksums of a part, as lines: when (in ticks), then "algorithm base64" for each.
internal static class SavedPart
{
    public static byte[] Write(IReadOnlyDictionary<string, byte[]> digests, DateTimeOffset modified)
    {
        var note = new StringBuilder().Append(modified.UtcTicks);
        foreach ((string algorithm, byte[] digest) in digests)
        {
            note.Append('\n').Append(algorithm).Append(' ').Append(Convert.ToBase64String(digest));
        }

        return Encoding.UTF8.GetBytes(note.ToString());
    }

    // What cannot be read is left out, so it is not trusted.
    public static PartChecksums Read(string etag, byte[] note)
    {
        string[] lines = Encoding.UTF8.GetString(note).Split('\n');
        Dictionary<string, byte[]> digests = new(StringComparer.Ordinal);
        foreach (string line in lines.Skip(1))
        {
            string[] pair = line.Split(' ');
            int length = pair[0] switch { "crc32" or "crc32c" => 4, "crc64nvme" => 8, "sha1" => 20, "sha256" => 32, _ => 0 };
            byte[] digest = new byte[length];
            if (length != 0 && pair.Length == 2 && Convert.TryFromBase64String(pair[1], digest, out int written) && written == length)
            {
                digests[pair[0]] = digest;
            }
        }

        return new(etag, digests, SavedUpload.Ticks(lines[0]) ?? DateTimeOffset.UnixEpoch);
    }
}
