using System.Globalization;
using Microsoft.Win32.SafeHandles;

namespace RecursiveAI.OneFileTransfer.Stores;

// Short notes a protocol front end keeps with a pending multipart upload, so that what it learned from the requests outlasts a
// restart. They lie in the upload's directory and go when it goes. The store does not read what is in them.
//
// A part's note is named like the part, for its number and the MD5 of its content, so it can never be taken to describe other
// content.
public sealed partial class LocalFileStore
{
    private const int MaxMultipartNoteBytes = 4096;

    // Sets the note of the upload itself, or with a part the note of that part. A part that has since been replaced gets none.
    internal ValueTask SetMultipartNoteAsync(
        VirtualPath path, string uploadId, UploadPart? part, byte[] note, CancellationToken cancellationToken = default) => Run(() =>
    {
        ArgumentOutOfRangeException.ThrowIfGreaterThan(note.Length, MaxMultipartNoteBytes);
        lock (MultipartLock)
        {
            string directory = FindMultipart(path, uploadId).Directory;
            string name = "n";
            if (part is { } about)
            {
                if (!IsHex(about.ETag, 32) || AttributesOf(Path.Join(directory, PartName(about.Number, about.ETag))) is null)
                {
                    return;
                }

                name = PartNoteName(about.Number, about.ETag);
            }

            string temp = NewTempPath(Path.GetDirectoryName(directory)!);
            try
            {
                using (SafeFileHandle handle = OpenNewTemp(temp))
                {
                    RandomAccess.Write(handle, note, 0);
                }

                RequireWalked(temp);
                if (part is not null)
                {
                    foreach (string other in Directory.EnumerateFiles(directory, name[..7] + "*", AllEntries))
                    {
                        if (ReadPartNoteName(Path.GetFileName(other)) is not null)
                        {
                            File.Delete(other);
                        }
                    }
                }

                File.Move(temp, Path.Join(directory, name), overwrite: true);
            }
            finally
            {
                TryDelete(temp);
            }
        }
    }, cancellationToken);

    // The notes of an upload and of the parts it still has, or null when there is no such upload.
    internal ValueTask<MultipartNotes?> GetMultipartNotesAsync(VirtualPath path, string uploadId, CancellationToken cancellationToken = default) => Run(() =>
    {
        lock (MultipartLock)
        {
            string directory;
            try
            {
                directory = FindMultipart(path, uploadId).Directory;
            }
            catch (PathNotFoundException)
            {
                return null;
            }

            byte[]? upload = null;
            List<(int Number, string ETag, byte[] Note)> parts = [];
            foreach (FileInfo file in new DirectoryInfo(directory).EnumerateFiles("n*", AllEntries))
            {
                if (IsLink(file))
                {
                    continue;
                }

                if (file.Name == "n")
                {
                    upload = ReadNote(directory, file.FullName);
                }
                else if (ReadPartNoteName(file.Name) is var (number, etag)
                    && AttributesOf(Path.Join(directory, PartName(number, etag))) is not null
                    && ReadNote(directory, file.FullName) is { } note)
                {
                    parts.Add((number, etag, note));
                }
            }

            return new MultipartNotes(upload, parts);
        }
    }, cancellationToken);

    private byte[]? ReadNote(string directory, string file)
    {
        using SafeFileHandle handle = OpenPart(directory, file);
        long length = RandomAccess.GetLength(handle);
        if (length > MaxMultipartNoteBytes)
        {
            return null;
        }

        byte[] note = new byte[length];
        int read = 0;
        while (read < note.Length)
        {
            int got = RandomAccess.Read(handle, note.AsSpan(read), read);
            if (got == 0)
            {
                return null;
            }

            read += got;
        }

        return note;
    }

    private static string PartNoteName(int number, string etag) => string.Create(CultureInfo.InvariantCulture, $"n{number:d5}-{etag}");

    private static (int Number, string ETag)? ReadPartNoteName(string name) =>
        name.Length > 1 && name[0] == 'n' ? ReadPartName("p" + name[1..]) : null;
}

internal sealed record MultipartNotes(byte[]? Upload, IReadOnlyList<(int Number, string ETag, byte[] Note)> Parts);
