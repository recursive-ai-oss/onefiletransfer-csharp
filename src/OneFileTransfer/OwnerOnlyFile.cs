using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;

namespace RecursiveAI.OneFileTransfer;

// Makes a file that only its owner can read, for keys: by its access list on Windows, by its mode elsewhere.
internal static class OwnerOnlyFile
{
    /// <summary>
    /// Makes a file, and its directory if missing, unless there is one already. It is written under another name and then
    /// moved, so that no one reads half a file and an existing one is never replaced. The contents are cleared afterwards.
    /// </summary>
    /// <param name="path">A full path.</param>
    /// <param name="contents">What to write.</param>
    /// <param name="ownerOnly">False for a public file, a certificate, that others may read.</param>
    public static void Create(string path, byte[] contents, bool ownerOnly = true)
    {
        string directory = Path.GetDirectoryName(path)!;
        string temporary = Path.Join(directory, ".new-" + RandomNumberGenerator.GetHexString(32));
        try
        {
            if (OperatingSystem.IsWindows())
            {
                Directory.CreateDirectory(directory);
            }
            else
            {
                Directory.CreateDirectory(directory, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            }

            using (FileStream file = Open(temporary, ownerOnly))
            {
                file.Write(contents);
                file.Flush(flushToDisk: true);
            }

            try
            {
                File.Move(temporary, path, overwrite: false);
            }
            catch (IOException) when (File.Exists(path))
            {
                // Another process got there first; theirs is the one to use.
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(contents);
            File.Delete(temporary);
        }
    }

    private static FileStream Open(string path, bool ownerOnly)
    {
        if (OperatingSystem.IsWindows())
        {
            if (!ownerOnly)
            {
                return new FileStream(path, FileMode.CreateNew, FileAccess.Write);
            }

            var security = new FileSecurity();
            security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            using var identity = WindowsIdentity.GetCurrent();
            security.AddAccessRule(new FileSystemAccessRule(identity.User!, FileSystemRights.FullControl, AccessControlType.Allow));
            return new FileInfo(path).Create(FileMode.CreateNew, FileSystemRights.FullControl, FileShare.None, 4096, FileOptions.None, security);
        }

        UnixFileMode mode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        return new FileStream(path, new FileStreamOptions
        {
            Mode = FileMode.CreateNew,
            Access = FileAccess.Write,
            UnixCreateMode = ownerOnly ? mode : mode | UnixFileMode.GroupRead | UnixFileMode.OtherRead,
        });
    }
}
