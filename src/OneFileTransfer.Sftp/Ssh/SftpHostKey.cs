using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Pkcs;
using RecursiveAI.OneCrypto.Wire.Ssh;
using RecursiveAI.OneSsh.Client;

namespace RecursiveAI.OneFileTransfer.Sftp;

/// <summary>A server's host key kept in an OpenSSH private key file.</summary>
public static class SftpHostKey
{
    private const int MaxFileBytes = 64 * 1024;

    private const UnixFileMode Others = UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.GroupExecute
        | UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute;

    /// <summary>
    /// Reads the key in a file, first making one if there is no file: ECDSA on the P-256 curve, unencrypted, in OpenSSH's
    /// format. The new file can be read by its owner only (mode 600 on Unix, an access list naming only the current user on
    /// Windows), and missing directories above it are made. A file that is there is never written to.
    /// </summary>
    /// <param name="path">The key file.</param>
    /// <returns>The key. It is the caller's to keep or dispose.</returns>
    /// <exception cref="InvalidDataException">The file is there and is not a private key.</exception>
    /// <exception cref="PkcsPasswordException">The key is encrypted; read it with <see cref="Load"/>.</exception>
    /// <exception cref="UnauthorizedAccessException">The file is open to others than its owner, or cannot be read or made.</exception>
    /// <exception cref="IOException">The file cannot be read or made.</exception>
    public static ISigningKey LoadOrCreate(string path)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);
        string full = Path.GetFullPath(path);
        if (!File.Exists(full))
        {
            Create(full);
        }

        return Load(full);
    }

    /// <summary>Reads the key in a file. On Unix, a file that others than its owner can get at is refused.</summary>
    /// <param name="path">The key file.</param>
    /// <param name="passphrase">The passphrase of an encrypted key.</param>
    /// <returns>The key. It is the caller's to keep or dispose.</returns>
    /// <exception cref="FileNotFoundException">There is no file.</exception>
    /// <exception cref="InvalidDataException">The file is not a private key.</exception>
    /// <exception cref="PkcsPasswordException">The passphrase is missing or wrong.</exception>
    /// <exception cref="UnauthorizedAccessException">The file is open to others than its owner, or cannot be read.</exception>
    /// <exception cref="IOException">The file cannot be read.</exception>
    public static ISigningKey Load(string path, string? passphrase = null)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);
        byte[] contents;
        using (FileStream file = File.OpenRead(path))
        {
            if (!OperatingSystem.IsWindows() && (File.GetUnixFileMode(file.SafeFileHandle) & Others) != 0)
            {
                throw new UnauthorizedAccessException(
                    $"The host key file {path} is open to others than its owner; remove their permissions (chmod 600).");
            }

            if (file.Length > MaxFileBytes)
            {
                throw NotAKey(path);
            }

            contents = new byte[file.Length];
            file.ReadExactly(contents);
        }

        try
        {
            return SshCredential.ReadPrivateKey(contents, passphrase);
        }
        // A damaged file that is not encrypted is reported by the parser with the same exception as a missing passphrase.
        catch (Exception e) when (e is not (PkcsPasswordException { Status: not PkcsStatus.Malformed } or OutOfMemoryException))
        {
            throw NotAKey(path);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(contents);
        }
    }

    // The parser's own exception is not passed on: it may quote the file.
    private static InvalidDataException NotAKey(string path) =>
        new($"The host key file {path} is not an Ed25519, ECDSA or RSA private key. It has been left as it is.");

    private static void Create(string path)
    {
        string directory = Path.GetDirectoryName(path)!;
        if (OperatingSystem.IsWindows())
        {
            Directory.CreateDirectory(directory);
        }
        else
        {
            Directory.CreateDirectory(directory, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }

        // Written under another name and then moved, so that no one reads half a key and an existing file is never replaced.
        string temporary = Path.Join(directory, ".host-key-" + RandomNumberGenerator.GetHexString(16));
        byte[] contents = NewKeyFile();
        try
        {
            using (FileStream file = CreatePrivate(temporary))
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
                // Another process made the key first; theirs is the one to use.
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(contents);
            File.Delete(temporary);
        }
    }

    private static byte[] NewKeyFile()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] encoded = key.ExportPkcs8PrivateKey();
        try
        {
            using PrivateKeyInfo info = PrivateKeyInfo.Parse(encoded);
            return Encoding.ASCII.GetBytes(SshPrivateKey.Create(info, "host key", default, null).ToPem());
        }
        finally
        {
            CryptographicOperations.ZeroMemory(encoded);
        }
    }

    private static FileStream CreatePrivate(string path)
    {
        if (OperatingSystem.IsWindows())
        {
            var security = new FileSecurity();
            security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            using var identity = WindowsIdentity.GetCurrent();
            security.AddAccessRule(new FileSystemAccessRule(identity.User!, FileSystemRights.FullControl, AccessControlType.Allow));
            return new FileInfo(path).Create(FileMode.CreateNew, FileSystemRights.FullControl, FileShare.None, 4096, FileOptions.None, security);
        }

        return new FileStream(path, new FileStreamOptions
        {
            Mode = FileMode.CreateNew,
            Access = FileAccess.Write,
            UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite,
        });
    }
}
