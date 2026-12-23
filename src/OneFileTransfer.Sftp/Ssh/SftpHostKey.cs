using System.Security.Cryptography;
using System.Text;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Pkcs;
using RecursiveAI.OneCrypto.Wire.Ssh;
using RecursiveAI.OneSsh;

namespace RecursiveAI.OneFileTransfer.Sftp;

/// <summary>A server's host key kept in a private key file.</summary>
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
            OwnerOnlyFile.Create(full, NewKeyFile());
        }

        return Load(full);
    }

    /// <summary>
    /// Reads the key in a file: OpenSSH's format, or PEM as OpenSSL writes it (PKCS #1, PKCS #8 and SEC 1, encrypted or not).
    /// On Unix, a file that others than its owner can get at is refused.
    /// </summary>
    /// <param name="path">The key file.</param>
    /// <param name="passphrase">The passphrase of an encrypted key.</param>
    /// <returns>The key. It is the caller's to keep or dispose.</returns>
    /// <exception cref="FileNotFoundException">There is no file.</exception>
    /// <exception cref="InvalidDataException">The file is not a private key, or is in a form that cannot be read.</exception>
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
            return SshKeyFile.Read(contents, passphrase);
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
        new($"The host key file {path} is not an Ed25519, ECDSA or RSA private key " +
            "that can be read; \"ssh-keygen -p -f <file>\" rewrites other forms in OpenSSH's format. It has been left as it is.");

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
}
