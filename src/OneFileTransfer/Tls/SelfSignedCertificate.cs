using System.Net;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using System.Text;

namespace RecursiveAI.OneFileTransfer.Tls;

/// <summary>
/// A self-signed certificate kept in two PEM files, for trying a server out and for private networks whose clients you set up
/// yourself. No client trusts it until told to, and a client told to accept any certificate instead can be impersonated:
/// give each client the certificate file (never the key) as something to trust, such as <c>curl --cacert</c>,
/// <c>aws --ca-bundle</c>, a client's trusted roots, or the system's trust store for a desktop. For a server on the
/// internet use a certificate from a certificate authority.
/// </summary>
public static class SelfSignedCertificate
{
    private const UnixFileMode Others = UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.GroupExecute
        | UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute;

    /// <summary>
    /// Reads the certificate and key in two PEM files, first making both if neither is there: RSA 2048, SHA-256, valid for a
    /// year, usable by a TLS server or client and for AS2. A new key file can be read by its owner only (mode 600 on Unix, an
    /// access list naming only the current user on Windows), and missing directories are made. Files that are there are never
    /// written to, so an expired certificate stays until both files are deleted.
    /// </summary>
    /// <param name="certificatePath">The certificate file, PEM. It is public: clients are given it.</param>
    /// <param name="keyPath">The private key file, unencrypted PKCS#8 PEM.</param>
    /// <param name="hostNames">
    /// The host names and IP addresses a new certificate is for, the first also being its subject name; <c>localhost</c>,
    /// <c>127.0.0.1</c> and <c>::1</c> when none are given. Not compared with a certificate that is already there.
    /// </param>
    /// <returns>The certificate with its key. It is the caller's to dispose, or a <see cref="TlsSettings"/>'s once given to one.</returns>
    /// <exception cref="ArgumentException">A path is empty, both name one file, or a host name is empty.</exception>
    /// <exception cref="InvalidDataException">
    /// Only one of the two files is there, or they do not hold a certificate and its key. Nothing is changed.
    /// </exception>
    /// <exception cref="UnauthorizedAccessException">
    /// On Unix, the key file is open to others than its owner; or a file cannot be read or made.
    /// </exception>
    /// <exception cref="IOException">A file cannot be read or made.</exception>
    public static X509Certificate2 LoadOrCreate(string certificatePath, string keyPath, params string[] hostNames)
    {
        ArgumentException.ThrowIfNullOrEmpty(certificatePath);
        ArgumentException.ThrowIfNullOrEmpty(keyPath);
        ArgumentNullException.ThrowIfNull(hostNames);
        foreach (string name in hostNames)
        {
            ArgumentException.ThrowIfNullOrEmpty(name, nameof(hostNames));
        }

        string certificateFile = Path.GetFullPath(certificatePath);
        string keyFile = Path.GetFullPath(keyPath);
        if (certificateFile == keyFile)
        {
            throw new ArgumentException("The certificate and the key need a file each.", nameof(keyPath));
        }

        if (!File.Exists(certificateFile) && !File.Exists(keyFile))
        {
            Create(certificateFile, keyFile, hostNames.Length > 0 ? hostNames : ["localhost", "127.0.0.1", "::1"]);
        }

        return Load(certificateFile, keyFile);
    }

    private static X509Certificate2 Load(string certificatePath, string keyPath)
    {
        bool hasCertificate = File.Exists(certificatePath);
        if (hasCertificate != File.Exists(keyPath))
        {
            (string there, string missing) = hasCertificate ? (certificatePath, keyPath) : (keyPath, certificatePath);
            throw new InvalidDataException(
                $"{there} is there and {missing} is not. Nothing has been written: restore the missing file, or delete the other to make a new pair.");
        }

        if (!OperatingSystem.IsWindows() && (File.GetUnixFileMode(keyPath) & Others) != 0)
        {
            throw new UnauthorizedAccessException($"The key file {keyPath} is open to others than its owner; remove their permissions (chmod 600).");
        }

        string certificate = File.ReadAllText(certificatePath);
        string key = File.ReadAllText(keyPath);
        try
        {
            return X509Certificate2.CreateFromPem(certificate, key);
        }
        catch (Exception e) when (e is CryptographicException or ArgumentException)
        {
            // The parser's own exception is not passed on: it is about the key.
            throw new InvalidDataException($"{certificatePath} and {keyPath} do not hold a certificate and its key. They have been left as they are.");
        }
    }

    private static void Create(string certificatePath, string keyPath, string[] hostNames)
    {
        using var key = RSA.Create(2048);
        var subject = new X500DistinguishedNameBuilder();
        subject.AddCommonName(hostNames[0]);
        var request = new CertificateRequest(subject.Build(), key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var names = new SubjectAlternativeNameBuilder();
        foreach (string name in hostNames)
        {
            if (IPAddress.TryParse(name, out IPAddress? address))
            {
                names.AddIpAddress(address);
            }
            else
            {
                names.AddDnsName(name);
            }
        }

        request.CertificateExtensions.Add(names.Build());
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, critical: true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, critical: true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.1"), new Oid("1.3.6.1.5.5.7.3.2")], critical: false));

        // Started a little in the past, for a client whose clock is behind.
        DateTimeOffset now = DateTimeOffset.UtcNow;
        using X509Certificate2 certificate = request.CreateSelfSigned(now.AddHours(-1), now.AddDays(365));
        Write(keyPath, key.ExportPkcs8PrivateKeyPem(), isPrivate: true);
        Write(certificatePath, certificate.ExportCertificatePem() + "\n", isPrivate: false);
    }

    // Written under another name and then moved, so that no one reads half a file and an existing one is never replaced.
    private static void Write(string path, string text, bool isPrivate)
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

        string temporary = Path.Join(directory, ".pem-" + RandomNumberGenerator.GetHexString(16));
        byte[] contents = Encoding.ASCII.GetBytes(text);
        try
        {
            using (FileStream file = CreateNew(temporary, isPrivate))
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
                // Another process got there first. Loading says whether what it left is a pair.
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(contents);
            File.Delete(temporary);
        }
    }

    private static FileStream CreateNew(string path, bool isPrivate)
    {
        if (OperatingSystem.IsWindows())
        {
            if (!isPrivate)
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
            UnixCreateMode = isPrivate ? mode : mode | UnixFileMode.GroupRead | UnixFileMode.OtherRead,
        });
    }
}
