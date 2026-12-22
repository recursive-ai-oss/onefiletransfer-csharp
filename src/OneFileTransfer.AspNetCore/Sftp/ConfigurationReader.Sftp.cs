using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.IO;
using System.Net;
using System.Security.Cryptography;
using System.Threading;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneFileTransfer.Sftp;
using RecursiveAI.OneSsh.Client;
using RecursiveAI.OneSsh.Server;

namespace RecursiveAI.OneFileTransfer.AspNetCore.Configuration;

// Where a hosted SFTP server is set up; compiled only with the SFTP package.
internal sealed partial class ConfigurationReader
{
    internal const string HostKeyHint = "create a host key with: ssh-keygen -t ed25519 -N \"\" -f ssh_host_ed25519_key";

    // An RSA key of 16384 bits is under 13 KiB.
    private const int MaxHostKeyFileBytes = 64 * 1024;

    private const UnixFileMode Others =
        UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.GroupExecute
        | UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute;

    public Func<SftpServerSettings, SftpServerSettings>? Sftp { get; private set; }

    /// <summary>The keys read for <see cref="Sftp"/>, which whoever runs the server disposes.</summary>
    public List<ISigningKey> HostKeys { get; } = [];

    private void ReadSftp(SettingsObject? settings)
    {
        if (settings is null)
        {
            return;
        }

        string? address = settings.String("address");
        IPAddress? listen = null;
        if (address is not null && !IPAddress.TryParse(address, out listen))
        {
            throw settings.Problem("address", "expected an IP address");
        }

        int? port = settings.Int("port");
        if (port is < 0 or > IPEndPoint.MaxPort)
        {
            throw settings.Problem("port", "expected a port number");
        }

        int? Number(string name, int minimum, int maximum) =>
            settings.Int(name) is not { } value ? null
            : value >= minimum && value <= maximum ? value
            : throw settings.Problem(name, "the number is out of range");

        int? maxVersion = Number("maxVersion", 3, 6);
        int? maxDataBytes = Number("maxDataBytes", 32 * 1024, 16 * 1024 * 1024);
        int? maxOpenHandles = Number("maxOpenHandles", 1, int.MaxValue);
        int? maxPendingRequests = Number("maxPendingRequests", 1, int.MaxValue);
        int? reorderWindowBytes = Number("reorderWindowBytes", 0, int.MaxValue);
        int? maxReorderBytes = Number("maxReorderBytes", 0, int.MaxValue);
        bool? resume = settings.Bool("resumeInterruptedUploads");
        TimeSpan? idleTimeout = settings.Time("idleTimeout");
        if (idleTimeout == TimeSpan.Zero)
        {
            throw settings.Problem("idleTimeout", "expected a duration longer than zero");
        }

        var keys = new List<SshHostKey>();
        var types = new HashSet<string>(StringComparer.Ordinal);
        foreach (SettingsObject entry in settings.Objects("hostKeys") ?? [])
        {
            ISigningKey signing = ReadHostKey(entry);
            HostKeys.Add(signing);
            var key = new SshHostKey(signing);
            if (!types.Add(key.PublicKey.TypeName))
            {
                throw entry.Problem("path", "there is already a host key of this type");
            }

            keys.Add(key);
        }

        settings.Done();
        Sftp = s => s with
        {
            EndPoint = new IPEndPoint(listen ?? s.EndPoint.Address, port ?? s.EndPoint.Port),
            HostKeys = [.. keys],
            MaxVersion = maxVersion ?? s.MaxVersion,
            MaxDataBytes = maxDataBytes ?? s.MaxDataBytes,
            MaxOpenHandles = maxOpenHandles ?? s.MaxOpenHandles,
            MaxPendingRequests = maxPendingRequests ?? s.MaxPendingRequests,
            ReorderWindowBytes = reorderWindowBytes ?? s.ReorderWindowBytes,
            MaxReorderBytes = maxReorderBytes ?? s.MaxReorderBytes,
            ResumeInterruptedUploads = resume ?? s.ResumeInterruptedUploads,
            IdleTimeout = idleTimeout ?? s.IdleTimeout,
        };
    }

    // Nothing here may repeat the file's name, its contents or the passphrase, and no inner exception goes along: an
    // exception from the file system names the file.
    private ISigningKey ReadHostKey(SettingsObject entry)
    {
        string path = entry.Required("path");
        string? passphrase = entry.String("passphrase");
        entry.Done();

        byte[]? contents = null;
        try
        {
            path = FullPath(path);
            if (!File.Exists(path))
            {
                throw entry.Problem("path", "there is no file there, or it cannot be reached; " + HostKeyHint);
            }

            using (FileStream file = File.OpenRead(path))
            {
                // Windows has no such bits; there the file's access list is the operator's to set.
                if (!OperatingSystem.IsWindows() && (File.GetUnixFileMode(file.SafeFileHandle) & Others) != 0)
                {
                    throw entry.Problem("path", "the host key file is accessible to others than its owner; remove their permissions (chmod 600)");
                }

                if (file.Length > MaxHostKeyFileBytes)
                {
                    throw entry.Problem("path", "not an OpenSSH private key file");
                }

                contents = new byte[file.Length];
                file.ReadExactly(contents);
            }

            return SshCredential.ReadPrivateKey(contents, passphrase);
        }
        catch (FileTransferConfigurationException)
        {
            throw;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            throw entry.Problem("path", "the host key file cannot be read");
        }
        catch (RecursiveAI.OneCrypto.Pkcs.PkcsPasswordException)
        {
            throw passphrase is null
                ? entry.Problem("passphrase", "the host key is encrypted and needs its passphrase")
                : entry.Problem("passphrase", "the passphrase does not open the host key, or the file is damaged or uses an unsupported cipher");
        }
        catch (Exception e) when (e is not OutOfMemoryException)
        {
            throw entry.Problem("path", "not an OpenSSH private key file holding an Ed25519, ECDSA or RSA key");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(contents);
        }
    }
}
