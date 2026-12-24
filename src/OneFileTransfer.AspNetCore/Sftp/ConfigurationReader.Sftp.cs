using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.IO;
using System.Net;
using System.Threading;
using RecursiveAI.OneFileTransfer.Limits;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Pkcs;
using RecursiveAI.OneFileTransfer.Sftp;
using RecursiveAI.OneSsh.Server;

namespace RecursiveAI.OneFileTransfer.AspNetCore.Configuration;

// Where a hosted SFTP server is set up; compiled only with the SFTP package.
internal sealed partial class ConfigurationReader
{
    internal const string HostKeyHint = "create a host key with: ssh-keygen -t ed25519 -N \"\" -f ssh_host_ed25519_key";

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
        int? maxPendingBytes = Number("maxPendingBytes", 1, int.MaxValue);
        int? reorderWindowBytes = Number("reorderWindowBytes", 0, int.MaxValue);
        int? maxReorderBytes = Number("maxReorderBytes", 0, int.MaxValue);
        bool? resume = settings.Bool("resumeInterruptedUploads");
        TimeSpan? idleTimeout = settings.Time("idleTimeout", Durations.LongestWait);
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
            MaxPendingBytes = maxPendingBytes ?? s.MaxPendingBytes,
            ReorderWindowBytes = reorderWindowBytes ?? s.ReorderWindowBytes,
            MaxReorderBytes = maxReorderBytes ?? s.MaxReorderBytes,
            ResumeInterruptedUploads = resume ?? s.ResumeInterruptedUploads,
            IdleTimeout = idleTimeout ?? s.IdleTimeout,
        };
    }

    // What the loader throws names the file, so none of it goes along: errors name the setting only.
    private ISigningKey ReadHostKey(SettingsObject entry)
    {
        string path = entry.Required("path");
        string? passphrase = entry.String("passphrase");
        entry.Done();
        try
        {
            return SftpHostKey.Load(FullPath(path), passphrase);
        }
        catch (Exception e) when (e is FileNotFoundException or DirectoryNotFoundException)
        {
            throw entry.Problem("path", "there is no file there, or it cannot be reached; " + HostKeyHint);
        }
        catch (UnauthorizedAccessException)
        {
            throw entry.Problem(
                "path", "the host key file cannot be read, or others than its owner have permissions on it (chmod 600)");
        }
        catch (IOException)
        {
            throw entry.Problem("path", "the host key file cannot be read");
        }
        catch (PkcsPasswordException)
        {
            throw passphrase is null
                ? entry.Problem("passphrase", "the host key is encrypted and needs its passphrase")
                : entry.Problem("passphrase", "the passphrase does not open the host key, or the file is damaged or uses an unsupported cipher");
        }
        catch (Exception e) when (e is not OutOfMemoryException)
        {
            throw entry.Problem("path", "not an OpenSSH private key file holding an Ed25519, ECDSA or RSA key");
        }
    }
}
