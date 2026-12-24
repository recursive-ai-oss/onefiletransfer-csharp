using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using RecursiveAI.OneFileTransfer.As2;
using RecursiveAI.OneFileTransfer.Ftp;
using RecursiveAI.OneFileTransfer.Limits;
using RecursiveAI.OneFileTransfer.S3;
using RecursiveAI.OneFileTransfer.Stores;
using RecursiveAI.OneFileTransfer.Tls;
using RecursiveAI.OneFileTransfer.Users;
using RecursiveAI.OneFileTransfer.WebDav;

namespace RecursiveAI.OneFileTransfer.AspNetCore.Configuration;

/// <summary>What the <c>as2</c> object holds: who this side is, who it exchanges with, and the other settings.</summary>
internal sealed record As2Configuration(
    As2Identity Identity, IReadOnlyList<As2Partner> Partners, string? StateDirectory, Func<As2ServerSettings, As2ServerSettings> Apply);

/// <summary>What the configuration says, read and checked in one pass at startup.</summary>
internal sealed partial class ConfigurationReader
{
    private readonly string _contentRoot;

    private ConfigurationReader(string contentRoot) => _contentRoot = contentRoot;

    public Dictionary<string, Storage> Targets { get; } = new(StringComparer.Ordinal);

    public StaticUserProvider? Users { get; private set; }

    public TransferLimits Limits { get; private set; } = new();

    /// <summary>Null when not configured, which leaves the host's default.</summary>
    public List<string>? TemporaryUploadSuffixes { get; private set; }

    public Func<S3ServerSettings, S3ServerSettings> S3 { get; private set; } = static settings => settings;

    public Func<WebDavSettings, WebDavSettings> WebDav { get; private set; } = static settings => settings;

    public As2Configuration? As2 { get; private set; }

    public Func<FtpServerSettings, FtpServerSettings>? Ftp { get; private set; }

    /// <summary>Reads the configuration.</summary>
    /// <param name="root">The file transfer object.</param>
    /// <param name="path">Its key, used to name settings in errors.</param>
    /// <param name="contentRoot">Where relative file and directory names start.</param>
    /// <param name="added">Storage targets the application defines in code; they replace configured ones of the same name.</param>
    public static ConfigurationReader Read(
        Microsoft.Extensions.Configuration.IConfiguration root, string path, string contentRoot, IReadOnlyDictionary<string, Storage> added)
    {
        var reader = new ConfigurationReader(contentRoot);
        var settings = new SettingsObject(root, path);
        reader.ReadStorage(settings.Object("storage"));
        foreach ((string name, Storage storage) in added)
        {
            reader.Targets[name] = storage;
        }

        reader.ReadUsers(settings);
        reader.ReadLimits(settings.Object("limits"));
        reader.ReadTemporaryUploadSuffixes(settings);
        reader.ReadS3(settings.Object("s3"));
        reader.ReadWebDav(settings.Object("webDav"));
        reader.ReadAs2(settings.Object("as2"));
        reader.ReadFtp(settings.Object("ftp"));
        reader.ReadSftp(settings.Object("sftp"));
        settings.Done();
        return reader;
    }

    private string FullPath(string path) => System.IO.Path.GetFullPath(path, _contentRoot);

    // Turns what a constructor or file loader throws into an error that names the setting. The inner message is kept only
    // where it cannot quote a secret.
    private static T Load<T>(SettingsObject settings, string name, string reason, Func<T> load)
    {
        try
        {
            return load();
        }
        catch (Exception e) when (e is ArgumentException or IOException or UnauthorizedAccessException or CryptographicException
            or FormatException or NotSupportedException or PermissionDeniedException)
        {
            throw settings.Problem(name, reason);
        }
    }

    private void ReadStorage(SettingsObject? storage)
    {
        if (storage is null)
        {
            return;
        }

        foreach (string name in storage.Names.ToList())
        {
            SettingsObject target = storage.Object(name)!;
            Targets[name] = ReadTarget(target);
            target.Done();
        }
    }

    private Storage ReadTarget(SettingsObject target)
    {
        string type = target.Required("type");
        string? prefix = target.String("prefix");
        const string Invalid = "the storage target cannot be set up from these settings; check names, the prefix and the credentials";
        switch (type.ToUpperInvariant())
        {
            case "MEMORY":
                long capacity = target.Long("capacityBytes") ?? MemoryFileStore.DefaultCapacityBytes;
                return Load(target, "type", Invalid, () => Storage.Memory(prefix ?? "{user}", capacity));

            case "LOCAL":
                string directory = FullPath(target.Required("directory"));
                return Load(target, "directory", "not a usable directory", () => Storage.Local(directory, prefix));

            case "S3":
                {
                    string bucket = target.Required("bucket");
                    string? keyId = target.String("accessKeyId");
                    string? secret = target.String("secretAccessKey");
                    string? token = target.String("sessionToken");
                    if (keyId is null != secret is null || (token is not null && keyId is null))
                    {
                        throw target.Problem("accessKeyId", "accessKeyId and secretAccessKey come together");
                    }

                    var settings = new S3ClientSettings
                    {
                        Endpoint = target.Url("endpoint"),
                        Region = target.String("region"),
                        Addressing = target.Choice<S3AddressingStyle>("addressing") ?? default,
                        AllowInsecureHttp = target.Bool("allowInsecureHttp") ?? false,
                        Credentials = keyId is null
                            ? null
                            : Load(target, "accessKeyId", "not usable credentials", () => AwsCredentialProviders.Static(keyId, secret!, token)),
                    };
                    return Load(target, "bucket", Invalid, () => Storage.S3(bucket, prefix, settings));
                }

            case "AZUREBLOB":
                {
                    string container = target.Required("container");
                    var settings = new AzureBlobClientSettings
                    {
                        AccountName = target.String("accountName"),
                        ConnectionString = target.String("connectionString"),
                        Endpoint = target.Url("endpoint"),
                        AllowInsecureHttp = target.Bool("allowInsecureHttp") ?? false,
                    };
                    return Load(target, "container", Invalid, () => Storage.AzureBlob(container, prefix, settings));
                }

            case "GCS":
                {
                    string bucket = target.Required("bucket");
                    string? file = target.String("credentialsFile");
                    var settings = new GcsClientSettings
                    {
                        Endpoint = target.Url("endpoint"),
                        AllowInsecureHttp = target.Bool("allowInsecureHttp") ?? false,
                        Credentials = file is null
                            ? null
                            : Load(target, "credentialsFile", "not a readable Google credentials file",
                                () => GoogleCredentialProviders.FromJson(File.ReadAllText(FullPath(file)))),
                    };
                    return Load(target, "bucket", Invalid, () => Storage.Gcs(bucket, prefix, settings));
                }

            default:
                throw target.Problem("type", "expected one of local, memory, s3, azureBlob, gcs");
        }
    }

    // The same shape as the JSON users file of the core library, under the same names.
    private void ReadUsers(SettingsObject root)
    {
        string? file = root.String("usersFile");
        List<SettingsObject>? users = root.Objects("users");
        List<SettingsObject>? authorities = root.Objects("certificateAuthorities");
        if (file is not null)
        {
            if (users is not null || authorities is not null)
            {
                throw root.Problem("usersFile", "users are either in a file or in the configuration, not both");
            }

            try
            {
                Users = StaticUserProvider.FromJsonFile(FullPath(file), Targets);
            }
            catch (UserConfigurationException e)
            {
                // Its message names the place in the file and never quotes it.
                throw root.Problem("usersFile", e.Message.TrimEnd('.'), e);
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException)
            {
                throw root.Problem("usersFile", "the file cannot be read", e);
            }

            return;
        }

        if (users is null)
        {
            if (authorities is not null)
            {
                throw root.Problem("certificateAuthorities", "there are no users to use them");
            }

            return;
        }

        var configuration = new UsersConfiguration
        {
            Users = [.. users.Select(ReadUser)],
            CertificateAuthorities = authorities?.Select(ReadAuthority).ToList(),
        };
        try
        {
            Users = StaticUserProvider.FromConfiguration(configuration, Targets);
        }
        catch (UserConfigurationException e)
        {
            // From the core loader's $.users[0].name to the configuration key users:0:name.
            string key = e.JsonPath is { Length: > 2 } place
                ? place[2..].Replace("[", ":", StringComparison.Ordinal).Replace("]", "", StringComparison.Ordinal)
                    .Replace('.', ':')
                : "users";
            throw root.Problem(key, e.Message.TrimEnd('.'), e);
        }
    }

    private static UserConfiguration ReadUser(SettingsObject user)
    {
        var result = new UserConfiguration
        {
            Name = user.String("name"),
            PasswordHash = user.String("passwordHash"),
            Password = user.String("password"),
            AccessKeys = user.Objects("accessKeys")?.Select(key =>
            {
                var accessKey = new AccessKeyConfiguration
                {
                    AccessKeyId = key.String("accessKeyId"),
                    SecretAccessKey = key.String("secretAccessKey"),
                };
                key.Done();
                return accessKey;
            }).ToList(),
            AuthorizedKeys = user.Strings("authorizedKeys"),
            Certificates = user.Objects("certificates")?.Select(certificate =>
            {
                var match = new CertificateConfiguration
                {
                    Sha256 = certificate.String("sha256"),
                    Authority = certificate.String("authority"),
                    Subject = certificate.String("subject"),
                    DnsName = certificate.String("dnsName"),
                    Email = certificate.String("email"),
                    Uri = certificate.String("uri"),
                };
                certificate.Done();
                return (CertificateConfiguration?)match;
            }).ToList(),
            Storage = user.String("storage"),
            Directory = user.String("directory"),
            Permissions = user.Strings("permissions"),
            QuotaBytes = user.Long("quotaBytes"),
            Enabled = user.Bool("enabled") ?? true,
        };
        user.Done();
        return result;
    }

    private CertificateAuthorityConfiguration ReadAuthority(SettingsObject authority)
    {
        string? file = authority.String("certificateFile");
        var result = new CertificateAuthorityConfiguration
        {
            Name = authority.String("name"),
            CertificateFile = string.IsNullOrEmpty(file) ? file : FullPath(file),
            Revocation = authority.String("revocation"),
            RevokedCertificates = authority.Strings("revokedCertificates"),
        };
        authority.Done();
        return result;
    }

    private void ReadLimits(SettingsObject? settings)
    {
        if (settings is null)
        {
            return;
        }

        var d = new TransferLimits();

        int Count(string name, int fallback) =>
            settings.Int(name) is not { } value ? fallback : value > 0 ? value : throw settings.Problem(name, "expected a positive number");
        long Size(string name, long fallback) =>
            settings.Long(name) is not { } value ? fallback : value >= 0 ? value : throw settings.Problem(name, "expected a number that is not negative");
        TimeSpan Duration(string name, TimeSpan fallback, TimeSpan? longest = null) => settings.Time(name, longest) ?? fallback;
        TimeSpan Wait(string name, TimeSpan fallback) => Duration(name, fallback, Durations.LongestWait);
        TimeSpan Period(string name, TimeSpan fallback) => Duration(name, fallback, Durations.LongestPeriod);

        Limits = d with
        {
            MaxConnections = Count("maxConnections", d.MaxConnections),
            MaxConnectionsPerAddress = Count("maxConnectionsPerAddress", d.MaxConnectionsPerAddress),
            MaxSessionsPerUser = Count("maxSessionsPerUser", d.MaxSessionsPerUser),
            MaxOpenTransfersPerSession = Count("maxOpenTransfersPerSession", d.MaxOpenTransfersPerSession),
            MaxLoginFailuresPerAddress = Count("maxLoginFailuresPerAddress", d.MaxLoginFailuresPerAddress),
            MaxLoginFailuresPerUser = Count("maxLoginFailuresPerUser", d.MaxLoginFailuresPerUser),
            MaxConcurrentLoginsPerAddress = Count("maxConcurrentLoginsPerAddress", d.MaxConcurrentLoginsPerAddress),
            LoginBackoff = Period("loginBackoff", d.LoginBackoff),
            MaxLoginBackoff = Period("maxLoginBackoff", d.MaxLoginBackoff),
            MaxUserLoginBackoff = Period("maxUserLoginBackoff", d.MaxUserLoginBackoff),
            LoginFailureMemory = Period("loginFailureMemory", d.LoginFailureMemory),
            MaxUserNameLength = Count("maxUserNameLength", d.MaxUserNameLength),
            MaxFileBytes = Size("maxFileBytes", d.MaxFileBytes),
            MaxListPageSize = Count("maxListPageSize", d.MaxListPageSize),
            MaxListEntries = Count("maxListEntries", d.MaxListEntries),
            MaxPendingUploadsPerUser = Count("maxPendingUploadsPerUser", d.MaxPendingUploadsPerUser),
            MaxPartsPerUpload = Count("maxPartsPerUpload", d.MaxPartsPerUpload),
            QuotaRecountInterval = Duration("quotaRecountInterval", d.QuotaRecountInterval),
            MaxCommandBytes = Count("maxCommandBytes", d.MaxCommandBytes),
            MaxRequestHeaderBytes = Count("maxRequestHeaderBytes", d.MaxRequestHeaderBytes),
            MaxRequestDocumentBytes = Count("maxRequestDocumentBytes", d.MaxRequestDocumentBytes),
            LoginTimeout = Wait("loginTimeout", d.LoginTimeout),
            IdleTimeout = Wait("idleTimeout", d.IdleTimeout),
            MaxRequestHeaders = Count("maxRequestHeaders", d.MaxRequestHeaders),
            RequestHeaderTimeout = Wait("requestHeaderTimeout", d.RequestHeaderTimeout),
            MinRequestBodyBytesPerSecond = (int)Math.Min(Size("minRequestBodyBytesPerSecond", d.MinRequestBodyBytesPerSecond), int.MaxValue),
            RequestBodyGracePeriod = Wait("requestBodyGracePeriod", d.RequestBodyGracePeriod),
            MaxUnreadBodyBytes = Size("maxUnreadBodyBytes", d.MaxUnreadBodyBytes),
        };
        settings.Done();
    }

    private void ReadTemporaryUploadSuffixes(SettingsObject settings)
    {
        const string Name = "temporaryUploadSuffixes";
        if (settings.Strings(Name) is not { } suffixes)
        {
            return;
        }

        if (suffixes.Any(suffix => suffix.Length == 0 || suffix.Contains('/', StringComparison.Ordinal)))
        {
            throw settings.Problem(Name, "expected endings of file names, not empty and without '/'");
        }

        TemporaryUploadSuffixes = suffixes;
    }

    private void ReadS3(SettingsObject? settings)
    {
        if (settings is null)
        {
            return;
        }

        string? baseHostName = settings.String("baseHostName");
        string? region = settings.String("region");
        TimeSpan? skew = settings.Time("maxClockSkew");
        int? documents = settings.Int("maxRequestDocumentBytes");
        int? elements = Positive(settings, "maxRequestDocumentElements");
        int? tags = settings.Int("contentTagCacheEntries");
        bool? sandbox = settings.Bool("sandboxObjects");
        settings.Done();
        if (documents <= 0)
        {
            throw settings.Problem("maxRequestDocumentBytes", "expected a positive number");
        }

        if (tags < 0)
        {
            throw settings.Problem("contentTagCacheEntries", "expected a number that is not negative");
        }

        S3 = s => s with
        {
            BaseHostName = baseHostName ?? s.BaseHostName,
            Region = region is { Length: > 0 } ? region : s.Region,
            MaxClockSkew = skew ?? s.MaxClockSkew,
            MaxRequestDocumentBytes = documents ?? s.MaxRequestDocumentBytes,
            MaxRequestDocumentElements = elements ?? s.MaxRequestDocumentElements,
            ContentTagCacheEntries = tags ?? s.ContentTagCacheEntries,
            SandboxObjects = sandbox ?? s.SandboxObjects,
        };
    }

    private void ReadWebDav(SettingsObject? settings)
    {
        if (settings is null)
        {
            return;
        }

        string? realm = settings.String("realm");
        bool? plaintext = settings.Bool("allowBasicOverPlaintext");
        TimeSpan? cache = settings.Time("credentialCacheLifetime");
        bool? infinite = settings.Bool("allowInfiniteDepth");
        TimeSpan? lockTimeout = settings.Time("maxLockTimeout", Durations.LongestPeriod);
        int? userLocks = settings.Int("maxLocksPerUser");
        int? locks = settings.Int("maxLocks");
        int? resourceLocks = Positive(settings, "maxLocksPerResource");
        int? owner = Positive(settings, "maxLockOwnerCharacters");
        int? names = Positive(settings, "maxRequestedPropertyNameCharacters");
        long? discovery = settings.Long("maxLockDiscoveryCharacters");
        long? userProperties = settings.Long("maxPropertyBytesPerUser");
        long? properties = settings.Long("maxPropertyBytes");
        settings.Done();
        WebDav = s => s with
        {
            Realm = realm ?? s.Realm,
            AllowBasicOverPlaintext = plaintext ?? s.AllowBasicOverPlaintext,
            CredentialCacheLifetime = cache ?? s.CredentialCacheLifetime,
            AllowInfiniteDepth = infinite ?? s.AllowInfiniteDepth,
            MaxLockTimeout = lockTimeout ?? s.MaxLockTimeout,
            MaxLocksPerUser = userLocks ?? s.MaxLocksPerUser,
            MaxLocks = locks ?? s.MaxLocks,
            MaxLocksPerResource = resourceLocks ?? s.MaxLocksPerResource,
            MaxLockOwnerCharacters = owner ?? s.MaxLockOwnerCharacters,
            MaxRequestedPropertyNameCharacters = names ?? s.MaxRequestedPropertyNameCharacters,
            MaxLockDiscoveryCharacters = discovery ?? s.MaxLockDiscoveryCharacters,
            MaxPropertyBytesPerUser = userProperties ?? s.MaxPropertyBytesPerUser,
            MaxPropertyBytes = properties ?? s.MaxPropertyBytes,
        };
    }

    private void ReadAs2(SettingsObject? settings)
    {
        if (settings is null)
        {
            return;
        }

        SettingsObject identity = settings.Object("identity") ?? throw settings.Problem("identity", "a value is required");
        string name = identity.Required("name");
        List<As2KeyPair> keys = (identity.Objects("certificates") ?? []).Select(ReadKeyPair).ToList();
        if (keys.Count == 0)
        {
            throw identity.Problem("certificates", "at least one certificate with its private key is required");
        }

        string? mail = identity.String("mailAddress");
        identity.Done();
        var own = new As2Identity { Name = name, Keys = keys };
        if (mail is not null)
        {
            own = own with { MailAddress = mail };
        }

        List<As2Partner> partners = (settings.Objects("partners") ?? []).Select(ReadPartner).ToList();
        if (partners.Count == 0)
        {
            throw settings.Problem("partners", "at least one partner is required");
        }

        if (partners.Select(static p => p.Name).Distinct(StringComparer.Ordinal).Count() != partners.Count)
        {
            throw settings.Problem("partners", "two partners have the same name");
        }

        string? inbound = settings.String("inboundDirectory");
        bool? overwrite = settings.Bool("overwriteExisting");
        int? attempts = Positive(settings, "receiptDeliveryAttempts");
        TimeSpan? retry = settings.Time("receiptRetryDelay", Durations.LongestWait);
        TimeSpan? timeout = settings.Time("receiptDeliveryTimeout", Durations.LongestWait);
        int? pending = Positive(settings, "maxPendingReceipts");
        string? spool = settings.String("spoolDirectory");
        string? state = settings.String("stateDirectory");
        long? message = settings.Long("maxMessageBytes");
        long? unverified = settings.Long("maxUnverifiedBytes");
        long? fromOne = settings.Long("maxUnverifiedBytesPerAddress");
        TimeSpan? receive = settings.Time("maxReceiveTime", Durations.LongestWait);
        foreach ((string key, long? value) in new[]
        {
            ("maxMessageBytes", message), ("maxUnverifiedBytes", unverified), ("maxUnverifiedBytesPerAddress", fromOne),
        })
        {
            if (value is <= 0)
            {
                throw settings.Problem(key, "expected a positive number");
            }
        }

        settings.Done();
        As2 = new As2Configuration(own, partners, state is { Length: > 0 } ? FullPath(state) : null, s => s with
        {
            InboundDirectory = inbound ?? s.InboundDirectory,
            OverwriteExisting = overwrite ?? s.OverwriteExisting,
            ReceiptDeliveryAttempts = attempts ?? s.ReceiptDeliveryAttempts,
            ReceiptRetryDelay = retry ?? s.ReceiptRetryDelay,
            ReceiptDeliveryTimeout = timeout ?? s.ReceiptDeliveryTimeout,
            MaxPendingReceipts = pending ?? s.MaxPendingReceipts,
            Processing = s.Processing with
            {
                SpoolDirectory = spool is null ? s.Processing.SpoolDirectory : FullPath(spool),
                Limits = s.Processing.Limits with
                {
                    MaxMessageBytes = message ?? s.Processing.Limits.MaxMessageBytes,
                    MaxUnverifiedBytes = unverified ?? s.Processing.Limits.MaxUnverifiedBytes,
                    MaxUnverifiedBytesPerAddress = fromOne ?? s.Processing.Limits.MaxUnverifiedBytesPerAddress,
                    MaxReceiveTime = receive ?? s.Processing.Limits.MaxReceiveTime,
                },
            },
        });
    }

    private static int? Positive(SettingsObject settings, string name) =>
        settings.Int(name) is not { } value ? null : value > 0 ? value : throw settings.Problem(name, "expected a positive number");

    private As2KeyPair ReadKeyPair(SettingsObject settings)
    {
        // A PKCS#12 file is loaded by AS2 itself, which needs its key exportable where a server certificate does not.
        if (settings.String("thumbprint") is null && settings.String("keyPath") is null && settings.String("path") is { } file
            && !IsPemName(file))
        {
            string full = FullPath(file);
            string? password = settings.String("password");
            settings.Done();
            return Load(settings, "path", "not a readable AS2 certificate with its RSA or ECDSA private key, or the password is wrong",
                () => As2KeyPair.FromPkcs12File(full, password));
        }

        X509Certificate2 certificate = ReadServerCertificate(settings, out X509Certificate2Collection? intermediates);
        foreach (X509Certificate2 intermediate in intermediates ?? [])
        {
            intermediate.Dispose();
        }

        settings.Done();
        return Load(settings, "path", "AS2 needs an RSA or ECDSA certificate with its private key", () => new As2KeyPair(certificate));
    }

    private As2Partner ReadPartner(SettingsObject settings)
    {
        var partner = new As2Partner
        {
            Name = settings.Required("name"),
            SigningCertificates = ReadCertificates(settings, "signingCertificates") ?? [],
        };
        List<X509Certificate2>? encryption = ReadCertificates(settings, "encryptionCertificates");
        string? userName = settings.String("userName");
        List<string>? receiptUrls = settings.Strings("receiptDeliveryUrls");
        Uri? url = settings.Url("url");
        Uri? receiptUrl = settings.Url("asynchronousReceiptUrl");
        bool? sign = settings.Bool("sign");
        bool? encrypt = settings.Bool("encrypt");
        As2Compression? compression = settings.Choice<As2Compression>("compression");
        As2DigestAlgorithm? digest = settings.Choice<As2DigestAlgorithm>("digest");
        As2ContentCipher? cipher = settings.Choice<As2ContentCipher>("cipher");
        As2KeyTransport? keyTransport = settings.Choice<As2KeyTransport>("keyTransport");
        As2ReceiptRequest? receipt = settings.Choice<As2ReceiptRequest>("receipt");
        bool? requireSigned = settings.Bool("requireSigned");
        bool? requireEncrypted = settings.Bool("requireEncrypted");
        List<As2DigestAlgorithm>? digests = settings.Strings("allowedDigests")?
            .Select(text => settings.ParseChoice<As2DigestAlgorithm>("allowedDigests", text)).ToList();
        List<As2ContentCipher>? ciphers = settings.Strings("allowedCiphers")?
            .Select(text => settings.ParseChoice<As2ContentCipher>("allowedCiphers", text)).ToList();
        settings.Done();

        return partner with
        {
            EncryptionCertificates = encryption ?? partner.EncryptionCertificates,
            UserName = userName,
            ReceiptDeliveryUrls = receiptUrls?.Select(text => Uri.TryCreate(text, UriKind.Absolute, out Uri? u)
                ? u : throw settings.Problem("receiptDeliveryUrls", "expected URLs")).ToList() ?? partner.ReceiptDeliveryUrls,
            Url = url,
            AsynchronousReceiptUrl = receiptUrl,
            Sign = sign ?? partner.Sign,
            Encrypt = encrypt ?? partner.Encrypt,
            Compression = compression ?? partner.Compression,
            Digest = digest ?? partner.Digest,
            Cipher = cipher ?? partner.Cipher,
            KeyTransport = keyTransport ?? partner.KeyTransport,
            Receipt = receipt ?? partner.Receipt,
            RequireSigned = requireSigned ?? partner.RequireSigned,
            RequireEncrypted = requireEncrypted ?? partner.RequireEncrypted,
            AllowedDigests = digests ?? partner.AllowedDigests,
            AllowedCiphers = ciphers ?? partner.AllowedCiphers,
        };
    }

    private List<X509Certificate2>? ReadCertificates(SettingsObject settings, string name) =>
        settings.Strings(name)?.Select(file => Load(
            settings, name, "not a readable certificate file", () => X509CertificateLoader.LoadCertificateFromFile(FullPath(file)))).ToList();

    // { "path": "server.pfx", "password": "..." }, { "path": "cert.pem", "keyPath": "key.pem" } or { "thumbprint": "..." }.
    private static bool IsPemName(string path) =>
        path.EndsWith(".pem", StringComparison.OrdinalIgnoreCase) || path.EndsWith(".crt", StringComparison.OrdinalIgnoreCase);

    private X509Certificate2 ReadServerCertificate(SettingsObject settings, out X509Certificate2Collection? intermediates)
    {
        string? thumbprint = settings.String("thumbprint");
        TlsSettings loaded;
        if (thumbprint is not null)
        {
            StoreName store = settings.Choice<StoreName>("storeName") ?? StoreName.My;
            StoreLocation location = settings.Choice<StoreLocation>("storeLocation") ?? StoreLocation.CurrentUser;
            loaded = Load(settings, "thumbprint", "no certificate with a private key has it", () => TlsSettings.FromStore(thumbprint, store, location));
        }
        else
        {
            string path = FullPath(settings.Required("path"));
            string? keyPath = settings.String("keyPath");
            string? password = settings.String("password");
            bool pem = keyPath is not null || IsPemName(path);
            loaded = Load(settings, "path", "not a readable certificate with its private key, or the password is wrong", () => pem
                ? TlsSettings.FromPemFiles(path, keyPath is null ? null : FullPath(keyPath))
                : TlsSettings.FromPkcs12File(path, password));
        }

        intermediates = loaded.Intermediates;
        return loaded.Certificate;
    }

    private void ReadFtp(SettingsObject? settings)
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

        TlsSettings? tls = null;
        if (settings.Object("certificate") is { } certificate)
        {
            X509Certificate2 leaf = ReadServerCertificate(certificate, out X509Certificate2Collection? intermediates);
            certificate.Done();
            tls = new TlsSettings(leaf, intermediates);
        }

        bool? implicitTls = settings.Bool("implicitTls");
        bool? plaintext = settings.Bool("allowPlaintextLogin");
        bool? clear = settings.Bool("allowClearDataConnections");
        bool? anonymous = settings.Bool("allowAnonymous");
        bool? active = settings.Bool("allowActiveMode");
        PassivePortRange? passive = null;
        if (settings.String("passivePorts") is { } range)
        {
            string[] ends = range.Split('-', StringSplitOptions.TrimEntries);
            passive = ends.Length == 2 && int.TryParse(ends[0], out int first) && int.TryParse(ends[1], out int last)
                && first >= 1 && last >= first && last <= IPEndPoint.MaxPort
                ? new PassivePortRange(first, last)
                : throw settings.Problem("passivePorts", "expected a range such as 50000-50100");
        }

        IPAddress? publicAddress = null;
        if (settings.String("publicAddress") is { } text
            && (!IPAddress.TryParse(text, out publicAddress) || publicAddress.AddressFamily != AddressFamily.InterNetwork))
        {
            throw settings.Problem("publicAddress", "expected an IPv4 address");
        }

        TimeSpan? dataTimeout = settings.Time("dataConnectionTimeout", Durations.LongestWait);
        settings.Done();

        Ftp = s =>
        {
            IPAddress bound = listen ?? s.EndPoint.Address;
            return s with
            {
                EndPoint = new IPEndPoint(bound, port ?? (implicitTls == true ? 990 : s.EndPoint.Port)),
                Tls = tls ?? s.Tls,
                ImplicitTls = implicitTls ?? s.ImplicitTls,
                AllowPlaintextLogin = plaintext ?? s.AllowPlaintextLogin,
                AllowClearDataConnections = clear ?? s.AllowClearDataConnections,
                AllowAnonymous = anonymous ?? s.AllowAnonymous,
                AllowActiveMode = active ?? s.AllowActiveMode,
                PassivePorts = passive ?? s.PassivePorts,
                PublicAddress = publicAddress ?? s.PublicAddress,
                DataConnectionTimeout = dataTimeout ?? s.DataConnectionTimeout,
            };
        };
    }
}
