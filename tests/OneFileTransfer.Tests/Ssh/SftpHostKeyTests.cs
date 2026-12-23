using System.Net;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Sftp;
using RecursiveAI.OneFileTransfer.Users;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Pkcs;
using RecursiveAI.OneCrypto.Wire.Ssh;
using RecursiveAI.OneSsh.Client;

namespace OneFileTransfer.Tests.Ssh;

public sealed class SftpHostKeyTests : IDisposable
{
    private readonly string _directory = Directory.CreateTempSubdirectory("host-key-").FullName;

    public void Dispose() => Directory.Delete(_directory, recursive: true);

    private string KeyPath => Path.Combine(_directory, "keys", "host_key");

    private static byte[] Blob(string path)
    {
        using var key = (IDisposable)SftpHostKey.Load(path);
        return SshPublicKey.FromPublicKeyInfo(((RecursiveAI.OneCrypto.Keys.ISigningKey)key).PublicKey).Blob.ToArray();
    }

    [Fact]
    public void AMissingKeyIsMadeForItsOwnerOnlyAndThenKept()
    {
        using (SftpHostKey.LoadOrCreate(KeyPath) as IDisposable)
        {
        }

        byte[] written = File.ReadAllBytes(KeyPath);
        byte[] first = Blob(KeyPath);
        using (SftpHostKey.LoadOrCreate(KeyPath) as IDisposable)
        {
        }

        Assert.StartsWith("-----BEGIN OPENSSH PRIVATE KEY-----", Encoding.ASCII.GetString(written));
        Assert.Equal(written, File.ReadAllBytes(KeyPath));
        Assert.Equal(first, Blob(KeyPath));
        Assert.Equal([KeyPath], Directory.GetFiles(Path.GetDirectoryName(KeyPath)!));
        if (!OperatingSystem.IsWindows())
        {
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(KeyPath));
        }
        else
        {
            // Nothing inherited from the directory, and one rule: the current user's.
            FileSecurity security = new FileInfo(KeyPath).GetAccessControl();
            Assert.True(security.AreAccessRulesProtected);
            using var me = WindowsIdentity.GetCurrent();
            FileSystemAccessRule rule = Assert.Single(
                security.GetAccessRules(includeExplicit: true, includeInherited: true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>());
            Assert.Equal((me.User!, AccessControlType.Allow), (rule.IdentityReference, rule.AccessControlType));
        }
    }

    [Theory]
    [InlineData("")]
    [InlineData("not a key\n")]
    public void AFileThatIsNotAKeyIsRefusedAndLeftAlone(string contents)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(KeyPath)!);
        File.WriteAllText(KeyPath, contents);
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(KeyPath, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }

        Assert.Throws<InvalidDataException>(() => SftpHostKey.LoadOrCreate(KeyPath));

        Assert.Equal(contents, File.ReadAllText(KeyPath));
    }

    [Theory]
    [InlineData("rsa-pkcs1")]
    [InlineData("rsa-pkcs8-encrypted")]
    [InlineData("ec-sec1")]
    [InlineData("ec-pkcs8")]
    public void APemKeyIsRead(string kind)
    {
        using var rsa = RSA.Create(2048);
        using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var protection = new PbeParameters(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, 2048);
        string pem = kind switch
        {
            "rsa-pkcs1" => rsa.ExportRSAPrivateKeyPem(),
            "rsa-pkcs8-encrypted" => rsa.ExportEncryptedPkcs8PrivateKeyPem("test passphrase", protection),
            "ec-sec1" => ec.ExportECPrivateKeyPem(),
            _ => ec.ExportPkcs8PrivateKeyPem(),
        };
        Directory.CreateDirectory(Path.GetDirectoryName(KeyPath)!);
        File.WriteAllText(KeyPath, pem);
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(KeyPath, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }

        bool encrypted = kind == "rsa-pkcs8-encrypted";
        using var key = (IDisposable)SftpHostKey.Load(KeyPath, encrypted ? "test passphrase" : null);

        ISigningKey expected = kind.StartsWith("rsa", StringComparison.Ordinal)
            ? PrivateKey.FromRsa(rsa, ownsKey: false) : PrivateKey.FromECDsa(ec, ownsKey: false);
        Assert.Equal(
            SshPublicKey.FromPublicKeyInfo(expected.PublicKey).ToString(),
            SshPublicKey.FromPublicKeyInfo(((ISigningKey)key).PublicKey).ToString());
        if (encrypted)
        {
            Assert.Throws<PkcsPasswordException>(() => SftpHostKey.Load(KeyPath));
            Assert.Throws<PkcsPasswordException>(() => SftpHostKey.Load(KeyPath, "wrong"));
        }
    }

    [Fact]
    public void ADamagedKeyIsNotTakenForAnEncryptedOne()
    {
        using (SftpHostKey.LoadOrCreate(KeyPath) as IDisposable)
        {
        }

        string pem = File.ReadAllText(KeyPath);
        PemFields fields = PemEncoding.Find(pem);
        byte[] content = Convert.FromBase64String(pem[fields.Base64Data]);

        // The two check integers open the private part, after its length. In an unencrypted key they have to be equal.
        int check = content.AsSpan().LastIndexOf("ecdsa-sha2-nistp256"u8) - 8;
        content[check] ^= 1;
        File.WriteAllText(KeyPath, PemEncoding.WriteString(pem[fields.Label], content));
        Assert.Throws<InvalidDataException>(() => SftpHostKey.Load(KeyPath));
    }

    [Fact]
    public void AKeyOthersCanReadIsRefused()
    {
        if (OperatingSystem.IsWindows())
        {
            Assert.Skip("No permission bits.");
            return;
        }

        using (SftpHostKey.LoadOrCreate(KeyPath) as IDisposable)
        {
        }

        File.SetUnixFileMode(KeyPath, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead);

        Assert.Throws<UnauthorizedAccessException>(() => SftpHostKey.LoadOrCreate(KeyPath));
    }

    [Fact]
    public async Task ListenServesWithAKeyFileAndRefusesWhatPreCommitRefuses()
    {
        List<string> uploads = [];
        var users = CallbackAuthenticator.Passwords((name, _) => new User(name, Storage.Memory()));
        await using SftpServer server = SftpServer.Listen(
            0, KeyPath, auth: users,
            onUpload: async (user, path, stream) => uploads.Add($"{path} {await new StreamReader(stream).ReadToEndAsync()}"),
            preCommit: (user, path, stream) => Task.FromResult(path.Value != "/refused"),
            address: IPAddress.Loopback);
        using var key = (IDisposable)SftpHostKey.Load(KeyPath);
        await using SftpClient client = await SftpClient.ConnectAsync(new SftpConnectionSettings
        {
            Host = "127.0.0.1",
            Port = server.LocalEndPoint.Port,
            UserName = "bob",
            Password = SshRig.Password,
            HostKeyVerifier = SshHostKeyVerifiers.PublicKey(
                SshPublicKey.FromPublicKeyInfo(((RecursiveAI.OneCrypto.Keys.ISigningKey)key).PublicKey)),
        });

        await Assert.ThrowsAnyAsync<FileTransferException>(() => client.UploadAsync(new MemoryStream([1]), "refused"));
        await client.UploadAsync(new MemoryStream("hello"u8.ToArray()), "greeting");

        Assert.Equal(["/greeting hello"], uploads);
        Assert.Null(await client.GetEntryAsync("refused"));

        using var stop = new CancellationTokenSource();
        Task running = server.RunAsync(stop.Token);
        await stop.CancelAsync();
        await running.WaitAsync(TimeSpan.FromSeconds(30));
    }
}
