using System.Net;
using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Wire.Ssh;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Sftp;
using RecursiveAI.OneFileTransfer.Users;
using RecursiveAI.OneSsh.Client;

// An SFTP round trip between the server and the client over SSH on loopback, under NativeAOT.
internal static class SftpSshSmoke
{
    public static async Task<bool> RunAsync()
    {
        var storage = Storage.Memory();
        string password = RandomNumberGenerator.GetHexString(32);
        ISigningKey hostKey = PrivateKey.FromECDsa(ECDsa.Create(ECCurve.NamedCurves.nistP256), ownsKey: true);
        var users = CallbackAuthenticator.Passwords((name, given) =>
            SecretComparer.FixedTimeEquals(given, password) ? new User(name, storage) : null);
        await using SftpServer server = SftpServer.Listen(0, hostKey, users, address: IPAddress.Loopback);
        var back = new MemoryStream();
        await using (SftpClient client = await SftpClient.ConnectAsync(new SftpConnectionSettings
        {
            Host = "127.0.0.1",
            Port = server.LocalEndPoint.Port,
            UserName = "smoke",
            Password = password,
            HostKeyVerifier = SshHostKeyVerifiers.PublicKey(SshPublicKey.FromPublicKeyInfo(hostKey.PublicKey)),
        }))
        {
            await client.UploadAsync(new MemoryStream([1, 2, 3]), "file");
            await client.DownloadAsync("file", back);
        }

        return back.ToArray() is [1, 2, 3];
    }
}
