using System.Linq;
using System.Threading.Tasks;
using RecursiveAI.OneFileTransfer.Sftp;
using RecursiveAI.OneSsh.Client;
using Renci.SshNet;

namespace OneFileTransfer.Bench;

internal sealed class OurSftpBenchClient(RecursiveAI.OneFileTransfer.Sftp.SftpClient client, string prefix) : IBenchClient
{
    public static async Task<OurSftpBenchClient> ConnectAsync(int port, string keyPath, string fingerprint, string prefix)
    {
        var client = await RecursiveAI.OneFileTransfer.Sftp.SftpClient.ConnectAsync(new SftpConnectionSettings
        {
            Host = "127.0.0.1",
            Port = port,
            UserName = Environment.UserName,
            HostKeyVerifier = SshHostKeyVerifiers.Fingerprint(fingerprint),
            PrivateKey = SftpHostKey.LoadOrCreate(keyPath),
        });
        return new OurSftpBenchClient(client, prefix);
    }

    public async Task UploadAsync(string path, ReadOnlyMemory<byte> content) =>
        await client.UploadAsync(ReadOnly(content), prefix + path);

    public async Task<int> DownloadAsync(string path, byte[] into)
    {
        using var destination = new MemoryStream(into);
        await client.DownloadAsync(prefix + path, destination);
        return (int)destination.Position;
    }

    public async Task<int> ListAsync(string path) => (await client.ListAsync(prefix + path)).Count;

    public ValueTask DisposeAsync() => client.DisposeAsync();

    internal static MemoryStream ReadOnly(ReadOnlyMemory<byte> content) =>
        System.Runtime.InteropServices.MemoryMarshal.TryGetArray(content, out ArraySegment<byte> segment)
            ? new MemoryStream(segment.Array!, segment.Offset, segment.Count, writable: false)
            : new MemoryStream(content.ToArray(), writable: false);
}

internal sealed class SshNetBenchClient(Renci.SshNet.SftpClient client, string prefix, bool asynchronous) : IBenchClient
{
    public static async Task<SshNetBenchClient> ConnectAsync(int port, string keyPath, string fingerprint, string prefix, bool asynchronous, string? user = null)
    {
        user ??= Environment.UserName;
        var connection = new ConnectionInfo("127.0.0.1", port, user, new PrivateKeyAuthenticationMethod(user, new PrivateKeyFile(keyPath)));

        // The one cipher the OpenSSH server offers, so that both servers are measured with it.
        foreach (string cipher in connection.Encryptions.Keys.Where(c => c != "aes128-gcm@openssh.com").ToList())
        {
            connection.Encryptions.Remove(cipher);
        }

        var client = new Renci.SshNet.SftpClient(connection);
        client.HostKeyReceived += (_, e) => e.CanTrust = "SHA256:" + e.FingerPrintSHA256 == fingerprint;
        await client.ConnectAsync(CancellationToken.None);
        return new SshNetBenchClient(client, prefix, asynchronous);
    }

    public async Task UploadAsync(string path, ReadOnlyMemory<byte> content)
    {
        using MemoryStream source = OurSftpBenchClient.ReadOnly(content);
        if (asynchronous)
        {
            await client.UploadFileAsync(source, prefix + path);
        }
        else
        {
            client.UploadFile(source, prefix + path);
        }
    }

    public async Task<int> DownloadAsync(string path, byte[] into)
    {
        using var destination = new MemoryStream(into);
        if (asynchronous)
        {
            await client.DownloadFileAsync(prefix + path, destination);
        }
        else
        {
            client.DownloadFile(prefix + path, destination);
        }

        return (int)destination.Position;
    }

    public Task<int> ListAsync(string path) =>
        Task.FromResult(client.ListDirectory(prefix + path).Count(e => e.Name is not ("." or "..")));

    public ValueTask DisposeAsync()
    {
        client.Dispose();
        return default;
    }
}
