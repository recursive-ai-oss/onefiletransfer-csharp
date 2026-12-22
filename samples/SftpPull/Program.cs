// Fetches a partner's outbox over SFTP straight into S3. Try it against the SftpServer sample.
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Sftp;
using RecursiveAI.OneFileTransfer.Stores;
using RecursiveAI.OneSsh.Client;

await using var client = await SftpClient.ConnectAsync(new SftpConnectionSettings
{
    Host = "127.0.0.1",
    Port = 2222,
    UserName = "alice",
    Password = "sample-password", // The sample users' password. Take real ones from your secret store.
    // The server must show the key already written down for it.
    HostKeyVerifier = SshHostKeyVerifiers.KnownHosts("known_hosts"),
});

// For AWS, leave the settings out. These point at a MinIO on this machine, over plain HTTP, which is only safe on loopback.
var s3 = new S3ClientSettings { Endpoint = new Uri("http://127.0.0.1:9000") };

// Objects land under from-acme/ in the bucket "inbound".
var result = await client.DownloadDirectoryAsync("outbox", Storage.S3("inbound", "from-acme", s3));
Console.WriteLine($"Fetched {result.Files} files, {result.BytesTransferred} bytes.");
