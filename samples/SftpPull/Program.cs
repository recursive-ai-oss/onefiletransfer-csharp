// Fetches a partner's outbox over SFTP straight into S3. Try it against the SftpServer sample.
using System.Security.Cryptography.X509Certificates;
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
    // Trusts the key the server shows the first time and writes it down; a different one later is refused. For a real
    // partner, put the key they give you in the file and use SshHostKeyVerifiers.KnownHosts.
    HostKeyVerifier = SshHostKeyVerifiers.AcceptNew("known_hosts"),
});

// Objects land under from-acme/ in the bucket "inbound".
// The S3Server sample stands in for S3 here. Its certificate is self-signed, so it is named as the one to trust. For AWS,
// leave out the settings and the endpoint: credentials then come from the usual AWS places.
// The keys are alice's from users.json.
var roots = new X509Certificate2Collection();
roots.ImportFromPemFile("server.pem");
var s3 = new S3ClientSettings
{
    Credentials = AwsCredentialProviders.Static("SAMPLEALICE", "sample-secret-alice-not-for-real-use"),
    TrustedRoots = roots,
};
var target = Storage.S3("inbound", "from-acme", s3, endpoint: "https://127.0.0.1:9100");
var result = await client.DownloadDirectoryAsync("outbox", target);
Console.WriteLine($"Fetched {result.Files} files, {result.BytesTransferred} bytes.");
