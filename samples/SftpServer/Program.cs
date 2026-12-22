using System.Net;
using System.Security.Cryptography;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Sftp;
using RecursiveAI.OneFileTransfer.Users;
using RecursiveAI.OneSsh.Client;

// Clients remember the host key, so it is made once and kept (see the README).
var hostKey = SshCredential.ReadPrivateKey(File.ReadAllBytes("host_key"));
var users = StaticUserProvider.FromJsonFile("users.json", Storage.Local("files"));

await using var server = SftpServer.Listen(2222, hostKey, users,
    onUpload: async (upload, cancel) =>
    {
        await using var stream = await upload.OpenReadAsync(cancel);
        var hash = await SHA256.HashDataAsync(stream, cancel);
        Console.WriteLine($"{upload.User.Name} uploaded {upload.Path}, SHA-256 {Convert.ToHexStringLower(hash)}");
    },
    address: IPAddress.Loopback); // Leave this out to serve the network.

Console.WriteLine($"SFTP on {server.LocalEndPoint}. Ctrl+C stops.");
await Task.Delay(Timeout.Infinite);
