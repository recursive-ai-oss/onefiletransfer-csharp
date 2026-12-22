using System.Net;
using System.Security.Cryptography;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Sftp;
using RecursiveAI.OneFileTransfer.Users;

var users = StaticUserProvider.FromJsonFile("users.json", Storage.Local("files"));

// The host key is made in the file "host_key" on the first run and kept: clients remember it.
await using var server = SftpServer.Listen(2222, "host_key", auth: users,
    onUpload: async (user, path, stream) =>
    {
        var hash = await SHA256.HashDataAsync(stream);
        Console.WriteLine($"{user.Name} uploaded {path}, SHA-256 {Convert.ToHexStringLower(hash)}");
    },
    address: IPAddress.Loopback); // Leave this out to serve the network.

Console.WriteLine($"SFTP on {server.LocalEndPoint}. Ctrl+C stops.");
await server.RunAsync();
