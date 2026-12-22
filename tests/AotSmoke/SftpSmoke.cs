using System.IO.Pipelines;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Sessions;
using RecursiveAI.OneFileTransfer.Sftp;
using RecursiveAI.OneFileTransfer.Users;

// An SFTP round trip between the server and the client over pipes, under NativeAOT.
internal static class SftpSmoke
{
    public static async Task<bool> RunAsync()
    {
        var user = new User("smoke", Storage.Memory());
        var host = new TransferHost(new TransferHostSettings { Authenticator = new Anyone(user) });
        await using TransferSession session = await host.LoginAsync(new PasswordCredential("smoke", ""), new TransferConnection("sftp", null, true));
        var up = new Pipe();
        var down = new Pipe();
        Stream toServer = up.Writer.AsStream();
        Task serving = SftpServerChannel.ServeAsync(session, up.Reader.AsStream(), down.Writer.AsStream());
        var back = new MemoryStream();
        await using (SftpClient client = await SftpClient.ConnectAsync(down.Reader.AsStream(), toServer))
        {
            await client.UploadAsync(new MemoryStream([1, 2, 3]), "file");
            await client.DownloadAsync("file", back);

            // Into a storage target and out of it again.
            StorageLocation local = Storage.Memory().Resolve("smoke");
            await client.DownloadAsync("file", local, "copy");
            await client.UploadAsync(local, "copy", "again");
            back.SetLength(0);
            await client.DownloadAsync("again", back);
        }

        await serving;
        return back.ToArray() is [1, 2, 3];
    }

    private sealed class Anyone(User user) : IUserAuthenticator
    {
        public ValueTask<User?> AuthenticateAsync(Credential credential, TransferConnection connection, CancellationToken cancellationToken) => new(user);
    }
}
