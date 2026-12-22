using System.Net.Sockets;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Stores;

namespace OneFileTransfer.Tests;

/// <summary>A resumed FTP upload over a store that loses kept uploads, here the S3 store against our own S3 server.</summary>
public class ResumeAcrossRestartTests
{
    private const int PartBytes = 5 * 1024 * 1024;

    private static S3FileStore Store(S3Rig s3) => new("bkt", new S3ClientSettings
    {
        Endpoint = new Uri("http://" + s3.Authority),
        Region = "us-east-1",
        Credentials = AwsCredentialProviders.Static("TEST-alice", S3Rig.Secret("alice")),
        SharedConfiguration = new() { EnvironmentVariables = _ => null, HomeDirectory = "" },
        PartSize = PartBytes,
    });

    private static FtpRig Server(S3FileStore store)
    {
        var rig = new Rig();
        rig.UseStorage(Storage.Custom(store, ""));
        return new FtpRig(rig);
    }

    [Fact]
    public async Task APositionFromBeforeARestartDoesNotJoinTheOldFileToTheNew()
    {
        await using S3Rig s3 = await new S3Rig().WithBucketsAsync();
        byte[] old = new byte[PartBytes + (2 << 20)];
        Array.Fill(old, (byte)'o');
        S3FileStore first = Store(s3);
        await first.UploadAsync(VirtualPath.Parse("f"), new MemoryStream(old));

        await using (FtpRig server = Server(first))
        {
            using FtpProbe ftp = await server.LoginAsync();
            (TcpClient socket, Stream stream) = await ftp.BeginTransferAsync("STOR f");
            using (socket)
            {
                byte[] sent = new byte[PartBytes + (1 << 20)];
                Array.Fill(sent, (byte)'n');
                await stream.WriteAsync(sent);

                // Cut without close_notify, so that the upload is kept.
                await stream.FlushAsync();
                socket.Client.Shutdown(SocketShutdown.Send);
                await ftp.ExpectAsync(null, 426);
            }

            Assert.Contains("213 " + PartBytes, await ftp.ExpectAsync("SIZE f", 213), StringComparison.Ordinal);
        }

        // A new store and server over the same bucket: what was kept is no longer known.
        await using (FtpRig restarted = Server(Store(s3)))
        {
            using FtpProbe ftp = await restarted.LoginAsync();
            await ftp.ExpectAsync("REST " + PartBytes, 350);
            await ftp.PassivePortAsync();
            await ftp.ExpectAsync("STOR f", 550);
        }

        var now = new MemoryStream();
        await first.DownloadAsync(VirtualPath.Parse("f"), now);
        Assert.Equal(old, now.ToArray());
    }
}
