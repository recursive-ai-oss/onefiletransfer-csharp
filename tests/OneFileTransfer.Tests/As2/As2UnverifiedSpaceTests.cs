using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.As2;
using static OneFileTransfer.Tests.As2.As2TestPartners;

namespace OneFileTransfer.Tests.As2;

/// <summary>What messages may hold before anything has vouched for them, and for how long.</summary>
public sealed class As2UnverifiedSpaceTests
{
    private const long MiB = 1024 * 1024;

    private static readonly TimeSpan Patience = TimeSpan.FromSeconds(60);

    [Fact]
    public void TheDefaultsBoundWhatIsNotVerified()
    {
        var limits = new As2Limits();
        Assert.Equal(720 * MiB, limits.MaxMessageBytes);
        Assert.Equal(2048 * MiB, limits.MaxUnverifiedBytes);
        Assert.Equal(1536 * MiB, limits.MaxUnverifiedBytesPerAddress);
        Assert.Equal(TimeSpan.FromHours(1), limits.MaxReceiveTime);
    }

    [Fact]
    public void OneAddressCannotTakeAllTheRoom()
    {
        var space = new UnverifiedSpace(total: 100, perAddress: 75);
        using UnverifiedSpace.Share first = space.Open(From("192.0.2.1"));
        using UnverifiedSpace.Share second = space.Open(From("192.0.2.1"));
        using UnverifiedSpace.Share other = space.Open(From("192.0.2.2"));
        first.Take(70);

        Assert.Throws<LimitExceededException>(() => second.Take(10));
        Assert.True(second.IsFull);
        other.Take(25);
        Assert.Throws<LimitExceededException>(() => other.Take(10));
        Assert.Equal(95, space.Used);

        // More than one message may ever hold is no matter of waiting.
        using UnverifiedSpace.Share large = space.Open(From("192.0.2.3"));
        Assert.Throws<LimitExceededException>(() => large.Take(76));
        Assert.False(large.IsFull);

        first.Dispose();
        first.Take(1000);
        Assert.Equal(25, space.Used);
    }

    [Fact]
    public async Task AMessageThatFindsNoRoomIsToBeSentAgain()
    {
        await using As2Bob bob = As2Bob.Start(configure: s => Limited(s, new As2Limits
        {
            MaxUnverifiedBytes = 4 * MiB,
            MaxUnverifiedBytesPerAddress = 4 * MiB,
        }));
        byte[] content = RandomNumberGenerator.GetBytes((int)MiB);

        // Verified messages give their room back: several fit one after another.
        for (int i = 0; i < 4; i++)
        {
            (int accepted, _, _) = await PostAsync(bob, content, $"f{i}.bin");
            Assert.Equal(200, accepted);
        }

        using (TcpClient stalled = await StallAsync(bob, sent: 3 * (int)MiB, declared: 4 * (int)MiB))
        {
            var until = DateTime.UtcNow + Patience;
            int status;
            As2Headers headers;
            while (true)
            {
                (status, headers, _) = await PostAsync(bob, content, "late.bin");
                if (status != 200 || DateTime.UtcNow > until)
                {
                    break;
                }
            }

            Assert.Equal(503, status);
            Assert.Equal("60", headers["Retry-After"]);
        }

        var deadline = DateTime.UtcNow + Patience;
        int again;
        while ((again = (await PostAsync(bob, content, "again.bin")).Status) != 200 && DateTime.UtcNow < deadline)
        {
            await Task.Delay(100);
        }

        Assert.Equal(200, again);
    }

    [Fact]
    public async Task AMessageThatDoesNotArriveInTimeIsDropped()
    {
        await using As2Bob bob = As2Bob.Start(configure: s => Limited(s, new As2Limits { MaxReceiveTime = TimeSpan.FromSeconds(1) }));
        using TcpClient stalled = await StallAsync(bob, sent: 100_000, declared: 200_000);

        using var patience = new CancellationTokenSource(Patience);
        var answer = new MemoryStream();
        try
        {
            await stalled.GetStream().CopyToAsync(answer, patience.Token);
        }
        catch (IOException)
        {
        }

        Assert.False(patience.IsCancellationRequested);
        Assert.Contains(bob.Audit, a => a.Detail?.Contains("too long to arrive", StringComparison.Ordinal) == true);
    }

    private static As2ServerSettings Limited(As2ServerSettings settings, As2Limits limits) =>
        settings with { Processing = settings.Processing with { Limits = limits } };

    private static IPEndPoint From(string address) => new(IPAddress.Parse(address), 1);

    private static async Task<(int Status, As2Headers Headers, byte[] Body)> PostAsync(As2Bob bob, byte[] content, string name)
    {
        using As2OutgoingMessage message = await As2Exchange.Build(bob.Partner, null, As2Exchange.File(content, name));
        return await As2Raw.PostAsync(bob.Url, message);
    }

    private static async Task<TcpClient> StallAsync(As2Bob bob, int sent, int declared)
    {
        var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, bob.Server.LocalEndPoint.Port);
        NetworkStream stream = client.GetStream();
        await stream.WriteAsync(Encoding.ASCII.GetBytes(
            $"POST /as2 HTTP/1.1\r\nHost: x\r\nAS2-From: {Alice}\r\nAS2-To: {Bob}\r\nMessage-ID: <stalled@test>\r\n"
            + $"Content-Type: application/pkcs7-mime\r\nContent-Length: {declared}\r\n\r\n"));
        await stream.WriteAsync(new byte[sent]);
        return client;
    }
}
