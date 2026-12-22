using RecursiveAI.OneFileTransfer.Auditing;
using RecursiveAI.OneFileTransfer.Limits;
using OneFileTransfer.Tests;
using Xunit;

namespace RecursiveAI.OneFileTransfer.Tests;

// The Windows WebDAV client opens a new connection for most of its requests and keeps the old ones open, so that a
// hundred requests in a few seconds come to more connections than one address may hold.
public sealed class HttpIdleConnectionTests
{
    private const string Request = "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n";

    private static HttpRig TwoPerAddress() => new(
        new TransferLimits { MaxConnectionsPerAddress = 2 },
        handler: exchange =>
        {
            exchange.ResponseContentLength = 0;
            return Task.CompletedTask;
        });

    [Fact]
    public async Task AtTheLimitTheLongestIdleConnectionMakesWay()
    {
        await using HttpRig rig = TwoPerAddress();
        var connections = new List<RawConnection>();
        try
        {
            for (int i = 0; i < 8; i++)
            {
                RawConnection connection = await rig.ConnectAsync();
                connections.Add(connection);
                await AnsweredAsync(connection);

                // The server notes that a connection is idle just after its reply has gone.
                await Task.Delay(50, TestContext.Current.CancellationToken);
            }

            // The newest two are still served; the one before them has been closed.
            await AnsweredAsync(connections[^2]);
            await AnsweredAsync(connections[^1]);
            Assert.True((await connections[^3].ReadAsync()).Closed);
        }
        finally
        {
            connections.ForEach(connection => connection.Dispose());
        }
    }

    private static async Task AnsweredAsync(RawConnection connection)
    {
        await connection.SendAsync(Request);
        (string reply, _) = await connection.ReadAsync(until: "\r\n\r\n");
        Assert.StartsWith("HTTP/1.1 200", reply, StringComparison.Ordinal);
    }
}
