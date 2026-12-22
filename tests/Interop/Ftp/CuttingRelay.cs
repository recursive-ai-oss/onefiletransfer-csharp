using System.Globalization;
using System.Net;
using System.Net.Sockets;

namespace RecursiveAI.OneFileTransfer.Interop.Ftp;

/// <summary>
/// A loopback TCP relay in front of an FTP server that can drop the network part way through a transfer. The client connects
/// to <see cref="ControlPort"/>; the server announces <see cref="Address"/> in its passive replies, and the relay listens
/// there on every passive port. TLS passes through untouched.
/// <para>
/// To cut, write <c>up 1000000</c> or <c>down 1000000</c> into the cut file: the next connection that carries that many bytes
/// in that direction is reset, and so is every other connection open through the relay. The file is deleted when it fires.
/// </para>
/// </summary>
internal sealed class CuttingRelay : IDisposable
{
    private readonly string _cutFile;
    private readonly List<TcpListener> _listeners = [];
    private readonly HashSet<Socket> _sockets = [];

    public CuttingRelay(int serverPort, int firstPassivePort, int passivePorts, string cutFile)
    {
        _cutFile = cutFile;
        ControlPort = Listen(new IPEndPoint(IPAddress.Loopback, 0), serverPort);
        for (int port = firstPassivePort; port < firstPassivePort + passivePorts; port++)
        {
            Listen(new IPEndPoint(Address, port), port);
        }
    }

    public static IPAddress Address { get; } = IPAddress.Parse("127.0.0.2");

    public int ControlPort { get; }

    public void Dispose()
    {
        _listeners.ForEach(listener => listener.Dispose());
        Drop();
    }

    private int Listen(IPEndPoint at, int target)
    {
        var listener = new TcpListener(at);
        listener.Start();
        _listeners.Add(listener);
        _ = AcceptAsync(listener, target);
        return ((IPEndPoint)listener.LocalEndpoint).Port;
    }

    private async Task AcceptAsync(TcpListener listener, int target)
    {
        try
        {
            while (true)
            {
                _ = JoinAsync(await listener.AcceptSocketAsync(), target);
            }
        }
        catch (Exception e) when (e is SocketException or ObjectDisposedException)
        {
            // The relay is being disposed.
        }
    }

    private async Task JoinAsync(Socket client, int target)
    {
        var server = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        lock (_sockets)
        {
            _sockets.Add(client);
            _sockets.Add(server);
        }

        try
        {
            await server.ConnectAsync(IPAddress.Loopback, target);
            await Task.WhenAll(CopyAsync(client, server, "up"), CopyAsync(server, client, "down"));
        }
        catch (Exception e) when (e is SocketException or ObjectDisposedException)
        {
            // The connection ended, or was dropped.
        }
        finally
        {
            lock (_sockets)
            {
                _sockets.Remove(client);
                _sockets.Remove(server);
            }

            client.Dispose();
            server.Dispose();
        }
    }

    private async Task CopyAsync(Socket from, Socket to, string direction)
    {
        byte[] buffer = new byte[16 * 1024];
        long total = 0;
        int read;
        while ((read = await from.ReceiveAsync(buffer)) > 0)
        {
            await to.SendAsync(buffer.AsMemory(0, read));
            total += read;
            if (ShouldCut(direction, total))
            {
                Console.WriteLine($"  relay: dropped every connection after {total} bytes {direction}");
                Drop();
                return;
            }
        }

        to.Shutdown(SocketShutdown.Send);
    }

    private bool ShouldCut(string direction, long total)
    {
        lock (_sockets)
        {
            if (!File.Exists(_cutFile))
            {
                return false;
            }

            string[] order = File.ReadAllText(_cutFile).Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (order.Length != 2 || order[0] != direction || !long.TryParse(order[1], CultureInfo.InvariantCulture, out long after) || total < after)
            {
                return false;
            }

            File.Delete(_cutFile);
            return true;
        }
    }

    // A reset, as when a network drops: neither side gets an orderly close.
    private void Drop()
    {
        lock (_sockets)
        {
            foreach (Socket socket in _sockets)
            {
                socket.LingerState = new LingerOption(true, 0);
                socket.Dispose();
            }

            _sockets.Clear();
        }
    }
}
