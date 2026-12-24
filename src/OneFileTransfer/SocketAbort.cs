using System.Net.Sockets;

namespace RecursiveAI.OneFileTransfer;

// Drops a connection that was sending something which must not be taken for the whole.
internal static class SocketAbort
{
    // Whether the peer has closed or reset the connection, told without taking anything from it: readable with nothing to
    // read. Asked twice, since another reader may empty the socket between the two questions.
    public static bool IsClosedByPeer(Socket socket)
    {
        try
        {
            return socket.Poll(0, SelectMode.SelectRead) && socket.Available == 0
                && socket.Poll(0, SelectMode.SelectRead) && socket.Available == 0;
        }
        catch (Exception e) when (e is SocketException or ObjectDisposedException)
        {
            return true;
        }
    }

    // A reset says so by itself, and Linux and Windows deliver it. macOS can lose it: when the peer is reading as the socket is
    // closed, the reset can cross a window update and be ignored, after which the peer's connection stays open with nothing
    // left to end it (seen with plain sockets on loopback, macOS 26 and 27). There the connection is ended in order instead,
    // which is retransmitted until it arrives. What was cut short is then told by what is missing: TLS close_notify, the
    // length or last chunk of an HTTP response, the final reply of an FTP transfer.
    public static void Close(Socket socket, bool resetNeeded = false)
    {
        try
        {
            if (!resetNeeded && (OperatingSystem.IsMacOS() || OperatingSystem.IsIOS() || OperatingSystem.IsTvOS()))
            {
                socket.Shutdown(SocketShutdown.Both);
            }
            else
            {
                socket.LingerState = new LingerOption(true, 0);
            }
        }
        catch (Exception e) when (e is SocketException or ObjectDisposedException)
        {
            // Already gone.
        }

        socket.Dispose();
    }
}
