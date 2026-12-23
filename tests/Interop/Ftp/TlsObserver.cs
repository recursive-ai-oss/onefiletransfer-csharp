using System.Buffers.Binary;

namespace RecursiveAI.OneFileTransfer.Interop.Ftp;

/// <summary>
/// Reads, from what a client and a server send, whether each connection that starts straight with TLS offered and resumed an
/// earlier session. Only the unencrypted start of the handshake is read: a client offers one with pre_shared_key (TLS 1.3) or
/// a session ticket or id (TLS 1.2); a TLS 1.3 ServerHello carries pre_shared_key when it resumes (RFC 8446
/// section 4.2.11); a TLS 1.2 server that resumes sends no Certificate message after its ServerHello (RFC 5246 section 7.3).
/// </summary>
internal sealed class TlsObserver
{
    private readonly List<string> _seen = [];

    /// <summary>A reader for one direction of the next connection: <c>up</c> from the client, <c>down</c> from the server.</summary>
    public Action<ReadOnlyMemory<byte>> Watch(string direction)
    {
        var handshake = new Handshake(this, direction == "up");
        return data => handshake.Read(data.Span);
    }

    /// <summary>What was seen since the last call, one entry per connection, such as <c>TLS 1.3 resumed</c>.</summary>
    public string[] Take()
    {
        lock (_seen)
        {
            string[] seen = [.. _seen];
            _seen.Clear();
            return seen;
        }
    }

    private sealed class Handshake(TlsObserver owner, bool client)
    {
        private readonly List<byte> _bytes = [];
        private bool _done;

        public void Read(ReadOnlySpan<byte> data)
        {
            if (_done)
            {
                return;
            }

            _bytes.AddRange(data);
            if (_bytes[0] != 0x16 || _bytes.Count > 64 * 1024)
            {
                // A connection that starts in plain text, such as an explicit FTPS control connection.
                _done = true;
                return;
            }

            if ((client ? ParseClientHello([.. _bytes]) : Parse([.. _bytes])) is { } result)
            {
                _done = true;
                lock (owner._seen)
                {
                    owner._seen.Add(result);
                }
            }
        }

        private static string? ParseClientHello(byte[] bytes)
        {
            if (bytes.Length < 9 || bytes.Length < 5 + BinaryPrimitives.ReadUInt16BigEndian(bytes.AsSpan(3)) || bytes[5] != 1)
            {
                return null;
            }

            // header, version, random, session id, cipher suites, compression methods, extensions (RFC 8446 section 4.1.2)
            int position = 5 + 4 + 2 + 32;
            position += 1 + bytes[position];
            position += 2 + BinaryPrimitives.ReadUInt16BigEndian(bytes.AsSpan(position));
            position += 1 + bytes[position];
            int end = position + 2 + BinaryPrimitives.ReadUInt16BigEndian(bytes.AsSpan(position));
            var offered = new List<string>();
            for (position += 2; position + 4 <= end; position += 4 + BinaryPrimitives.ReadUInt16BigEndian(bytes.AsSpan(position + 2)))
            {
                int type = BinaryPrimitives.ReadUInt16BigEndian(bytes.AsSpan(position));
                int length = BinaryPrimitives.ReadUInt16BigEndian(bytes.AsSpan(position + 2));
                if (type == 41)
                {
                    offered.Add("pre_shared_key");
                }
                else if (type == 35 && length > 0)
                {
                    offered.Add("session ticket");
                }
            }

            return "client offered " + (offered.Count == 0 ? "no ticket" : string.Join(" and ", offered));
        }

        private static string? Parse(byte[] bytes)
        {
            var handshake = new List<byte>();
            bool changeCipherSpec = false;
            for (int at = 0; at + 5 <= bytes.Length;)
            {
                int length = BinaryPrimitives.ReadUInt16BigEndian(bytes.AsSpan(at + 3));
                if (bytes[at] == 0x14)
                {
                    changeCipherSpec = true;
                    break;
                }

                if (bytes[at] != 0x16 || at + 5 + length > bytes.Length)
                {
                    break;
                }

                handshake.AddRange(bytes.AsSpan(at + 5, length));
                at += 5 + length;
            }

            byte[] messages = [.. handshake];
            if (messages.Length < 4 || messages[0] != 2)
            {
                return null;
            }

            int hello = (messages[1] << 16) | (messages[2] << 8) | messages[3];
            if (messages.Length < 4 + hello)
            {
                return null;
            }

            // version, random, session id, cipher suite, compression method, extensions
            int position = 4 + 2 + 32;
            position += 1 + messages[position] + 2 + 1;
            int end = position + 2 + BinaryPrimitives.ReadUInt16BigEndian(messages.AsSpan(position));
            bool version13 = false;
            bool preSharedKey = false;
            for (position += 2; position + 4 <= end; position += 4 + BinaryPrimitives.ReadUInt16BigEndian(messages.AsSpan(position + 2)))
            {
                int type = BinaryPrimitives.ReadUInt16BigEndian(messages.AsSpan(position));
                version13 |= type == 43;
                preSharedKey |= type == 41;
            }

            if (version13)
            {
                return "TLS 1.3 " + (preSharedKey ? "resumed" : "new");
            }

            // TLS 1.2: a full handshake goes on with Certificate (11); a resumed one with NewSessionTicket or ChangeCipherSpec.
            int next = 4 + hello;
            if (next < messages.Length)
            {
                return "TLS 1.2 " + (messages[next] == 11 ? "new" : "resumed");
            }

            return changeCipherSpec ? "TLS 1.2 resumed" : null;
        }
    }
}
