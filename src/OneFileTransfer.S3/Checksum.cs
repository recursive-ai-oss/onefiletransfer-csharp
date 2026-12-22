using System.Buffers.Binary;
using System.Numerics;
using System.Security.Cryptography;

namespace RecursiveAI.OneFileTransfer.S3;

// The object integrity checksums of the Amazon S3 User Guide ("Checking object integrity"), sent as base64 of the big-endian
// value. They detect corruption; authenticity comes from the request signature.
internal abstract class Checksum : IDisposable
{
    public const string HeaderPrefix = "x-amz-checksum-";

    // Lower-case header name, or null for one that is not supported.
    public static Checksum? Create(string headerName) => headerName switch
    {
        HeaderPrefix + "crc32" => new Crc32Checksum(),
        HeaderPrefix + "crc32c" => new Crc32CChecksum(),
        HeaderPrefix + "crc64nvme" => new Crc64NvmeChecksum(),
        HeaderPrefix + "sha1" => new HashChecksum(HashAlgorithmName.SHA1),
        HeaderPrefix + "sha256" => new HashChecksum(HashAlgorithmName.SHA256),
        _ => null,
    };

    public abstract void Append(ReadOnlySpan<byte> data);

    public abstract byte[] Finish();

    public virtual void Dispose()
    {
    }

    private sealed class HashChecksum(HashAlgorithmName algorithm) : Checksum
    {
        private readonly IncrementalHash _hash = IncrementalHash.CreateHash(algorithm);

        public override void Append(ReadOnlySpan<byte> data) => _hash.AppendData(data);

        public override byte[] Finish() => _hash.GetHashAndReset();

        public override void Dispose()
        {
            _hash.Dispose();
            base.Dispose();
        }
    }

    // CRC-32 as in RFC 1952 section 8: polynomial 0x04C11DB7, reflected.
    private sealed class Crc32Checksum : Checksum
    {
        private static readonly uint[] Table = MakeTable();
        private uint _value = uint.MaxValue;

        public override void Append(ReadOnlySpan<byte> data)
        {
            uint value = _value;
            foreach (byte b in data)
            {
                value = Table[(byte)(value ^ b)] ^ (value >> 8);
            }

            _value = value;
        }

        public override byte[] Finish()
        {
            byte[] result = new byte[4];
            BinaryPrimitives.WriteUInt32BigEndian(result, ~_value);
            return result;
        }

        private static uint[] MakeTable()
        {
            uint[] table = new uint[256];
            for (uint i = 0; i < 256; i++)
            {
                uint value = i;
                for (int bit = 0; bit < 8; bit++)
                {
                    value = (value & 1) != 0 ? (value >> 1) ^ 0xEDB88320u : value >> 1;
                }

                table[i] = value;
            }

            return table;
        }
    }

    // CRC-32C (RFC 3720 appendix B.4), which the runtime computes with the processor's instruction where there is one.
    private sealed class Crc32CChecksum : Checksum
    {
        private uint _value = uint.MaxValue;

        public override void Append(ReadOnlySpan<byte> data)
        {
            uint value = _value;
            while (data.Length >= 8)
            {
                value = BitOperations.Crc32C(value, BinaryPrimitives.ReadUInt64LittleEndian(data));
                data = data[8..];
            }

            foreach (byte b in data)
            {
                value = BitOperations.Crc32C(value, b);
            }

            _value = value;
        }

        public override byte[] Finish()
        {
            byte[] result = new byte[4];
            BinaryPrimitives.WriteUInt32BigEndian(result, ~_value);
            return result;
        }
    }

    // CRC-64/NVME: polynomial 0xAD93D23594C93659, reflected, all ones in and out. Eight bytes at a time.
    private sealed class Crc64NvmeChecksum : Checksum
    {
        private static readonly ulong[][] Tables = MakeTables();
        private ulong _value = ulong.MaxValue;

        public override void Append(ReadOnlySpan<byte> data)
        {
            ulong value = _value;
            while (data.Length >= 8)
            {
                value ^= BinaryPrimitives.ReadUInt64LittleEndian(data);
                value = Tables[7][(byte)value] ^ Tables[6][(byte)(value >> 8)]
                    ^ Tables[5][(byte)(value >> 16)] ^ Tables[4][(byte)(value >> 24)]
                    ^ Tables[3][(byte)(value >> 32)] ^ Tables[2][(byte)(value >> 40)]
                    ^ Tables[1][(byte)(value >> 48)] ^ Tables[0][(byte)(value >> 56)];
                data = data[8..];
            }

            foreach (byte b in data)
            {
                value = Tables[0][(byte)(value ^ b)] ^ (value >> 8);
            }

            _value = value;
        }

        public override byte[] Finish()
        {
            byte[] result = new byte[8];
            BinaryPrimitives.WriteUInt64BigEndian(result, ~_value);
            return result;
        }

        private static ulong[][] MakeTables()
        {
            ulong[][] tables = new ulong[8][];
            for (int t = 0; t < 8; t++)
            {
                tables[t] = new ulong[256];
            }

            for (int i = 0; i < 256; i++)
            {
                ulong value = (ulong)i;
                for (int bit = 0; bit < 8; bit++)
                {
                    value = (value & 1) != 0 ? (value >> 1) ^ 0x9A6C9329AC4BC9B5UL : value >> 1;
                }

                tables[0][i] = value;
            }

            for (int t = 1; t < 8; t++)
            {
                for (int i = 0; i < 256; i++)
                {
                    tables[t][i] = tables[0][(byte)tables[t - 1][i]] ^ (tables[t - 1][i] >> 8);
                }
            }

            return tables;
        }
    }
}
