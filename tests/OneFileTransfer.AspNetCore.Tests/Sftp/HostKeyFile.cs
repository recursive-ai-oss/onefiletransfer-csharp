using System.Buffers.Binary;
using System.Security.Cryptography;

namespace OneFileTransfer.AspNetCore.Tests;

/// <summary>Writes test keys in OpenSSH's private key format (its PROTOCOL.key), so that no program is needed to make them.</summary>
internal static class HostKeyFile
{
    /// <summary>Writes an ECDSA P-256 key, readable by its owner only, and returns its fingerprint.</summary>
    public static string Write(string path, bool encrypted = false)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        ECParameters parameters = key.ExportParameters(includePrivateParameters: true);
        byte[] point = [4, .. parameters.Q.X!, .. parameters.Q.Y!];
        byte[] publicKey = [.. Text("ecdsa-sha2-nistp256"), .. Text("nistp256"), .. String(point)];

        // An mpint: no leading zero bytes, except the one that keeps a set high bit from being a sign.
        byte[] secret = [.. parameters.D!.SkipWhile(b => b == 0)];
        secret = secret[0] < 0x80 ? secret : [0, .. secret];
        byte[] fields = [0, 0, 0, 1, 0, 0, 0, 1, .. publicKey, .. String(secret), .. Text("test")];
        byte[] padded = [.. fields, .. Enumerable.Range(1, (8 - (fields.Length % 8)) % 8).Select(i => (byte)i)];

        // An encrypted key here is only a header that says so, over noise: enough to be asked for a passphrase.
        byte[] options = encrypted ? [.. String(RandomNumberGenerator.GetBytes(16)), 0, 0, 0, 16] : [];
        byte[] content =
        [
            .. "openssh-key-v1\0"u8,
            .. Text(encrypted ? "aes256-ctr" : "none"),
            .. Text(encrypted ? "bcrypt" : "none"),
            .. String(options),
            0, 0, 0, 1,
            .. String(publicKey),
            .. String(encrypted ? RandomNumberGenerator.GetBytes(padded.Length / 16 * 16 + 16) : padded),
        ];
        Directory.CreateDirectory(System.IO.Path.GetDirectoryName(path)!);
        File.WriteAllText(path, PemEncoding.WriteString("OPENSSH PRIVATE KEY", content) + "\n");
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }

        return "SHA256:" + Convert.ToBase64String(SHA256.HashData(publicKey)).TrimEnd('=');
    }

    private static byte[] Text(string text) => String(Encoding.ASCII.GetBytes(text));

    private static byte[] String(ReadOnlySpan<byte> value)
    {
        byte[] result = new byte[4 + value.Length];
        BinaryPrimitives.WriteInt32BigEndian(result, value.Length);
        value.CopyTo(result.AsSpan(4));
        return result;
    }
}
