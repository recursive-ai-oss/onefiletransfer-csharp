namespace RecursiveAI.OneFileTransfer.Sftp;

internal enum FileType : byte
{
    Regular = 1,
    Directory = 2,
    SymLink = 3,
    Special = 4,
    Unknown = 5,
}

// The ATTRS structure. Version 3 (draft-02 section 5) and versions 4 to 6 (drafts -04, -05 and -13) lay it out differently.
internal sealed record Attributes
{
    private const uint Size3 = 0x1;
    private const uint UidGid3 = 0x2;
    private const uint PermissionsFlag = 0x4;
    private const uint AccessTime = 0x8; // ACMODTIME in version 3
    private const uint CreateTime = 0x10;
    private const uint ModifyTime = 0x20;
    private const uint Acl = 0x40;
    private const uint OwnerGroup = 0x80;
    private const uint SubsecondTimes = 0x100;
    private const uint Bits = 0x200;
    private const uint AllocationSize = 0x400;
    private const uint TextHint = 0x800;
    private const uint MimeType = 0x1000;
    private const uint LinkCount = 0x2000;
    private const uint UntranslatedName = 0x4000;
    private const uint ChangeTime = 0x8000;
    private const uint Extended = 0x80000000;

    public ulong? Size { get; init; }

    public uint? Permissions { get; init; }

    public DateTimeOffset? Modified { get; init; }

    public FileType Type { get; init; } = FileType.Unknown;

    public static Attributes Read(PacketReader reader, int version)
    {
        uint flags = reader.UInt32();
        FileType type = FileType.Unknown;
        ulong? size = null;
        uint? permissions = null;
        DateTimeOffset? modified = null;
        if (version >= 4)
        {
            type = (FileType)reader.Byte();
        }

        if ((flags & Size3) != 0)
        {
            size = reader.UInt64();
        }

        if (version == 3)
        {
            if ((flags & UidGid3) != 0)
            {
                reader.UInt32();
                reader.UInt32();
            }

            if ((flags & PermissionsFlag) != 0)
            {
                permissions = reader.UInt32();
            }

            if ((flags & AccessTime) != 0)
            {
                reader.UInt32();
                modified = DateTimeOffset.FromUnixTimeSeconds(reader.UInt32());
            }

            if (permissions is { } mode)
            {
                type = (mode & 0xF000) switch
                {
                    0x4000 => FileType.Directory,
                    0x8000 => FileType.Regular,
                    0xA000 => FileType.SymLink,
                    0 => FileType.Unknown,
                    _ => FileType.Special,
                };
            }
        }
        else
        {
            if (version >= 6 && (flags & AllocationSize) != 0)
            {
                reader.UInt64();
            }

            if ((flags & OwnerGroup) != 0)
            {
                reader.Bytes();
                reader.Bytes();
            }

            if ((flags & PermissionsFlag) != 0)
            {
                permissions = reader.UInt32();
            }

            bool subsecond = (flags & SubsecondTimes) != 0;
            foreach (uint time in (ReadOnlySpan<uint>)[AccessTime, CreateTime, ModifyTime, ChangeTime])
            {
                if ((flags & time) == 0 || (time == ChangeTime && version < 6))
                {
                    continue;
                }

                long seconds = (long)reader.UInt64();
                if (subsecond)
                {
                    reader.UInt32();
                }

                // Times outside what .NET can hold are ignored.
                if (time == ModifyTime && seconds is >= 0 and <= 253402300799)
                {
                    modified = DateTimeOffset.FromUnixTimeSeconds(seconds);
                }
            }

            if ((flags & Acl) != 0)
            {
                reader.Bytes();
            }

            if (version >= 5 && (flags & Bits) != 0)
            {
                reader.UInt32();
                if (version >= 6)
                {
                    reader.UInt32();
                }
            }

            if (version >= 6)
            {
                if ((flags & TextHint) != 0)
                {
                    reader.Byte();
                }

                if ((flags & MimeType) != 0)
                {
                    reader.Bytes();
                }

                if ((flags & LinkCount) != 0)
                {
                    reader.UInt32();
                }

                if ((flags & UntranslatedName) != 0)
                {
                    reader.Bytes();
                }
            }
        }

        if ((flags & Extended) != 0)
        {
            // Each pair takes at least eight bytes, so a huge count runs out of packet at once.
            for (uint count = reader.UInt32(); count > 0; count--)
            {
                reader.Bytes();
                reader.Bytes();
            }
        }

        return new Attributes { Type = type, Size = size, Permissions = permissions, Modified = modified };
    }

    public void Write(PacketWriter writer, int version)
    {
        uint flags = (Size is null ? 0 : Size3) | (Permissions is null ? 0 : PermissionsFlag);
        long seconds = Modified?.ToUnixTimeSeconds() ?? 0;
        if (Modified is not null)
        {
            flags |= version == 3 ? AccessTime : ModifyTime;
        }

        writer.UInt32(flags);
        if (version >= 4)
        {
            writer.Byte((byte)Type);
        }

        if (Size is { } size)
        {
            writer.UInt64(size);
        }

        if (Permissions is { } permissions)
        {
            writer.UInt32(permissions);
        }

        if (Modified is not null)
        {
            if (version == 3)
            {
                uint time = (uint)Math.Clamp(seconds, 0, uint.MaxValue);
                writer.UInt32(time).UInt32(time);
            }
            else
            {
                writer.UInt64((ulong)seconds);
            }
        }
    }
}
