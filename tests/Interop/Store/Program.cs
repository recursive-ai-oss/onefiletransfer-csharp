using System;
using System.IO;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Interop;
using RecursiveAI.OneFileTransfer.Stores;

// What the storage target holds, for the check scripts. The target comes from the environment (../Shared/InteropTarget.cs);
// local disk needs no help from here.
//   get <user> <path> <file>   writes the stored file there, or the stored directory with its contents; removes what is
//                              there when nothing is stored
//   put <file> <user> <path>   stores the file or the directory with its contents, and the directories above it
//   mkdir <user> <path>
//   rm <user> <path>           a file, or a directory with its contents; "" empties the user's root
//   ls <user> [path]           everything below, one name a line, directories ending in "/"
if (args.Length < 2 || InteropTarget.IsLocal)
{
    Console.Error.WriteLine("usage: Store get|put|mkdir|rm|ls ..., with OFT_TARGET set to a stand-in");
    return 64;
}

Storage storage = InteropTarget.Create(Storage.Memory());
StoredFiles Of(string user) => new(storage, user);
switch (args[0])
{
    case "get":
        {
            string path = args[2], file = args[3];
            FileEntry? entry = await Of(args[1]).StatAsync(path);
            if (Directory.Exists(file))
            {
                Directory.Delete(file, recursive: true);
            }
            else if (File.Exists(file))
            {
                File.Delete(file);
            }

            Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(file))!);
            if (entry is { IsDirectory: true })
            {
                Directory.CreateDirectory(file);
                foreach ((string name, FileEntry child) in await Of(args[1]).ListAsync(path))
                {
                    string copy = Path.Combine(file, name);
                    Directory.CreateDirectory(child.IsDirectory ? copy : Path.GetDirectoryName(copy)!);
                    if (!child.IsDirectory)
                    {
                        await File.WriteAllBytesAsync(copy, (await Of(args[1]).ReadAsync(path.Length == 0 ? name : path + "/" + name))!);
                    }
                }
            }
            else if (entry is not null)
            {
                await File.WriteAllBytesAsync(file, (await Of(args[1]).ReadAsync(path))!);
            }

            return 0;
        }

    case "put":
        {
            StoredFiles files = Of(args[2]);
            if (!Directory.Exists(args[1]))
            {
                await using FileStream single = File.OpenRead(args[1]);
                await files.WriteAsync(args[3], single);
                return 0;
            }

            await files.CreateDirectoryAsync(args[3]);
            foreach (string found in Directory.EnumerateFileSystemEntries(args[1], "*", SearchOption.AllDirectories))
            {
                string name = args[3] + "/" + Path.GetRelativePath(args[1], found).Replace('\\', '/');
                if (Directory.Exists(found))
                {
                    await files.CreateDirectoryAsync(name);
                }
                else
                {
                    await using FileStream content = File.OpenRead(found);
                    await files.WriteAsync(name, content);
                }
            }

            return 0;
        }

    case "mkdir":
        await Of(args[1]).CreateDirectoryAsync(args[2]);
        return 0;
    case "rm":
        await Of(args[1]).DeleteAsync(args[2]);
        return 0;
    case "ls":
        foreach ((string name, FileEntry entry) in await Of(args[1]).ListAsync(args.Length > 2 ? args[2] : ""))
        {
            Console.WriteLine(entry.IsDirectory ? name + "/" : name);
        }

        return 0;
    default:
        Console.Error.WriteLine("unknown: " + args[0]);
        return 64;
}
