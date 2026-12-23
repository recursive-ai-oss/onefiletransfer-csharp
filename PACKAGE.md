# OneFileTransfer for .NET

**Host SFTP, FTPS, WebDAV, AS2 and S3-compatible file servers inside a .NET application, or connect to them as a client.** Files go to local disk, Amazon S3, Azure Blob Storage, Google Cloud Storage or your own code, each user stays in their own folder, and your code is called for every finished upload.

```csharp
var users = StaticUserProvider.FromJsonFile("users.json", Storage.Local("files"));

await using var server = SftpServer.Listen(2222, "host_key", auth: users,
    onUpload: async (user, path, stream) =>
    {
        var hash = await SHA256.HashDataAsync(stream);
        Console.WriteLine($"{user.Name} uploaded {path}, SHA-256 {Convert.ToHexStringLower(hash)}");
    });

await server.RunAsync();
```

That is a complete SFTP server. Any SFTP client can log in as a user from `users.json` and upload. To keep the files in S3 instead, change `Storage.Local("files")` to `Storage.S3("my-bucket")`: each user gets their own prefix. [Users and passwords](https://github.com/recursive-ai-oss/onefiletransfer-csharp/blob/main/docs/users-and-passwords.md) shows how to write `users.json`, or check logins with your own code instead.

## Why OneFileTransfer

- **One library for every protocol.** Users, permissions, quotas, storage and events work the same whether a file arrives over SFTP, FTPS, WebDAV, AS2 or S3. Adding a protocol is one more `Listen` call.
- **You only see whole files.** An upload is stored when it is complete. One that is cut off never replaces the file that was there, and you can check a file and refuse it before it is stored.
- **Clients use the same storage.** Pull a partner's SFTP folder straight into an S3 bucket, with no temporary files of your own.
- **Safe defaults.** Plaintext FTP is off, users can't leave their folder, repeated failed logins are slowed down, and connections and sizes are limited.
- **Few dependencies.** The core package needs only .NET itself. Local disk, S3, Azure and Google Cloud storage are all in it, and every package works with Native AOT and trimming.

## Works with

Tested against the programs your users and partners have:

- **SFTP:** OpenSSH, WinSCP, FileZilla, Cyberduck, SSH.NET
- **FTP and FTPS:** FileZilla, curl, lftp, Cyberduck, vsftpd, Pure-FTPd, FileZilla Server
- **WebDAV:** Windows Explorer, macOS, LibreOffice, Cyberduck, rclone, davfs2
- **AS2:** OpenAS2, mendelson AS2, pyas2lib
- **S3:** AWS CLI, AWS SDK for .NET, rclone, s3cmd, Cyberduck

## Packages

| Package | What it adds |
|---|---|
| `RecursiveAI.OneFileTransfer` | Users, storage and events. The other packages bring it in |
| `RecursiveAI.OneFileTransfer.Sftp` | SFTP server and client |
| `RecursiveAI.OneFileTransfer.Ftp` | FTP and FTPS server and client |
| `RecursiveAI.OneFileTransfer.WebDav` | WebDAV server and client, for Windows Explorer, macOS and other WebDAV programs |
| `RecursiveAI.OneFileTransfer.As2` | AS2 sending and receiving, with signed receipts |
| `RecursiveAI.OneFileTransfer.S3` | A server that S3 tools and SDKs can upload to |
| `RecursiveAI.OneFileTransfer.AspNetCore` | All of them inside an ASP.NET Core application |

```sh
dotnet add package RecursiveAI.OneFileTransfer.Sftp
```

They target .NET 10.

## Learn more

- [Samples](https://github.com/recursive-ai-oss/onefiletransfer-csharp/blob/main/samples/README.md): a small program for each job, ready to run
- Servers: [SFTP](https://github.com/recursive-ai-oss/onefiletransfer-csharp/blob/main/docs/sftp.md), [FTP and FTPS](https://github.com/recursive-ai-oss/onefiletransfer-csharp/blob/main/docs/ftp-server.md), [WebDAV](https://github.com/recursive-ai-oss/onefiletransfer-csharp/blob/main/docs/webdav-server.md), [AS2](https://github.com/recursive-ai-oss/onefiletransfer-csharp/blob/main/docs/as2.md), [S3](https://github.com/recursive-ai-oss/onefiletransfer-csharp/blob/main/docs/s3-server.md), [ASP.NET Core](https://github.com/recursive-ai-oss/onefiletransfer-csharp/blob/main/docs/aspnetcore.md)
- Clients: [SFTP](https://github.com/recursive-ai-oss/onefiletransfer-csharp/blob/main/docs/sftp.md), [FTP and FTPS](https://github.com/recursive-ai-oss/onefiletransfer-csharp/blob/main/docs/ftp-client.md), [WebDAV](https://github.com/recursive-ai-oss/onefiletransfer-csharp/blob/main/docs/webdav-client.md)
- [Storage and users](https://github.com/recursive-ai-oss/onefiletransfer-csharp/blob/main/docs/storage-and-users.md), [passwords and keys](https://github.com/recursive-ai-oss/onefiletransfer-csharp/blob/main/docs/users-and-passwords.md), [uploads and events](https://github.com/recursive-ai-oss/onefiletransfer-csharp/blob/main/docs/events-and-commits.md), [limits](https://github.com/recursive-ai-oss/onefiletransfer-csharp/blob/main/docs/limits.md)

## Limits

- AS2 support is not Drummond certified, which some retail and healthcare partners ask for.
- The S3 server covers objects, listings, multipart uploads and presigned URLs. It has no versioning, lifecycle rules or bucket policies.
- Cloud storage is tested against local stand-ins only, not against the live services: MinIO and SeaweedFS for Amazon S3 and Cloudflare R2, Azurite for Azure Blob Storage, and fake-gcs-server for Google Cloud Storage.
- This project is unaffiliated with other products of similar name.

## License

[MIT](https://github.com/recursive-ai-oss/onefiletransfer-csharp/blob/main/LICENSE-MIT) or [Apache 2.0](https://github.com/recursive-ai-oss/onefiletransfer-csharp/blob/main/LICENSE-APACHE), at your option.
