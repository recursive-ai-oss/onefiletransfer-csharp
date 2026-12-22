# OneFileTransfer for .NET

File transfer as a library: let your application receive and serve files with one model for users, storage and events. Uploads become visible only when complete, every user is confined to their own root, and your code hears about each file.

The core package, `RecursiveAI.OneFileTransfer`, provides that model: users and authentication callbacks, permissions and quotas, path confinement, a storage contract with an in-memory target, commit-on-completion uploads with a pre-commit hook, events, audit records, limits with login back-off, and TLS settings. It depends on the .NET base class library alone and is trimming and Native AOT compatible.

```csharp
var storage = Storage.Memory();
var host = new TransferHost(new TransferHostSettings
{
    Authenticator = CallbackAuthenticator.Passwords((name, password) =>
        name == "alice" && SecretComparer.FixedTimeEquals(password, alicePassword) ? new User(name, storage) : null),
    Events = new TransferEvents
    {
        OnUpload = async (upload, ct) =>
        {
            await using var content = await upload.OpenReadAsync(ct);
            await ProcessAsync(upload.User.Name, upload.Path, content);
        },
    },
});

// What a protocol front end does for each peer.
await using var session = await host.LoginAsync(new PasswordCredential(name, password), connection);
await using var file = await session.OpenUploadAsync(session.Resolve(VirtualPath.Root, "report.csv"));
await file.CopyFromAsync(source);
await file.CompleteAsync();
```

See [storage and users](https://github.com/recursive-ai-oss/onefiletransfer-csharp/blob/main/docs/storage-and-users.md), [paths](https://github.com/recursive-ai-oss/onefiletransfer-csharp/blob/main/docs/paths.md), [uploads, events and audit](https://github.com/recursive-ai-oss/onefiletransfer-csharp/blob/main/docs/events-and-commits.md) and [limits](https://github.com/recursive-ai-oss/onefiletransfer-csharp/blob/main/docs/limits.md).

## Limits

- The core package holds the model only. It has no network servers or clients, and its only storage target keeps files in memory; other targets implement `IFileStore`.
- AS2 support is not Drummond certified.
- This project is unaffiliated with other products of similar name.

## License

[MIT](https://github.com/recursive-ai-oss/onefiletransfer-csharp/blob/main/LICENSE-MIT) or [Apache 2.0](https://github.com/recursive-ai-oss/onefiletransfer-csharp/blob/main/LICENSE-APACHE), at your option.
