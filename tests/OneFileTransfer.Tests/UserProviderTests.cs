using System.Net;
using System.Security.Cryptography;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Auditing;
using RecursiveAI.OneFileTransfer.Sessions;
using RecursiveAI.OneFileTransfer.Stores;
using RecursiveAI.OneFileTransfer.Users;

namespace OneFileTransfer.Tests;

internal static class Users
{
    public const string Password = "test-password-not-a-secret";
    public const string Secret = "test/secret+key-not-real";

    // Low counts keep the tests quick; the format carries them.
    public static readonly string Hash = PasswordHash.Create(Password, iterations: 1000);

    public static byte[] Json(string users) => Encoding.UTF8.GetBytes("{ \"users\": [" + users + "] }");

    public static Dictionary<string, Storage> Targets(MemoryFileStore store) => new()
    {
        ["default"] = Storage.Custom(store),
        ["shared"] = Storage.Custom(store, "shared"),
    };

    public static TransferHost Host(IUserAuthenticator users, List<AuditEvent>? audit = null) =>
        new(new TransferHostSettings { Authenticator = users, Audit = audit is null ? null : audit.Add });

    // A new address each time, so that the login back-off does not get in the way.
    private static int s_address;

    public static TransferConnection Connection()
    {
        int n = Interlocked.Increment(ref s_address);
        return new("test", new IPEndPoint(new IPAddress([10, (byte)(n >> 16), (byte)(n >> 8), (byte)n]), 50000), isEncrypted: true);
    }

    public static async Task<TransferSession> LoginAsync(TransferHost host, string name, string password = Password) =>
        await host.LoginAsync(new PasswordCredential(name, password), Connection());

    public static Task<AuthenticationFailedException> RefusedAsync(TransferHost host, string name, string password = Password) =>
        Assert.ThrowsAsync<AuthenticationFailedException>(async () => await LoginAsync(host, name, password));

    public static async Task<TransferSession> KeyLoginAsync(TransferHost host, string id, string secret)
    {
        using AccessKeyLogin login = await host.BeginAccessKeyLoginAsync(id, Connection());
        return SecretComparer.FixedTimeEquals(secret, login.SecretAccessKey) ? await login.AcceptAsync() : throw login.Reject();
    }
}

public class PasswordHashTests
{
    // RFC 7914 §11: PBKDF2 with HMAC-SHA-256, written in the string format.
    [Theory]
    [InlineData("passwd", "salt", 1,
        "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783")]
    [InlineData("Password", "NaCl", 80000,
        "4ddcd8f60b98be21830cee5ef22701f9641a4418d04c0414aeff08876b34ab56a1d425a1225833549adb841b51c9b3176a272bdebba1d078478f62b397f33c8d")]
    public void PublishedVectorsVerify(string password, string salt, int iterations, string expected)
    {
        string text = $"$pbkdf2-sha256$i={iterations}${B64(Encoding.ASCII.GetBytes(salt))}${B64(Convert.FromHexString(expected))}";

        Assert.True(PasswordHash.Verify(password, text));
        Assert.False(PasswordHash.Verify(password + "x", text));
    }

    // Made with other tools (OpenSSL's kdf command agrees on the second), with counts that are not the defaults: strings written
    // under one set of defaults must verify under any later one.
    [Theory]
    [InlineData("$pbkdf2-sha256$i=1000$MDEyMzQ1Njc4OWFiY2RlZg$MBp/OqA5ITig6neVCojfT0nFFHWF0Mq1ZuGD/yQ8IwM")]
    [InlineData("$pbkdf2-sha512$i=1000$MDEyMzQ1Njc4OWFiY2RlZg$TMvF1v0bbpQQ5SmO9KR+3hB+5SwdqXLeoH8bgN8A1WcXIBSkneI5kuD6MAfRKPteOypDGzlpzvaw8qW8gAyyVQ")]
    public void StringsWithOtherParametersVerify(string text)
    {
        Assert.True(PasswordHash.Verify("frozen-test-password", text));
        Assert.False(PasswordHash.Verify("Frozen-test-password", text));
    }

    // The output of the shell recipe in docs/users-and-passwords.md.
    [Fact]
    public void TheDocumentedShellRecipeMakesAHashThatVerifies() =>
        Assert.True(PasswordHash.Verify(
            "recipe-test-password",
            "$pbkdf2-sha256$i=600000$aEg14jIAE1trrSgcaKrQUA$7REkKNuT5kdY+yycokzL8XLB4BIzpk+F/LgcVH7nvPQ"));

    [Fact]
    public void CreateUsesTheDefaultsAndANewSaltEachTime()
    {
        string first = PasswordHash.Create("pässword ✓");
        string second = PasswordHash.Create("pässword ✓");
        string sha512 = PasswordHash.Create("p", hashAlgorithm: HashAlgorithmName.SHA512);

        Assert.StartsWith("$pbkdf2-sha256$i=600000$", first);
        Assert.StartsWith("$pbkdf2-sha512$i=220000$", sha512);
        Assert.NotEqual(first, second);
        Assert.True(PasswordHash.Verify("pässword ✓", first));
        Assert.True(PasswordHash.Verify("p", sha512));
    }

    [Theory]
    [InlineData("hunter2-plaintext")]
    [InlineData("$pbkdf2-sha1$i=1000$MDEyMzQ1Njc4OWFiY2RlZg$MBp/OqA5ITig6neVCojfT0nFFHWF0Mq1ZuGD/yQ8IwM")]
    [InlineData("$pbkdf2-sha256$i=10000001$MDEyMzQ1Njc4OWFiY2RlZg$MBp/OqA5ITig6neVCojfT0nFFHWF0Mq1ZuGD/yQ8IwM")]
    [InlineData("$pbkdf2-sha256$i=99999999999999999999$MDEyMzQ1Njc4OWFiY2RlZg$MBp/OqA5ITig6neVCojfT0nFFHWF0Mq1ZuGD/yQ8IwM")]
    [InlineData("$pbkdf2-sha256$i=01000$MDEyMzQ1Njc4OWFiY2RlZg$MBp/OqA5ITig6neVCojfT0nFFHWF0Mq1ZuGD/yQ8IwM")]
    [InlineData("$pbkdf2-sha256$i=0$MDEyMzQ1Njc4OWFiY2RlZg$MBp/OqA5ITig6neVCojfT0nFFHWF0Mq1ZuGD/yQ8IwM")]
    [InlineData("$pbkdf2-sha256$i=1000$MDE$MBp/OqA5ITig6neVCojfT0nFFHWF0Mq1ZuGD/yQ8IwM")]
    [InlineData("$pbkdf2-sha256$i=1000$MDEyMzQ1Njc4OWFiY2RlZg$MBp/OqA5ITig6neVCojfT0nFFHWF0Mq1ZuGD")]
    [InlineData("$pbkdf2-sha256$i=1000$MDEyMzQ1Njc4OWFiY2RlZg$MBp/OqA5ITig6neVCojfT0nFFHWF0Mq1ZuGD/yQ8Iw")]
    [InlineData("$pbkdf2-sha256$i=1000$MDEyMzQ1Njc4OWFiY2RlZg$MBp/OqA5ITig6neVCojfT0nFFHWF0Mq1ZuGD yQ8IwM")]
    [InlineData("$pbkdf2-sha256$i=1000$MDEyMzQ1Njc4OWFiY2RlZg")]
    public void DamagedStringsAreRefusedWithoutBeingRepeated(string text)
    {
        FormatException e = Assert.Throws<FormatException>(() => PasswordHash.Verify("x", text));

        Assert.DoesNotContain("MDEy", e.ToString());
        Assert.DoesNotContain("hunter2", e.ToString());
    }

    [Fact]
    public void OverlongAndInvalidPasswordsAreRefused()
    {
        string tooLong = new('a', PasswordHash.MaxPasswordLength + 1);

        Assert.Throws<ArgumentException>(() => PasswordHash.Create(tooLong));
        Assert.Throws<ArgumentException>(() => PasswordHash.Create("bad \ud800"));
        Assert.False(PasswordHash.Verify(tooLong, Users.Hash));
        Assert.Throws<ArgumentOutOfRangeException>(() => PasswordHash.Create("p", PasswordHash.MaxIterations + 1));
    }

    private static string B64(byte[] bytes) => Convert.ToBase64String(bytes).TrimEnd('=');
}

public class StaticUserTests
{
    private static string Config => $$"""
        // test users
        {
          "name": "alice",
          "passwordHash": "{{Users.Hash}}",
          "accessKeys": [ { "accessKeyId": "AKIDTEST", "secretAccessKey": "{{Users.Secret}}" } ],
          "permissions": [ "read", "list", "write" ],
          "quotaBytes": 10,
          "directory": "inbox/{user}",
        },
        { "name": "bob", "passwordHash": "{{Users.Hash}}", "storage": "shared", "permissions": [] },
        { "name": "carol", "passwordHash": "{{Users.Hash}}", "enabled": false,
          "accessKeys": [ { "accessKeyId": "AKIDCAROL", "secretAccessKey": "{{Users.Secret}}" } ] },
        { "name": "dave", "accessKeys": [ { "accessKeyId": "AKIDDAVE", "secretAccessKey": "{{Users.Secret}}" } ] }
        """;

    [Fact]
    public async Task ConfiguredUsersLogInWithTheirRootPermissionsAndQuota()
    {
        var store = new MemoryFileStore();
        TransferHost host = Users.Host(StaticUserProvider.FromJson(Users.Json(Config), Users.Targets(store)));

        await using TransferSession alice = await Users.LoginAsync(host, "alice");
        Assert.Equal(Permissions.Read | Permissions.List | Permissions.Write, alice.User.Permissions);
        Assert.Equal(10, alice.User.QuotaBytes);
        Assert.Equal("/alice/inbox/alice", alice.User.Root.Value);
        Assert.Same(store, alice.User.Store);
        await Rig.UploadAsync(alice, "a", "12345");
        Assert.NotNull(await store.StatAsync(VirtualPath.Parse("alice/inbox/alice/a")));
        await Assert.ThrowsAsync<QuotaExceededException>(() => Rig.UploadAsync(alice, "b", "1234567"));
        await Assert.ThrowsAsync<PermissionDeniedException>(async () => await alice.DeleteFileAsync(VirtualPath.Parse("a")));

        await using TransferSession bob = await Users.LoginAsync(host, "bob");
        Assert.Equal("/shared", bob.User.Root.Value);
        Assert.Equal(Permissions.None, bob.User.Permissions);
        await Assert.ThrowsAsync<PermissionDeniedException>(() => Rig.UploadAsync(bob, "c", "1"));

        await Users.RefusedAsync(host, "alice", "wrong");
        await Users.RefusedAsync(host, "Alice");
        await Users.RefusedAsync(host, "dave");
        await Users.RefusedAsync(host, "dave", "");
    }

    [Fact]
    public async Task AccessKeysLogInUnlessUnknownWrongOrDisabled()
    {
        TransferHost host = Users.Host(StaticUserProvider.FromJson(Users.Json(Config), Users.Targets(new MemoryFileStore())));

        await using TransferSession dave = await Users.KeyLoginAsync(host, "AKIDDAVE", Users.Secret);
        Assert.Equal("dave", dave.User.Name);
        Assert.Equal(Permissions.All, dave.User.Permissions);
        Assert.Null(dave.User.QuotaBytes);

        await Assert.ThrowsAsync<AuthenticationFailedException>(() => Users.KeyLoginAsync(host, "AKIDDAVE", "wrong"));
        await Assert.ThrowsAsync<AuthenticationFailedException>(() => Users.KeyLoginAsync(host, "AKIDNOBODY", Users.Secret));
        await Assert.ThrowsAsync<AuthenticationFailedException>(() => Users.KeyLoginAsync(host, "AKIDCAROL", Users.Secret));
    }

    [Fact]
    public async Task UsersGivenInCodeAndTheMemoryTarget()
    {
        var provider = new StaticUserProvider([new StaticUser("erin", Storage.Memory()) { PasswordHash = Users.Hash }]);

        await using TransferSession erin = await Users.LoginAsync(Users.Host(provider), "erin");

        Assert.Equal("/erin", erin.User.Root.Value);
    }

    [Fact]
    public async Task EveryPasswordCheckDoesTheSameWork()
    {
        // Hashes of different ages and functions: nobody's login may cost less than an unknown name's.
        Storage storage = Storage.Memory();
        var provider = new StaticUserProvider(
        [
            new StaticUser("old", storage) { PasswordHash = PasswordHash.Create(Users.Password, 100) },
            new StaticUser("new", storage) { PasswordHash = PasswordHash.Create(Users.Password, 3000) },
            new StaticUser("other", storage) { PasswordHash = PasswordHash.Create(Users.Password, 500, HashAlgorithmName.SHA512) },
            new StaticUser("off", storage) { PasswordHash = PasswordHash.Create(Users.Password, 100), Enabled = false },
            new StaticUser("keys", storage),
        ]);
        var work = new SortedDictionary<string, long>(StringComparer.Ordinal);
        provider.WorkDone = (algorithm, iterations) => work[algorithm.Name!] = work.GetValueOrDefault(algorithm.Name!) + iterations;
        TransferHost host = Users.Host(provider);

        async Task<string> CostAsync(string name, string password, bool accepted)
        {
            work.Clear();
            if (accepted)
            {
                await (await Users.LoginAsync(host, name, password)).DisposeAsync();
            }
            else
            {
                AuthenticationFailedException e = await Users.RefusedAsync(host, name, password);
                Assert.Equal("Authentication failed.", e.Message);
                Assert.Null(e.InnerException);
                Assert.Null(e.RetryAfter);
            }

            return string.Join(",", work.Select(w => $"{w.Key}={w.Value}"));
        }

        const string Expected = "SHA256=3000,SHA512=500";
        foreach (string name in new[] { "old", "new", "other" })
        {
            Assert.Equal(Expected, await CostAsync(name, Users.Password, accepted: true));
            Assert.Equal(Expected, await CostAsync(name, "wrong", accepted: false));
        }

        Assert.Equal(Expected, await CostAsync("nobody", Users.Password, accepted: false));
        Assert.Equal(Expected, await CostAsync("off", Users.Password, accepted: false));
        Assert.Equal(Expected, await CostAsync("off", "wrong", accepted: false));
        Assert.Equal(Expected, await CostAsync("keys", Users.Password, accepted: false));
        Assert.Equal(Expected, await CostAsync("new", new string('a', PasswordHash.MaxPasswordLength + 1), accepted: false));
    }

    [Fact]
    public async Task ASetWithoutPasswordsStillHashes()
    {
        var provider = new StaticUserProvider([]);
        long work = 0;
        provider.WorkDone = (_, iterations) => work += iterations;

        await Users.RefusedAsync(Users.Host(provider), "nobody");

        Assert.Equal(PasswordHash.DefaultIterations, work);
    }

    [Fact]
    public async Task ProvidersAreAskedInOrder()
    {
        Storage storage = Storage.Memory();
        string other = PasswordHash.Create("second-password", 1000);
        var first = new StaticUserProvider([new StaticUser("alice", storage) { PasswordHash = Users.Hash, QuotaBytes = 1 }]);
        var second = new StaticUserProvider(
        [
            new StaticUser("alice", storage) { PasswordHash = other, QuotaBytes = 2 },
            new StaticUser("bob", storage)
            {
                PasswordHash = Users.Hash,
                AccessKeys = [new AccessKeyConfiguration { AccessKeyId = "AKIDBOB", SecretAccessKey = Users.Secret }],
            },
        ]);
        var callback = CallbackAuthenticator.Passwords((name, _) => name == "carol" ? new User(name, storage) : null);
        TransferHost host = Users.Host(new CompositeUserProvider(first, callback, second));

        Assert.Equal(1, (await Users.LoginAsync(host, "alice")).User.QuotaBytes);
        Assert.Equal(2, (await Users.LoginAsync(host, "alice", "second-password")).User.QuotaBytes);
        Assert.Equal("bob", (await Users.LoginAsync(host, "bob")).User.Name);
        Assert.Equal("carol", (await Users.LoginAsync(host, "carol", "any")).User.Name);
        Assert.Equal("bob", (await Users.KeyLoginAsync(host, "AKIDBOB", Users.Secret)).User.Name);
        await Users.RefusedAsync(host, "bob", "wrong");
        await Assert.ThrowsAsync<AuthenticationFailedException>(() => Users.KeyLoginAsync(host, "AKIDNOBODY", Users.Secret));
    }

    // The path names the place; what was written there never appears.
    [Theory]
    [InlineData("""{ "name": "a" """, null)]
    [InlineData("""{ "name": "a", "secret-s3cr3t": 1 }""", "$.users[0].secret-s3cr3t")]
    [InlineData("""{ "name": "a", "name": "s3cr3t" }""", null)]
    [InlineData("""{ "name": "a", "quotaBytes": "s3cr3t" }""", "$.users[0].quotaBytes")]
    [InlineData("""{ "name": "a", "passwordHash": s3cr3t }""", "$.users[0].passwordHash")]
    [InlineData("""{ "name": "a" }, { "name": "a" }""", "$.users[1].name")]
    [InlineData("""{ "passwordHash": "s3cr3t" }""", "$.users[0].name")]
    [InlineData("""null""", "$.users[0]")]
    [InlineData("""{ "name": "../s3cr3t" }""", "$.users[0].storage")]
    [InlineData("""{ "name": "a:b" }""", "$.users[0].name")]
    [InlineData("""{ "name": "a", "password": "s3cr3t" }""", "$.users[0].password")]
    [InlineData("""{ "name": "a", "passwordHash": "s3cr3t" }""", "$.users[0].passwordHash")]
    [InlineData("""{ "name": "a", "passwordHash": "$pbkdf2-sha256$i=1000$MDEyMzQ1Njc4OWFiY2RlZg$MBp/OqA5" }""", "$.users[0].passwordHash")]
    [InlineData("""{ "name": "a", "passwordHash": "$pbkdf2-sha256$i=2000000000$MDEyMzQ1Njc4OWFiY2RlZg$MBp/OqA5ITig6neVCojfT0nFFHWF0Mq1ZuGD/yQ8IwM" }""", "$.users[0].passwordHash")]
    [InlineData("""{ "name": "a", "permissions": [ "s3cr3t" ] }""", "$.users[0].permissions")]
    [InlineData("""{ "name": "a", "storage": "s3cr3t" }""", "$.users[0].storage")]
    [InlineData("""{ "name": "a", "directory": "../s3cr3t" }""", "$.users[0].directory")]
    [InlineData("""{ "name": "a", "quotaBytes": -1 }""", "$.users[0].quotaBytes")]
    [InlineData("""{ "name": "a", "accessKeys": [ null ] }""", "$.users[0].accessKeys")]
    [InlineData("""{ "name": "a", "accessKeys": [ { "accessKeyId": "A/B", "secretAccessKey": "s3cr3t" } ] }""", "$.users[0].accessKeys")]
    [InlineData("""{ "name": "a", "accessKeys": [ { "accessKeyId": "A", "secretAccessKey": "s3cr3t with space" } ] }""", "$.users[0].accessKeys")]
    [InlineData("""{ "name": "a", "accessKeys": [ { "accessKeyId": "A", "secretAccessKey": "s3cr3t" } ] }, { "name": "b", "accessKeys": [ { "accessKeyId": "A", "secretAccessKey": "s3cr3t" } ] }""", "$.users[1].accessKeys")]
    public void BadConfigurationNamesThePlaceAndNeverTheValue(string users, string? path)
    {
        UserConfigurationException e = Assert.Throws<UserConfigurationException>(
            () => StaticUserProvider.FromJson(Users.Json(users), Users.Targets(new MemoryFileStore())));

        if (path is null)
        {
            Assert.True(e.Line > 0 || e.JsonPath is not null, e.Message);
        }
        else
        {
            Assert.Equal(path, e.JsonPath);
        }

        // An unknown property's name is part of the path; no value ever is.
        Assert.DoesNotContain("s3cr3t", e.ToString().Replace("secret-s3cr3t", "", StringComparison.Ordinal));
    }

    [Fact]
    public void APlainTextPasswordSaysHowToMakeAHash()
    {
        UserConfigurationException e = Assert.Throws<UserConfigurationException>(
            () => StaticUserProvider.FromJson(Users.Json("""{ "name": "a", "password": "x" }"""), Users.Targets(new MemoryFileStore())));

        Assert.Contains("PasswordHash.Create", e.Message);
    }

    [Fact]
    public void AFileIsReadAndItsSizeBounded()
    {
        string path = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName());
        try
        {
            File.WriteAllBytes(path, [0xEF, 0xBB, 0xBF, .. Users.Json("""{ "name": "a" }""")]);
            StaticUserProvider.FromJsonFile(path, Storage.Memory());
            File.WriteAllText(path, new string(' ', StaticUserProvider.MaxFileBytes + 1));
            Assert.Throws<UserConfigurationException>(() => StaticUserProvider.FromJsonFile(path, Storage.Memory()));
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public async Task NoSecretReachesAuditRecordsOrStrings()
    {
        var audit = new List<AuditEvent>();
        TransferHost host = Users.Host(StaticUserProvider.FromJson(Users.Json(Config), Users.Targets(new MemoryFileStore())), audit);
        await (await Users.LoginAsync(host, "alice")).DisposeAsync();
        await Users.RefusedAsync(host, "alice", "wrong-s3cr3t");
        await (await Users.KeyLoginAsync(host, "AKIDTEST", Users.Secret)).DisposeAsync();
        await Assert.ThrowsAsync<AuthenticationFailedException>(() => Users.KeyLoginAsync(host, "AKIDTEST", "wrong-s3cr3t"));

        var key = new AccessKeyConfiguration { AccessKeyId = "A", SecretAccessKey = Users.Secret };
        object[] printed =
        [
            .. audit,
            key,
            new StaticUser("a", Storage.Memory()) { PasswordHash = Users.Hash, AccessKeys = [key] },
            new UserConfiguration { Name = "a", PasswordHash = Users.Hash, Password = Users.Password, AccessKeys = [key] },
            new PasswordCredential("a", Users.Password),
        ];

        Assert.NotEmpty(audit);
        foreach (string text in printed.Select(o => o.ToString()!))
        {
            Assert.DoesNotContain(Users.Secret, text);
            Assert.DoesNotContain(Users.Password, text);
            Assert.DoesNotContain("s3cr3t", text);
            Assert.DoesNotContain("pbkdf2", text);
        }
    }
}
