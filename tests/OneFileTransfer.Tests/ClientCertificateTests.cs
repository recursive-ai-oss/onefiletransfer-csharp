using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Sessions;
using RecursiveAI.OneFileTransfer.Stores;
using RecursiveAI.OneFileTransfer.Users;

namespace OneFileTransfer.Tests;

/// <summary>Test certificates, made as the tests run.</summary>
internal static class Certificates
{
    private const string ClientAuth = "1.3.6.1.5.5.7.3.2";
    private const string ServerAuth = "1.3.6.1.5.5.7.3.1";

    private static readonly DateTimeOffset Now = DateTimeOffset.UtcNow;

    public static X509Certificate2 Authority(string subject, X509Certificate2? issuer = null)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest(subject, key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
        if (issuer is null)
        {
            return request.CreateSelfSigned(Now.AddDays(-30), Now.AddDays(30));
        }

        using X509Certificate2 unkeyed = request.Create(issuer, Now.AddDays(-20), Now.AddDays(20), RandomNumberGenerator.GetBytes(8));
        return unkeyed.CopyWithPrivateKey(key);
    }

    /// <summary>A client certificate, self-signed when there is no issuer.</summary>
    public static X509Certificate2 Client(
        X509Certificate2? issuer,
        string subject = "CN=alice, O=Example",
        string? usage = ClientAuth,
        int fromDays = -1,
        int toDays = 1,
        bool isAuthority = false)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest(subject, key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(isAuthority, false, 0, false));
        if (usage is not null)
        {
            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid(usage)], false));
        }

        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName("alice.example.com");
        names.AddEmailAddress("Alice@example.com");
        names.AddUri(new Uri("urn:example:partner:alice"));
        request.CertificateExtensions.Add(names.Build());
        return issuer is null
            ? request.CreateSelfSigned(Now.AddDays(fromDays), Now.AddDays(toDays))
            : request.Create(issuer, Now.AddDays(fromDays), Now.AddDays(toDays), RandomNumberGenerator.GetBytes(8));
    }

    public static string Server => ServerAuth;

    public static string Sha256(X509Certificate2 certificate) => certificate.GetCertHashString(HashAlgorithmName.SHA256);
}

public sealed class ClientCertificateTests : IDisposable
{
    private readonly X509Certificate2 _root = Certificates.Authority("CN=Test Root");
    private readonly X509Certificate2 _otherRoot = Certificates.Authority("CN=Test Root");
    private readonly string _directory = Directory.CreateTempSubdirectory("certs-").FullName;

    public void Dispose()
    {
        _root.Dispose();
        _otherRoot.Dispose();
        Directory.Delete(_directory, recursive: true);
    }

    private static StaticUserProvider Provider(params CertificateMatch[] matches) =>
        new([new StaticUser("alice", Storage.Memory()) { Certificates = matches }]);

    private static async Task<string?> AskAsync(IUserAuthenticator provider, X509Certificate2 certificate, string? name = null) =>
        (await provider.AuthenticateAsync(new ClientCertificateCredential(certificate, name), Users.Connection(), default))?.Name;

    private static CertificateMatch[] EveryName(ClientCertificateAuthority authority) =>
    [
        CertificateMatch.Subject(authority, "CN=alice, O=Example"),
        CertificateMatch.DnsName(authority, "ALICE.example.com"),
        CertificateMatch.EmailAddress(authority, "Alice@EXAMPLE.com"),
        CertificateMatch.UniformResourceIdentifier(authority, "urn:example:partner:alice"),
    ];

    [Fact]
    public async Task ACertificateOfTheNamedAuthorityLogsInByEachKindOfName()
    {
        var authority = new ClientCertificateAuthority([_root]);
        using X509Certificate2 good = Certificates.Client(_root);

        foreach (CertificateMatch match in EveryName(authority))
        {
            Assert.Equal("alice", await AskAsync(Provider(match), good));
            Assert.Equal("alice", await AskAsync(Provider(match), good, "alice"));
            Assert.Null(await AskAsync(Provider(match), good, "bob"));
        }

        foreach (CertificateMatch match in new[]
        {
            CertificateMatch.Subject(authority, "CN=alice"),
            CertificateMatch.Subject(authority, "O=Example, CN=alice"),
            CertificateMatch.Subject(authority, "CN=Alice, O=Example"),
            CertificateMatch.DnsName(authority, "bob.example.com"),
            CertificateMatch.EmailAddress(authority, "alice@example.com"),
            CertificateMatch.UniformResourceIdentifier(authority, "urn:example:partner:Alice"),
            CertificateMatch.DnsName(authority, "urn:example:partner:alice"),
        })
        {
            Assert.Null(await AskAsync(Provider(match), good));
        }
    }

    [Fact]
    public async Task CertificatesThatFailACheckAreRefused()
    {
        var authority = new ClientCertificateAuthority([_root]);
        using X509Certificate2 selfSignedCopy = Certificates.Client(null);
        using X509Certificate2 sameNameOtherIssuer = Certificates.Client(_otherRoot);
        using X509Certificate2 expired = Certificates.Client(_root, fromDays: -5, toDays: -2);
        using X509Certificate2 notYet = Certificates.Client(_root, fromDays: 2, toDays: 5);
        using X509Certificate2 noUsage = Certificates.Client(_root, usage: null);
        using X509Certificate2 serverOnly = Certificates.Client(_root, usage: Certificates.Server);
        using X509Certificate2 anAuthority = Certificates.Client(_root, isAuthority: true);

        foreach (X509Certificate2 bad in new[] { selfSignedCopy, sameNameOtherIssuer, expired, notYet, noUsage, serverOnly, anAuthority, _root })
        {
            foreach (CertificateMatch match in EveryName(authority))
            {
                Assert.Null(await AskAsync(Provider(match), bad));
            }
        }
    }

    [Fact]
    public async Task APinnedCertificateNeedsNoAuthorityButStillItsDatesAndUsage()
    {
        using X509Certificate2 pinned = Certificates.Client(null);
        using X509Certificate2 twin = Certificates.Client(null);
        using X509Certificate2 expired = Certificates.Client(null, fromDays: -5, toDays: -2);
        using X509Certificate2 noUsage = Certificates.Client(null, usage: null);
        string colons = string.Join(':', Certificates.Sha256(pinned).Chunk(2).Select(c => new string(c))).ToLowerInvariant();

        Assert.Equal("alice", await AskAsync(Provider(CertificateMatch.Fingerprint(colons)), pinned));
        Assert.Null(await AskAsync(Provider(CertificateMatch.Fingerprint(colons)), twin));
        Assert.Null(await AskAsync(Provider(CertificateMatch.Fingerprint(Certificates.Sha256(expired))), expired));
        Assert.Null(await AskAsync(Provider(CertificateMatch.Fingerprint(Certificates.Sha256(noUsage))), noUsage));
        Assert.Throws<FormatException>(() => CertificateMatch.Fingerprint("abcd"));
    }

    [Fact]
    public async Task IntermediatesAreListedWithTheRootAndRevokedCertificatesRefused()
    {
        using X509Certificate2 intermediate = Certificates.Authority("CN=Test Intermediate", _root);
        using X509Certificate2 leaf = Certificates.Client(intermediate, toDays: 1);
        var complete = new ClientCertificateAuthority([_root, intermediate]);
        var without = new ClientCertificateAuthority([_root]);
        var revoking = new ClientCertificateAuthority([_root, intermediate]) { RevokedCertificates = [Certificates.Sha256(leaf)] };

        Assert.Equal("alice", await AskAsync(Provider(CertificateMatch.DnsName(complete, "alice.example.com")), leaf));
        Assert.Null(await AskAsync(Provider(CertificateMatch.DnsName(without, "alice.example.com")), leaf));
        Assert.Null(await AskAsync(Provider(CertificateMatch.DnsName(revoking, "alice.example.com")), leaf));

        // An intermediate is not a trust anchor, and a client certificate is not an authority.
        Assert.Throws<ArgumentException>(() => new ClientCertificateAuthority([intermediate]));
        Assert.Throws<ArgumentException>(() => new ClientCertificateAuthority([leaf]));
    }

    [Fact]
    public async Task RevocationCheckingFailsClosed()
    {
        // The test authority publishes no revocation list, so the status cannot be established.
        var authority = new ClientCertificateAuthority([_root]) { RevocationMode = X509RevocationMode.Offline };
        using X509Certificate2 leaf = Certificates.Client(_root);

        Assert.Null(await AskAsync(Provider(CertificateMatch.DnsName(authority, "alice.example.com")), leaf));
    }

    [Fact]
    public async Task ACertificateMatchingTwoUsersNeedsAName()
    {
        using X509Certificate2 shared = Certificates.Client(null);
        CertificateMatch match = CertificateMatch.Fingerprint(Certificates.Sha256(shared));
        var provider = new StaticUserProvider(
        [
            new StaticUser("alice", Storage.Memory()) { Certificates = [match] },
            new StaticUser("bob", Storage.Memory()) { Certificates = [match] },
            new StaticUser("off", Storage.Memory()) { Certificates = [match], Enabled = false },
        ]);

        Assert.Null(await AskAsync(provider, shared));
        Assert.Equal("bob", await AskAsync(provider, shared, "bob"));
        Assert.Null(await AskAsync(provider, shared, "off"));
        Assert.Null(await AskAsync(provider, shared, "nobody"));
    }

    [Fact]
    public async Task ACallbackSeesOnlyCertificatesThatPassAndCannotChangeTheName()
    {
        var seen = new List<string?>();
        var storage = Storage.Memory();
        var provider = new ClientCertificateUserProvider(
            new ClientCertificateAuthority([_root]),
            (certificate, name, _) =>
            {
                seen.Add(name);
                return new(new User("alice", storage));
            });
        using X509Certificate2 good = Certificates.Client(_root);
        using X509Certificate2 foreign = Certificates.Client(_otherRoot);
        using X509Certificate2 noUsage = Certificates.Client(_root, usage: null);

        Assert.Equal("alice", await AskAsync(provider, good));
        Assert.Null(await AskAsync(provider, good, "bob"));
        Assert.Null(await AskAsync(provider, foreign));
        Assert.Null(await AskAsync(provider, noUsage));
        Assert.Equal([null, "bob"], seen);
        Assert.Null(await provider.AuthenticateAsync(new PasswordCredential("alice", "x"), Users.Connection(), default));
    }

    [Fact]
    public async Task ConfiguredAndPasswordFileUsersHaveCertificates()
    {
        File.WriteAllText(Path.Combine(_directory, "ca.pem"), _root.ExportCertificatePem());
        using X509Certificate2 named = Certificates.Client(_root);
        using X509Certificate2 pinned = Certificates.Client(null, "CN=pinned");
        string config = Path.Combine(_directory, "users.json");
        File.WriteAllBytes(config, Encoding.UTF8.GetBytes($$"""
            {
              "certificateAuthorities": [ { "name": "partners", "certificateFile": "ca.pem" } ],
              "users": [
                { "name": "alice", "certificates": [ { "authority": "partners", "subject": "CN=alice, O=Example" } ] },
                { "name": "carol", "certificates": [ { "sha256": "{{Certificates.Sha256(pinned)}}" } ] },
                { "name": "off", "enabled": false, "certificates": [ { "sha256": "{{Certificates.Sha256(pinned)}}" } ] }
              ]
            }
            """));
        var store = new MemoryFileStore();
        var configured = StaticUserProvider.FromJsonFile(config, Users.Targets(store));
        string passwords = Path.Combine(_directory, "users");
        File.WriteAllText(passwords, $"carol:* certificate={Certificates.Sha256(pinned)}\n");

        Assert.Equal("alice", await AskAsync(configured, named));
        Assert.Equal("carol", await AskAsync(configured, pinned, "carol"));
        Assert.Null(await AskAsync(configured, pinned, "off"));
        Assert.Equal("carol", await AskAsync(new PasswordFileUserProvider(passwords, Users.Targets(store)), pinned));

        await using TransferSession session = await Users.Host(configured)
            .LoginAsync(new ClientCertificateCredential(named), Users.Connection());
        Assert.Equal("alice", session.User.Name);
    }

    [Theory]
    [InlineData("""{ "sha256": "s3cr3t" }""")]
    [InlineData("""{ "subject": "CN=a" }""")]
    [InlineData("""{ "authority": "nobody", "subject": "CN=a" }""")]
    [InlineData("""{ "authority": "partners" }""")]
    [InlineData("""{ "authority": "partners", "subject": "CN=a", "email": "a@b" }""")]
    [InlineData("""{ "authority": "partners", "subject": "s3cr3t" }""")]
    [InlineData("""{ "sha256": "00", "subject": "CN=a" }""")]
    [InlineData("null")]
    public void ABadCertificateEntryNamesThePlace(string entry)
    {
        File.WriteAllText(Path.Combine(_directory, "ca.pem"), _root.ExportCertificatePem());
        byte[] json = Encoding.UTF8.GetBytes($$"""
            { "certificateAuthorities": [ { "name": "partners", "certificateFile": {{System.Text.Json.JsonSerializer.Serialize(Path.Combine(_directory, "ca.pem"))}} } ],
              "users": [ { "name": "a", "certificates": [ {{entry}} ] } ] }
            """);

        UserConfigurationException e = Assert.Throws<UserConfigurationException>(
            () => StaticUserProvider.FromJson(json, Users.Targets(new MemoryFileStore())));

        Assert.Equal("$.users[0].certificates", e.JsonPath);
        Assert.DoesNotContain("s3cr3t", e.Message);
    }

    [Theory]
    [InlineData("""{ "certificateFile": "x" }""", "name")]
    [InlineData("""{ "name": "a" }""", "certificateFile")]
    [InlineData("""{ "name": "a", "certificateFile": "/nonexistent/ca.pem" }""", "certificateFile")]
    [InlineData("""{ "name": "a", "certificateFile": "x", "revocation": "maybe" }""", "revocation")]
    public void ABadAuthorityNamesThePlace(string authority, string field)
    {
        UserConfigurationException e = Assert.Throws<UserConfigurationException>(() => StaticUserProvider.FromJson(
            Encoding.UTF8.GetBytes($$"""{ "certificateAuthorities": [ {{authority}} ], "users": [] }"""),
            Users.Targets(new MemoryFileStore())));

        Assert.Equal("$.certificateAuthorities[0]." + field, e.JsonPath);
    }
}
