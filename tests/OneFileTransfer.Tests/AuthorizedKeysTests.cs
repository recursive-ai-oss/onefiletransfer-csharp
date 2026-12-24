using System.Globalization;
using System.Net;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Sessions;
using RecursiveAI.OneFileTransfer.Stores;
using RecursiveAI.OneFileTransfer.Users;

namespace OneFileTransfer.Tests;

/// <summary>
/// Public keys made with ssh-keygen (OpenSSH 10.2p1), with the fingerprints <c>ssh-keygen -l</c> printed for them. The two
/// sk- keys are constructed, not made on a security key: the Ed25519 and ECDSA points of the keys here wrapped with the
/// application "ssh:" as OpenSSH's PROTOCOL.u2f describes; <c>ssh-keygen -l</c> reads them.
/// </summary>
internal static class SshKeys
{
    public const string Ed25519 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFqJa5BvNjKprSGWVDlzOjT976ie/f9QnOOBwcErvTGj";

    public const string Ecdsa256 = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBEPNTr59f/L5O9ouroyYOXb7yHbObeSIu49Yngk3T98mjHnRYRrA7ANXtt1TqLVkQr0x7Gkhtyj9/Pj9AwxUxPk=";

    public const string Ecdsa384 = "ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBN3ZPRNN9uT/q5fbkIdO9qLSfzOvd8/fuvEPhN+B1p0HmY25GUkd3ncDGIKktE+2qBmPx755kE7ZIiH6K7UR/WSOcQPmD3kgWrxAdgxKlYM1JOP7o97VMMh7f7aFTd9LKA==";

    public const string Ecdsa521 = "ecdsa-sha2-nistp521 AAAAE2VjZHNhLXNoYTItbmlzdHA1MjEAAAAIbmlzdHA1MjEAAACFBAEfte00m6C/gVX5WT38ZCRvhbJtbtOD1CZ/uC0/vyN1asgTTD00t3y2n0TjOl+k+mk+QooaaOqhcxniLp0nqGHLoQDacxy0gDIlJpjc4zK9QOueA5tAFvf5svJeTsEfyK+fy1g+2dNXAbBWE2tsE9kQwh7+I+AIffgL7s90z+joKZY2gA==";

    public const string Rsa = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQDOnEARDKb5c2tAtw0k+CQsTn6XB2HMheGlfcZ8kWPX3XGDSKVF3mHpO7Hppu43+fje155gYtEnZ5JE2eTBiQIfLtAnChukY4fkASbG5dKL8KBqxlgLKOCtv16T2ZBm9JLCjdLXHGwXhGf8/CD78d16fIPkOQbimEcf0BAdn9MI5YNL6T7ACv9tiTnGMHUaIBw3epaex+Xj/aXGKSzf5HWATIiaXB8Tmyih++yNdBCs7g9rTt29qQceclU8XDtMfhEwtP/EvRB/wzv0gtwIrEeo6XzMcnvUin71+6Je5jzFWSbisl5H3OkyMxIjk/hJcMhVkesdRCPHBBKlETTnq3BL51mQ/X3GW5PUO+6Ur6hb1i9qbXLL1vtPdYwHvfrnLa+FvJs88XbmDnZgVSitgC5CohHzDU/VX0A3sUy9SGxZiM107xhJGYcQ+j9mNmU5QfLGL5uY3mqRMNVmcvxmT3C6K+sMTmz33XYMyLwyskQn2PQQzA4wfUVH7v0XQ6FH0Bc=";

    public const string SkEd25519 = "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIFqJa5BvNjKprSGWVDlzOjT976ie/f9QnOOBwcErvTGjAAAABHNzaDo=";

    public const string SkEcdsa = "sk-ecdsa-sha2-nistp256@openssh.com AAAAInNrLWVjZHNhLXNoYTItbmlzdHAyNTZAb3BlbnNzaC5jb20AAAAIbmlzdHAyNTYAAABBBEPNTr59f/L5O9ouroyYOXb7yHbObeSIu49Yngk3T98mjHnRYRrA7ANXtt1TqLVkQr0x7Gkhtyj9/Pj9AwxUxPkAAAAEc3NoOg==";

    public static PublicKeyCredential Credential(string userName, string line)
    {
        string[] parts = line.Split(' ');
        return new PublicKeyCredential(userName, parts[0], Convert.FromBase64String(parts[1]));
    }
}

public sealed class AuthorizedKeysTests : IDisposable
{
    private readonly string _directory = Directory.CreateTempSubdirectory("keys-").FullName;
    private readonly List<AuthorizedKeysProblem> _problems = [];
    private readonly ManualTime _time = new();
    private readonly MemoryFileStore _store = new();

    public AuthorizedKeysTests() => Mode(_directory, "700");

    public void Dispose()
    {
        Mode(_directory, "700");
        Directory.Delete(_directory, recursive: true);
    }

    private static void Mode(string path, string octal)
    {
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(path, (UnixFileMode)Convert.ToInt32(octal, 8));
        }
    }

    private string Write(string name, string content, string mode = "600")
    {
        string path = Path.Combine(_directory, name);
        File.WriteAllText(path, content);
        Mode(path, mode);
        return path;
    }

    private AuthorizedKeysUserProvider Provider(string? template = null, Func<string, User?>? userFor = null) =>
        new(template ?? Path.Combine(_directory, "{user}"), userFor ?? (name => new User(name, Storage.Custom(_store))))
        {
            StrictModesStopAt = _directory,
            OnProblem = _problems.Add,
            TimeProvider = _time,
        };

    private static TransferConnection From(string address) => new("sftp", new IPEndPoint(IPAddress.Parse(address), 40000), true);

    private async Task<bool> AcceptsAsync(string line, string key = SshKeys.Ed25519, string address = "192.0.2.10")
    {
        Write("alice", line + "\n");
        return await Provider().AuthenticateAsync(SshKeys.Credential("alice", key), From(address), default) is not null;
    }

    [Theory]
    [InlineData(SshKeys.Ed25519, "SHA256:VhTJ4Wmdm/grrRE85PJeL/O4UUbhOCvO6890pdewSLg")]
    [InlineData(SshKeys.Ecdsa256, "SHA256:HprqQ+JcJhH4xvksXX4YxwgePewLSITEjmJU6tPtdQ4")]
    [InlineData(SshKeys.Ecdsa384, "SHA256:vHD8KGdKcFnHqoqO/k0sksZVRLsDcnD+ip7PYaNKiNM")]
    [InlineData(SshKeys.Ecdsa521, "SHA256:t7gNGyktKqEa3MCEFaZoF17K3Sh3WD6IkpaeOi9jKR4")]
    [InlineData(SshKeys.Rsa, "SHA256:x4fL8V2IcyeEOooqaKm71zlj6QqnGygouY1ZkVpHXDE")]
    [InlineData(SshKeys.SkEd25519, "SHA256:MGxZU+FLmA2SFIJlwTjLvYGTl4wYXy32xyahKYnqGrI")]
    [InlineData(SshKeys.SkEcdsa, "SHA256:w0kDHmq3N/F3ttly2OzbESB4HpfFgn8G7HZmNqioLJY")]
    public async Task EveryKeyTypeMatchesAndItsFingerprintAgreesWithSshKeygen(string line, string fingerprint)
    {
        PublicKeyCredential key = SshKeys.Credential("alice", line);

        Assert.Equal(fingerprint, AuthorizedKeysUserProvider.Fingerprint(key.KeyBlob.Span));
        Assert.True(await AcceptsAsync(line + " a comment with spaces", line));
        Assert.False(await AcceptsAsync(line == SshKeys.Rsa ? SshKeys.Ed25519 : SshKeys.Rsa, line));
        Assert.Empty(_problems);
    }

    [Theory]
    // In a comment, in an option value and directly after the key data.
    [InlineData("restrict {0} comment\r{1}")]
    [InlineData("from=\"192.0.2.10 \r{1} \" {0}")]
    [InlineData("from=\"192.0.2.10\" {0}\r{1}")]
    public async Task AKeyHiddenBehindACarriageReturnDoesNotSignIn(string format)
    {
        string line = string.Format(CultureInfo.InvariantCulture, format, SshKeys.Ed25519, SshKeys.Ecdsa256);

        Assert.False(await AcceptsAsync(line, SshKeys.Ecdsa256));
    }

    [Fact]
    public async Task FilesWithCrLfEndingsWork()
    {
        string content = $"# comment\r\n\r\n{SshKeys.Ed25519}\r\nrestrict {SshKeys.Ecdsa256} comment\r\n{SshKeys.Ecdsa384}\r\r";

        Assert.True(await AcceptsAsync(content, SshKeys.Ed25519));
        Assert.True(await AcceptsAsync(content, SshKeys.Ecdsa256));
        Assert.True(await AcceptsAsync(content, SshKeys.Ecdsa384));
        Assert.Empty(_problems);
    }

    [Fact]
    public async Task ACarriageReturnInTheCommentLeavesTheLineAsItIs()
    {
        string line = $"from=\"192.0.2.10\" {SshKeys.Ed25519} one\rtwo";

        Assert.True(await AcceptsAsync(line));
        Assert.False(await AcceptsAsync(line, address: "198.51.100.1"));
        Assert.Empty(_problems);
    }

    [Theory]
    [InlineData("\r{0}")]
    [InlineData("restrict\r{0}")]
    [InlineData("restrict \r{0}")]
    [InlineData("no-pty,\rrestrict {0}")]
    [InlineData("environment=\"A=\rB\" {0}")]
    [InlineData("{0}\rcomment")]
    [InlineData("{0} comment\0")]
    [InlineData("{0}\0")]
    [InlineData("{0}\v")]
    public async Task ALineThatIsNotReadAsSshdWouldReadItIsNotUsed(string format)
    {
        Assert.False(await AcceptsAsync(string.Format(CultureInfo.InvariantCulture, format, SshKeys.Ed25519)));
        Assert.Single(_problems);
    }

    [Theory]
    // An unsupported or unknown option, a command that cannot be honoured, damaged options, a CR or a NUL.
    [InlineData("verify-required {0}")]
    [InlineData("no-such-option {0}")]
    [InlineData("command=\"/bin/true\" {0}")]
    [InlineData("command=\"internal-sftp -R\" {0}")]
    [InlineData("from=\"192.0.2.10/99\" {0}")]
    [InlineData("from=\"192.0.2.10 {0}")]
    [InlineData("command=\"x\"{0}")]
    [InlineData("no-pty,{0}")]
    [InlineData("no-pty\r {0}")]
    [InlineData("restrict\r{0}")]
    [InlineData("environment=\"A=\rB\" {0}")]
    [InlineData("restrict {0} comment\0")]
    [InlineData("no-such-option,principals=\"cert-authority\" {0}")]
    public async Task AKeyOnARefusedLineDoesNotSignInByAnotherLine(string format)
    {
        string refused = string.Format(CultureInfo.InvariantCulture, format, SshKeys.Ed25519);

        foreach (string content in new[] { $"{refused}\n{SshKeys.Ed25519}", $"{SshKeys.Ed25519}\n{refused}" })
        {
            _problems.Clear();

            Assert.False(await AcceptsAsync(content));
            Assert.EndsWith("its key is refused on every line of this file", Assert.Single(_problems).Reason, StringComparison.Ordinal);
        }

        // Other keys are not touched.
        Assert.True(await AcceptsAsync($"{refused}\n{SshKeys.Ecdsa256}", SshKeys.Ecdsa256));
    }

    [Fact]
    public async Task AKeyWithACarriageReturnInsideItIsStillRecognised()
    {
        int middle = SshKeys.Ed25519.Length - 20;
        string split = SshKeys.Ed25519[..middle] + "\r" + SshKeys.Ed25519[middle..];

        Assert.False(await AcceptsAsync($"verify-required {split}\n{SshKeys.Ed25519}"));
    }

    [Theory]
    // Lines that are good but do not apply now, and a certificate authority, leave a plain line for the key alone (as in sshd).
    [InlineData("from=\"198.51.100.1\" {0}")]
    [InlineData("from=\"!192.0.2.10,*\" {0}")]
    [InlineData("expiry-time=\"20000101\" {0}")]
    [InlineData("restrict,command=\"internal-sftp\" {0}")]
    [InlineData("cert-authority {0}")]
    [InlineData("Cert-Authority,command=\"/bin/true\" {0}")]
    [InlineData("principals=\"a b\",cert-authority {0}")]
    public async Task AnotherLineForTheKeyStillCounts(string format)
    {
        string other = string.Format(CultureInfo.InvariantCulture, format, SshKeys.Ed25519);

        Assert.True(await AcceptsAsync($"{other}\n{SshKeys.Ed25519}"));
        Assert.True(await AcceptsAsync($"{SshKeys.Ed25519}\n{other}"));
    }

    [Theory]
    // Restrictions that hold by themselves here, and grants of things never offered.
    [InlineData("restrict")]
    [InlineData("RESTRICT,pty,agent-forwarding,port-forwarding,user-rc,X11-forwarding")]
    [InlineData("no-agent-forwarding,no-port-forwarding,no-pty,no-user-rc,no-X11-forwarding,no-touch-required")]
    [InlineData("permitopen=\"192.0.2.1:80\",permitopen=\"192.0.2.2:25\",permitlisten=\"8080\",tunnel=\"0\"")]
    [InlineData("environment=\"GREETING=hello, \\\"world\\\"\",no-pty")]
    [InlineData("command=\"internal-sftp\"")]
    [InlineData("from=\"192.0.2.10\"")]
    [InlineData("from=\"198.51.100.1,192.0.2.0/24\"")]
    [InlineData("from=\"192.0.2.*,!192.0.2.11\"")]
    [InlineData("from=\"*,!198.51.100.0/24\"")]
    [InlineData("from=\"host.example.com,192.0.2.1?\"")]
    [InlineData("expiry-time=\"20300102Z\"")]
    [InlineData("expiry-time=\"203001010001Z\",no-pty")]
    public async Task OptionsThatCanBeHonouredAcceptTheKey(string options)
    {
        Assert.True(await AcceptsAsync($"{options} {SshKeys.Ed25519} comment"), string.Join(';', _problems));
        Assert.Empty(_problems);
    }

    [Theory]
    // Honoured, and not satisfied by this connection at this time.
    [InlineData("from=\"192.0.2.11\"")]
    [InlineData("from=\"198.51.100.0/24\"")]
    [InlineData("from=\"192.0.2.0/24,!192.0.2.10\"")]
    [InlineData("from=\"host.example.com\"")]
    [InlineData("from=\"*.example.com\"")]
    [InlineData("expiry-time=\"20300101Z\"")]
    [InlineData("expiry-time=\"203001010000Z\"")]
    [InlineData("expiry-time=\"20310101Z\",expiry-time=\"20290101Z\"")]
    public async Task OptionsThatForbidThisLoginRefuseItQuietly(string options)
    {
        Assert.False(await AcceptsAsync($"{options} {SshKeys.Ed25519}"));
        Assert.Empty(_problems);
    }

    [Theory]
    [InlineData("command=\"/bin/backup s3cr3t\"")]
    [InlineData("command=\"internal-sftp -R\"")]
    [InlineData("restrict,command=\"sh\"")]
    [InlineData("cert-authority")]
    [InlineData("principals=\"a\"")]
    [InlineData("from=\"192.0.2.10\",from=\"192.0.2.10\"")]
    [InlineData("command=\"internal-sftp\",command=\"internal-sftp\"")]
    [InlineData("cert-authority,principals=\"a\"")]
    [InlineData("verify-required")]
    [InlineData("no-such-option")]
    [InlineData("restrict=\"yes\"")]
    [InlineData("from")]
    [InlineData("from=192.0.2.10")]
    [InlineData("from=\"192.0.2.10/24\"")]
    [InlineData("from=\"192.0.2.0/33\"")]
    [InlineData("from=\"*,!bad.example.com\"")]
    [InlineData("from=\"\"")]
    [InlineData("expiry-time=\"2030-01-02\"")]
    [InlineData("expiry-time=\"20300102s3cr3t\"")]
    [InlineData("no-pty,,restrict")]
    [InlineData("no-pty,")]
    [InlineData("environment=\"s3cr3t")]
    [InlineData("environment=\"a\"s3cr3t")]
    public async Task OptionsThatCannotBeHonouredRefuseTheLineAndReportIt(string options)
    {
        Write("alice", $"# comment\n\n{options} {SshKeys.Ed25519}\n");

        Assert.Null(await Provider().AuthenticateAsync(SshKeys.Credential("alice", SshKeys.Ed25519), From("192.0.2.10"), default));
        AuthorizedKeysProblem problem = Assert.Single(_problems);
        Assert.Equal(3, problem.Line);
        Assert.DoesNotContain("s3cr3t", problem.ToString());
        Assert.DoesNotContain("AAAA", problem.ToString());
    }

    [Fact]
    public async Task BadLinesAreSkippedAndTheRestStillCount()
    {
        string wrongType = "ssh-rsa " + SshKeys.Ed25519.Split(' ')[1];
        string shortRsa = "ssh-rsa " + Convert.ToBase64String([0, 0, 0, 7, .. "ssh-rsa"u8, 0, 0, 0, 3, 1, 0, 1, 0, 0, 0, 64, .. new byte[64].Select(_ => (byte)0x7f)]);
        Write(
            "alice",
            "\uFEFFssh-ed25519\nssh-ed25519 !!!!\nssh-dss AAAA\n" + wrongType + "\n" + shortRsa + "\n"
            + "ssh-ed25519 " + new string('A', 256 * 1024) + "\r\n  \t" + SshKeys.Ed25519 + "\r\n");

        User? user = await Provider().AuthenticateAsync(SshKeys.Credential("alice", SshKeys.Ed25519), From("192.0.2.10"), default);

        Assert.Equal("alice", user?.Name);
        Assert.Equal([1, 2, 3, 4, 5, 6], _problems.Select(p => p.Line!.Value));
    }

    [Fact]
    public async Task OneFileCanServeASetOfUsersWithTheirOwnShape()
    {
        string file = Write("team", SshKeys.Ed25519 + "\n" + SshKeys.Rsa + "\n");
        var users = new[]
        {
            new StaticUser("alice", Storage.Custom(_store)) { Permissions = Permissions.ReadOnly, QuotaBytes = 7 },
            new StaticUser("off", Storage.Custom(_store)) { Enabled = false },
        };
        var host = Users.Host(new AuthorizedKeysUserProvider(file, users) { StrictModesStopAt = _directory });

        await using TransferSession alice = await host.LoginAsync(SshKeys.Credential("alice", SshKeys.Rsa), Users.Connection());
        Assert.Equal((Permissions.ReadOnly, 7L, "/alice"), (alice.User.Permissions, alice.User.QuotaBytes!.Value, alice.User.Root.Value));
        foreach (PublicKeyCredential refused in new[]
        {
            SshKeys.Credential("off", SshKeys.Ed25519),
            SshKeys.Credential("nobody", SshKeys.Ed25519),
            SshKeys.Credential("alice", SshKeys.Ecdsa256),
        })
        {
            AuthenticationFailedException e = await Assert.ThrowsAsync<AuthenticationFailedException>(
                async () => await host.LoginAsync(refused, Users.Connection()));
            Assert.Equal("Authentication failed.", e.Message);
        }
    }

    [Fact]
    public async Task ChangesTakeEffectAtOnce()
    {
        AuthorizedKeysUserProvider provider = Provider();
        PublicKeyCredential key = SshKeys.Credential("alice", SshKeys.Ed25519);
        Assert.Null(await provider.AuthenticateAsync(key, From("192.0.2.10"), default));

        string file = Write("alice", SshKeys.Ed25519);
        Assert.NotNull(await provider.AuthenticateAsync(key, From("192.0.2.10"), default));

        File.Delete(file);
        Assert.Null(await provider.AuthenticateAsync(key, From("192.0.2.10"), default));
        Assert.Empty(_problems);
    }

    [Fact]
    public async Task APerUserFileWithAStorageTargetNeedsNoUserList()
    {
        Write("alice", SshKeys.Ed25519);
        var provider = new AuthorizedKeysUserProvider(Path.Combine(_directory, "{user}"), Storage.Custom(_store))
        {
            StrictModesStopAt = _directory,
        };

        User? user = await provider.AuthenticateAsync(SshKeys.Credential("alice", SshKeys.Ed25519), From("192.0.2.10"), default);

        Assert.Equal("/alice", user?.Root.Value);
        Assert.Throws<ArgumentException>(() => new AuthorizedKeysUserProvider(Path.Combine(_directory, "all"), Storage.Custom(_store)));
    }

    [Theory]
    [InlineData("../outside")]
    [InlineData("..")]
    [InlineData(".")]
    [InlineData("a/b")]
    [InlineData("a\\b")]
    [InlineData("/etc/outside")]
    [InlineData("")]
    [InlineData("a\0b")]
    public async Task AUserNameCannotLeaveTheTemplateDirectory(string name)
    {
        // A key file sits wherever these names could lead.
        Directory.CreateDirectory(Path.Combine(_directory, "users", "a"));
        foreach (string target in new[] { "outside", Path.Combine("users", "a", "b"), Path.Combine("users", "a\\b"), Path.Combine("users", "key") })
        {
            Write(target, SshKeys.Ed25519);
        }

        var asked = new List<string>();
        AuthorizedKeysUserProvider provider = Provider(
            Path.Combine(_directory, "users", "{user}"),
            n =>
            {
                asked.Add(n);
                return new User("x", Storage.Custom(_store));
            });

        Assert.Null(await provider.AuthenticateAsync(SshKeys.Credential(name, SshKeys.Ed25519), From("192.0.2.10"), default));
        Assert.Empty(asked);
    }

    [Theory]
    [InlineData("620", "700", false)]
    [InlineData("602", "700", false)]
    [InlineData("600", "770", false)]
    [InlineData("600", "702", false)]
    [InlineData("600", "1777", false)]
    [InlineData("644", "755", true)]
    public async Task AFileOthersCouldWriteIsNotUsed(string fileMode, string directoryMode, bool accepted)
    {
        Assert.SkipWhen(OperatingSystem.IsWindows(), "Unix permission bits.");
        Write("alice", SshKeys.Ed25519, fileMode);
        Mode(_directory, directoryMode);

        Assert.Equal(accepted, await Provider().AuthenticateAsync(SshKeys.Credential("alice", SshKeys.Ed25519), From("192.0.2.10"), default) is not null);
        Assert.Equal(accepted ? 0 : 1, _problems.Count);
    }

    [Fact]
    public async Task DirectoriesFurtherUpAndLinksAreCheckedToo()
    {
        Assert.SkipWhen(OperatingSystem.IsWindows(), "Unix permission bits.");
        string middle = Directory.CreateDirectory(Path.Combine(_directory, "middle")).FullName;
        string keys = Directory.CreateDirectory(Path.Combine(middle, "keys")).FullName;
        Write(Path.Combine("middle", "keys", "real"), SshKeys.Ed25519);
        Mode(keys, "700");
        File.CreateSymbolicLink(Path.Combine(_directory, "alice"), Path.Combine("middle", "keys", "real"));
        AuthorizedKeysUserProvider provider = Provider();
        PublicKeyCredential key = SshKeys.Credential("alice", SshKeys.Ed25519);

        Mode(middle, "700");
        Assert.NotNull(await provider.AuthenticateAsync(key, From("192.0.2.10"), default));

        // Writable higher up: only with the sticky bit, which stops others renaming what is in it.
        Mode(middle, "770");
        Assert.Null(await provider.AuthenticateAsync(key, From("192.0.2.10"), default));
        Mode(middle, "1770");
        Assert.NotNull(await provider.AuthenticateAsync(key, From("192.0.2.10"), default));

        // The directory of the link's target counts, not only the link's own.
        Mode(keys, "770");
        Assert.Null(await provider.AuthenticateAsync(key, From("192.0.2.10"), default));
        var lax = new AuthorizedKeysUserProvider(Path.Combine(_directory, "{user}"), Storage.Custom(_store)) { StrictModes = false };
        Assert.NotNull(await lax.AuthenticateAsync(key, From("192.0.2.10"), default));
    }

    // What keeps "ALICE" from reading the file of "alice" where the file system ignores case.
    [Fact]
    public void AFileNameIsComparedAsSpelledOnDisk()
    {
        string file = Write("alice", SshKeys.Ed25519);

        Assert.True(KeyFile.IsSpelledExactly(file));
        Assert.False(KeyFile.IsSpelledExactly(Path.Combine(_directory, "ALICE")));
    }

    [Fact]
    public async Task ConfiguredAndPasswordFileUsersHaveKeys()
    {
        var targets = Users.Targets(_store);
        string keyOnly = SshKeys.Ed25519.Replace(' ', ':');
        string passwords = Write("users", $"alice:* publickey={keyOnly}\noff:* enabled=false publickey={keyOnly}\n");
        var configured = StaticUserProvider.FromJson(
            Users.Json($$"""
                { "name": "alice", "authorizedKeys": [ "from=\"192.0.2.0/24\" {{SshKeys.Ed25519}} laptop" ] },
                { "name": "off", "enabled": false, "authorizedKeys": [ "{{SshKeys.Ed25519}}" ] }
                """),
            targets);

        foreach (IUserAuthenticator provider in new IUserAuthenticator[] { configured, new PasswordFileUserProvider(passwords, targets) })
        {
            async Task<User?> Ask(string name, string key, string address = "192.0.2.10") =>
                await provider.AuthenticateAsync(SshKeys.Credential(name, key), From(address), default);

            Assert.Equal("alice", (await Ask("alice", SshKeys.Ed25519))?.Name);
            Assert.Null(await Ask("alice", SshKeys.Rsa));
            Assert.Null(await Ask("off", SshKeys.Ed25519));
            Assert.Null(await Ask("nobody", SshKeys.Ed25519));
        }

        Assert.Null(await configured.AuthenticateAsync(SshKeys.Credential("alice", SshKeys.Ed25519), From("198.51.100.1"), default));
    }

    [Theory]
    [InlineData("\"command=\\\"sh\\\" ssh-ed25519 AAAA\"")]
    [InlineData("\"ssh-ed25519 s3cr3t\"")]
    [InlineData("\"# s3cr3t\"")]
    [InlineData("null")]
    public void AKeyLineInAConfigurationMustBeUsable(string entry)
    {
        UserConfigurationException e = Assert.Throws<UserConfigurationException>(
            () => StaticUserProvider.FromJson(Users.Json($$"""{ "name": "a", "authorizedKeys": [ {{entry}} ] }"""), Users.Targets(_store)));

        Assert.Equal("$.users[0].authorizedKeys", e.JsonPath);
        Assert.DoesNotContain("s3cr3t", e.ToString());
    }
}
