using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Sessions;
using RecursiveAI.OneFileTransfer.Stores;
using RecursiveAI.OneFileTransfer.Users;

namespace OneFileTransfer.Tests;

public sealed class PasswordFileTests : IDisposable
{
    private readonly string _directory = Directory.CreateTempSubdirectory("users-").FullName;
    private readonly ManualTime _time = new();
    private readonly List<Exception> _failures = [];
    private readonly MemoryFileStore _store = new();

    private string File_ => Path.Combine(_directory, "users");

    public void Dispose() => Directory.Delete(_directory, recursive: true);

    // Writes the file and dates it, in the test's own time.
    private void Write(string content, int secondsOld = 10)
    {
        File.WriteAllText(File_, content);
        File.SetLastWriteTimeUtc(File_, _time.Now.UtcDateTime.AddSeconds(-secondsOld));
    }

    private PasswordFileUserProvider Provider() =>
        new(File_, Users.Targets(_store)) { TimeProvider = _time, OnReloadFailed = _failures.Add };

    private static string Line(string name, string options = "") => $"{name}:{Users.Hash} {options}\n";

    [Fact]
    public async Task UsersLogInWithTheirRootPermissionsAndQuota()
    {
        Write(
            "\uFEFF# test users\r\n\r\n"
            + Line("alice", "permissions=read,list,write quota=10 directory=inbox")
            + Line("bob", "storage=shared permissions=none")
            + Line("carol", $"enabled=false key=AKIDCAROL:{Users.Secret}")
            + $"dave:* key=AKIDDAVE:{Users.Secret} key=AKIDDAVE2:with:colon#and=signs\r\n"
            + Line("erin smith"));
        TransferHost host = Users.Host(Provider());

        await using TransferSession alice = await Users.LoginAsync(host, "alice");
        Assert.Equal(Permissions.Read | Permissions.List | Permissions.Write, alice.User.Permissions);
        Assert.Equal(10, alice.User.QuotaBytes);
        Assert.Equal("/alice/inbox", alice.User.Root.Value);
        await Assert.ThrowsAsync<QuotaExceededException>(() => Rig.UploadAsync(alice, "b", "12345678901"));
        await using TransferSession bob = await Users.LoginAsync(host, "bob");
        Assert.Equal("/shared", bob.User.Root.Value);
        await Assert.ThrowsAsync<PermissionDeniedException>(() => Rig.UploadAsync(bob, "c", "1"));
        await using TransferSession erin = await Users.LoginAsync(host, "erin smith");
        await using TransferSession dave = await Users.KeyLoginAsync(host, "AKIDDAVE2", "with:colon#and=signs");
        Assert.Equal("dave", dave.User.Name);

        await Users.RefusedAsync(host, "alice", "wrong");
        await Users.RefusedAsync(host, "nobody");
        await Users.RefusedAsync(host, "carol");
        await Users.RefusedAsync(host, "dave", "*");
        await Assert.ThrowsAsync<AuthenticationFailedException>(() => Users.KeyLoginAsync(host, "AKIDDAVE", "wrong"));
        await Assert.ThrowsAsync<AuthenticationFailedException>(() => Users.KeyLoginAsync(host, "AKIDCAROL", Users.Secret));
    }

    [Fact]
    public async Task AChangedFileIsTakenOnceItIsQuiet()
    {
        Write(Line("alice"), secondsOld: 100);
        TransferHost host = Users.Host(Provider());

        // Just written: it may not be finished.
        Write(Line("bob"), secondsOld: 0);
        await (await Users.LoginAsync(host, "alice")).DisposeAsync();
        await Users.RefusedAsync(host, "bob");

        _time.Now = _time.Now.AddSeconds(2);
        await (await Users.LoginAsync(host, "bob")).DisposeAsync();
        await Users.RefusedAsync(host, "alice");

        // Replaced by renaming, with a time in the past.
        string next = File_ + ".new";
        File.WriteAllText(next, Line("carol"));
        File.SetLastWriteTimeUtc(next, _time.Now.UtcDateTime.AddDays(-1));
        File.Move(next, File_, overwrite: true);
        await (await Users.LoginAsync(host, "carol")).DisposeAsync();
        Assert.Empty(_failures);
    }

    [Fact]
    public async Task AHalfWrittenOrBadFileKeepsTheLastGoodUsersAndIsReportedOnce()
    {
        Write(Line("alice"), secondsOld: 100);
        PasswordFileUserProvider provider = Provider();
        TransferHost host = Users.Host(provider);
        string whole = Line("bob") + Line("carol");

        // Stopped in the middle of the second line, or truncated and not yet written.
        int age = 50;
        foreach (string partial in new[] { whole[..(Line("bob").Length + 8)], "", "bob:hunter2\n" })
        {
            Write(partial, secondsOld: age--);
            await (await Users.LoginAsync(host, "alice")).DisposeAsync();
            await Users.RefusedAsync(host, "bob");
            Assert.IsType<UserConfigurationException>(provider.LastReloadError);
        }

        Assert.Equal(3, _failures.Count);
        Assert.Equal(1, ((UserConfigurationException)_failures[^1]).Line);
        Assert.DoesNotContain("hunter2", string.Join('\n', _failures));
        Assert.Throws<UserConfigurationException>(provider.Reload);

        File.Delete(File_);
        await (await Users.LoginAsync(host, "alice")).DisposeAsync();
        await (await Users.LoginAsync(host, "alice")).DisposeAsync();
        Assert.Equal(4, _failures.Count);
        Assert.IsType<FileNotFoundException>(provider.LastReloadError);

        Write(whole);
        await (await Users.LoginAsync(host, "bob")).DisposeAsync();
        Assert.Null(provider.LastReloadError);
        Assert.Equal(4, _failures.Count);
    }

    [Fact]
    public async Task ReloadTakesAFileAtOnce()
    {
        Write(Line("alice"), secondsOld: 100);
        PasswordFileUserProvider provider = Provider();

        Write(Line("bob"), secondsOld: 0);
        provider.Reload();

        await (await Users.LoginAsync(Users.Host(provider), "bob")).DisposeAsync();
    }

    [Theory]
    [InlineData("s3cr3t")]
    [InlineData("a:")]
    [InlineData("a:s3cr3t")]
    [InlineData("a:* s3cr3t")]
    [InlineData("a:* s3cr3t=1")]
    [InlineData("a:* password=s3cr3t")]
    [InlineData("a:* quota=s3cr3t")]
    [InlineData("a:* quota=99999999999999999999")]
    [InlineData("a:* permissions=read,s3cr3t")]
    [InlineData("a:* enabled=s3cr3t")]
    [InlineData("a:* storage=s3cr3t")]
    [InlineData("a:* directory=../s3cr3t")]
    [InlineData("a:* quota=1 quota=2")]
    [InlineData("a:* key=s3cr3t")]
    [InlineData("a:* key=A:")]
    [InlineData("a:$pbkdf2-sha256$i=2000000000$MDEyMzQ1Njc4OWFiY2RlZg$MBp/OqA5ITig6neVCojfT0nFFHWF0Mq1ZuGD/yQ8IwM")]
    [InlineData("a:$pbkdf2-sha256$i=1000$MDEyMzQ1Njc4OWFiY2RlZg$MBp/OqA5ITig")]
    [InlineData("good:*")]
    [InlineData(" :* key=A:s3cr3t")]
    public void ABadLineIsNamedByNumberAndNotRepeated(string line)
    {
        Write("good:*\n# comment\n" + line + "\n");

        UserConfigurationException e = Assert.Throws<UserConfigurationException>(Provider);

        Assert.Equal(3, e.Line);
        Assert.DoesNotContain("s3cr3t", e.ToString());
        Assert.DoesNotContain("MDEy", e.ToString());
    }

    [Fact]
    public void OverlongLinesAndFilesAreRefused()
    {
        foreach (int length in new[] { 8193, 100_000 })
        {
            Write("good:*\n" + new string('a', length) + "\n");
            Assert.Equal(2, Assert.Throws<UserConfigurationException>(Provider).Line);
        }

        Write("# " + new string('a', PasswordFileUserProvider.MaxFileBytes) + "\n");
        Assert.Throws<UserConfigurationException>(Provider);
        File.WriteAllBytes(File_, [(byte)'a', (byte)':', 0xff, (byte)'\n']);
        Assert.Equal(1, Assert.Throws<UserConfigurationException>(Provider).Line);
    }
}
