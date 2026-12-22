using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Auditing;
using RecursiveAI.OneFileTransfer.Limits;
using RecursiveAI.OneFileTransfer.Users;

namespace OneFileTransfer.Tests;

public sealed class LoginExchangeTests
{
    // The rig's authenticator knows passwords only, so every key is refused.
    private static readonly PublicKeyCredential Key = new("alice", "ssh-ed25519", new byte[] { 1, 2, 3 });

    private static readonly TransferLimits OneFailure = new() { MaxLoginFailuresPerAddress = 1, LoginBackoff = TimeSpan.FromMinutes(1) };

    [Fact]
    public async Task RefusedKeysCountOnceWhenTheConnectionEnds()
    {
        var rig = new Rig(new TransferLimits { MaxLoginFailuresPerAddress = 2, LoginBackoff = TimeSpan.FromMinutes(1) });
        var exchange = rig.Host.BeginLoginExchange(Rig.Connection());
        for (int i = 0; i < 4; i++)
        {
            Assert.False(await exchange.CheckPublicKeyAsync(Key));
        }

        await Assert.ThrowsAsync<AuthenticationFailedException>(async () => await exchange.LoginAsync(Key));
        Assert.Empty(rig.Audit);

        exchange.Dispose();
        exchange.Dispose();

        AuditEvent record = Assert.Single(rig.Audit);
        Assert.Equal((AuditOutcome.Denied, "alice", "5 public keys refused"), (record.Outcome, record.UserName, record.Detail));

        // One failure of the two allowed, so a login still works.
        await using var session = await rig.LoginAsync();
    }

    [Fact]
    public async Task AConnectionThatLogsInCountsNoRefusedKey()
    {
        var rig = new Rig(OneFailure);
        using (var exchange = rig.Host.BeginLoginExchange(Rig.Connection()))
        {
            Assert.False(await exchange.CheckPublicKeyAsync(Key));
            await using var session = await exchange.LoginAsync(new PasswordCredential("alice", Rig.Password));
        }

        Assert.DoesNotContain(rig.Audit, a => a.Outcome == AuditOutcome.Denied);
        await using var next = await rig.LoginAsync();
    }

    [Fact]
    public async Task KeysAreRefusedWhileBackingOffAndAddNothing()
    {
        var rig = new Rig(OneFailure);
        using (var first = rig.Host.BeginLoginExchange(Rig.Connection()))
        {
            await first.CheckPublicKeyAsync(Key);
        }

        using (var second = rig.Host.BeginLoginExchange(Rig.Connection()))
        {
            Assert.False(await second.CheckPublicKeyAsync(Key));
        }

        Assert.Equal(["1 public key refused", "backing off"], rig.Audit.Select(a => a.Detail));
    }
}
