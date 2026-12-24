using System.Net;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Sessions;
using RecursiveAI.OneFileTransfer.Users;

namespace OneFileTransfer.Tests;

public sealed class PasswordCheckGateTests
{
    private const string Password = "test-password-not-a-secret";

    private static TransferConnection From(int host, TimeSpan? patience = null, Func<bool>? gone = null) =>
        new("test", new IPEndPoint(IPAddress.Parse($"192.0.2.{host}"), 1000), true) { Patience = patience, IsGone = gone };

    private static CancellationToken Cancel => TestContext.Current.CancellationToken;

    [Fact]
    public async Task AnAddressThatFloodsDoesNotDelayAnotherByItsWholeLine()
    {
        var gate = new PasswordCheckGate(1);
        PasswordCheckGate.Place first = await gate.EnterAsync(From(1), Cancel);
        Task<PasswordCheckGate.Place>[] flood = [.. Enumerable.Range(0, 5).Select(_ => gate.EnterAsync(From(1), Cancel).AsTask())];
        Task<PasswordCheckGate.Place> other = gate.EnterAsync(From(2), Cancel).AsTask();

        first.Dispose();
        (await flood[0]).Dispose();
        (await other.WaitAsync(TimeSpan.FromSeconds(10), Cancel)).Dispose();
        foreach (Task<PasswordCheckGate.Place> waiting in flood[1..])
        {
            (await waiting).Dispose();
        }
    }

    [Fact]
    public async Task ThoseWhoStopWaitingOrHaveGoneLeaveTheirPlace()
    {
        var gate = new PasswordCheckGate(1);
        PasswordCheckGate.Place first = await gate.EnterAsync(From(1), Cancel);
        using var stop = new CancellationTokenSource();
        Task cancelled = gate.EnterAsync(From(2), stop.Token).AsTask();
        LimitExceededException late = await Assert.ThrowsAsync<LimitExceededException>(
            async () => await gate.EnterAsync(From(3, TimeSpan.FromMilliseconds(20)), Cancel));
        Assert.Equal(TransferHost.BusyErrorCode, late.ErrorCode);
        Task gone = gate.EnterAsync(From(4, gone: () => true), Cancel).AsTask();
        Task<PasswordCheckGate.Place> last = gate.EnterAsync(From(5), Cancel).AsTask();
        await stop.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => cancelled);

        first.Dispose();
        await Assert.ThrowsAsync<LimitExceededException>(() => gone);
        (await last.WaitAsync(TimeSpan.FromSeconds(10), Cancel)).Dispose();
        (await gate.EnterAsync(From(6, TimeSpan.Zero), Cancel)).Dispose();
    }

    [Fact]
    public async Task ALoginWithoutATurnIsToldBusyAndNothingCountsAgainstIt()
    {
        var gate = new PasswordCheckGate(1);
        var users = new StaticUserProvider([new StaticUser("alice", Storage.Memory()) { PasswordHash = PasswordHash.Create(Password, 1000) }])
        {
            PasswordChecks = gate,
        };
        var host = new TransferHost(new TransferHostSettings
        {
            Authenticator = users,
            Limits = new() { LoginTimeout = TimeSpan.FromMilliseconds(200), MaxLoginFailuresPerAddress = 1 },
        });
        var right = new PasswordCredential("alice", Password);

        PasswordCheckGate.Place held = await gate.EnterAsync(From(9), Cancel);
        for (int i = 0; i < 3; i++)
        {
            LimitExceededException busy = await Assert.ThrowsAsync<LimitExceededException>(async () => await host.LoginAsync(right, From(1), Cancel));
            Assert.Equal(TransferHost.BusyErrorCode, busy.ErrorCode);
        }

        held.Dispose();
        await using TransferSession session = await host.LoginAsync(right, From(1), Cancel);
    }

    [Fact]
    public async Task ASlowProviderOfTheApplicationsOwnDoesNotHoldOthersBack()
    {
        var release = new TaskCompletionSource();
        var user = new User("bob", Storage.Memory());
        var host = new TransferHost(new TransferHostSettings
        {
            Authenticator = new CallbackAuthenticator(async (credential, _, _) =>
            {
                if (credential.UserName == "slow")
                {
                    await release.Task;
                }

                return user;
            }),
        });
        Task<TransferSession>[] slow = [.. Enumerable.Range(0, Environment.ProcessorCount + 2)
            .Select(i => host.LoginAsync(new PasswordCredential("slow", Password), From(10 + i), Cancel).AsTask())];

        await using (await host.LoginAsync(new PasswordCredential("bob", Password), From(1), Cancel).AsTask().WaitAsync(TimeSpan.FromSeconds(10), Cancel))
        {
        }

        release.SetResult();
        foreach (Task<TransferSession> login in slow)
        {
            await (await login).DisposeAsync();
        }
    }
}
