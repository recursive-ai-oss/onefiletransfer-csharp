using System.Net;
using RecursiveAI.OneFileTransfer.Limits;
using RecursiveAI.OneFileTransfer.Sessions;

namespace OneFileTransfer.Tests;

/// <summary>Waiting for a place among the logins in progress, as servers do that can judge a peer only after the fact.</summary>
public sealed class LoginTurnTests
{
    private static readonly IPEndPoint Here = new(IPAddress.Parse("192.0.2.1"), 5000);
    private static readonly IPEndPoint Elsewhere = new(IPAddress.Parse("192.0.2.2"), 5000);
    private static readonly TimeSpan Long = TimeSpan.FromMinutes(1);

    private static LoginThrottle Throttle(int failuresPerName = 50) => new(
        new TransferLimits { MaxConcurrentLoginsPerAddress = 1, MaxLoginFailuresPerAddress = 2, MaxLoginFailuresPerUser = failuresPerName },
        TimeProvider.System);

    [Fact]
    public async Task AWaiterGetsThePlaceWhenItIsFreeAndOtherAddressesDoNotWait()
    {
        LoginThrottle throttle = Throttle();
        LoginThrottle.Attempt first = (await throttle.WaitAsync(Here, "partner", Long, default)).Attempt!;

        Task<(LoginThrottle.Attempt? Attempt, TimeSpan RetryAfter)> second = throttle.WaitAsync(Here, "partner", Long, default).AsTask();
        Assert.False(second.IsCompleted);
        (LoginThrottle.Attempt? other, _) = await throttle.WaitAsync(Elsewhere, "partner", TimeSpan.Zero, default);
        Assert.NotNull(other);

        first.Release();
        Assert.NotNull((await second.WaitAsync(Long)).Attempt);
    }

    [Fact]
    public async Task TheWaitEndsWithItsPatienceOrItsCaller()
    {
        LoginThrottle throttle = Throttle();
        await throttle.WaitAsync(Here, "partner", Long, default);

        Assert.Equal(default, await throttle.WaitAsync(Here, "partner", TimeSpan.FromMilliseconds(50), default));
        using var gone = new CancellationTokenSource(TimeSpan.FromMilliseconds(50));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () => await throttle.WaitAsync(Here, "partner", Long, gone.Token));
    }

    [Fact]
    public async Task FailuresTurnTheWaitersAway()
    {
        LoginThrottle throttle = Throttle();
        (await throttle.WaitAsync(Here, "partner", Long, default)).Attempt!.Fail("partner");
        LoginThrottle.Attempt last = (await throttle.WaitAsync(Here, "partner", Long, default)).Attempt!;
        Task<(LoginThrottle.Attempt? Attempt, TimeSpan RetryAfter)> waiting = throttle.WaitAsync(Here, "partner", Long, default).AsTask();

        last.Fail("partner");

        (LoginThrottle.Attempt? attempt, TimeSpan retryAfter) = await waiting.WaitAsync(Long);
        Assert.Null(attempt);
        Assert.True(retryAfter > TimeSpan.Zero);
        Assert.True(throttle.IsBlocked(Here, "partner", out _));
    }

    [Fact]
    public async Task FailuresCountAgainstTheNameAsWell()
    {
        LoginThrottle throttle = Throttle(failuresPerName: 1);

        (await throttle.WaitAsync(Here, "partner", Long, default)).Attempt!.Fail("partner");

        Assert.True(throttle.IsBlocked(Elsewhere, "partner", out _));
        Assert.False(throttle.IsBlocked(Elsewhere, "another", out _));
    }
}
