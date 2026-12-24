using System.Runtime.InteropServices;

namespace RecursiveAI.OneFileTransfer.Sessions;

/// <summary>What every server's <c>RunAsync</c> does.</summary>
internal static class ServerRun
{
    // How long transfers in progress get to finish when a signal or the token stops the server.
    private static readonly TimeSpan Grace = TimeSpan.FromSeconds(10);

    // What gets to unwind after everything was cut off, before a server stops waiting for it.
    internal static readonly TimeSpan AbortWait = TimeSpan.FromSeconds(5);

    /// <summary>
    /// Waits for a stopping server's connections. Cancelling the token aborts them, and what has not ended a little later,
    /// such as a call into a storage target that ignores its token, is left behind.
    /// </summary>
    public static async Task DrainAsync(Task connections, CancellationTokenSource abort, CancellationToken cancellationToken)
    {
        using (cancellationToken.UnsafeRegister(static state => ((CancellationTokenSource)state!).Cancel(), abort))
        {
            try
            {
                await connections.WaitAsync(abort.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (abort.IsCancellationRequested)
            {
                await Task.WhenAny(connections, Task.Delay(AbortWait, CancellationToken.None)).ConfigureAwait(false);
            }
        }
    }

    /// <param name="stopAsync">The server's <c>StopAsync</c>.</param>
    /// <param name="stopping">Cancelled when anything begins to stop the server.</param>
    /// <param name="cancellationToken">The caller's request to stop.</param>
    public static async Task UntilStoppedAsync(
        Func<CancellationToken, Task> stopAsync,
        CancellationToken stopping,
        CancellationToken cancellationToken)
    {
        // Continuations must not run inside the signal handler, which has to return for the signal to be dealt with.
        var asked = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);

        // Only the first signal is taken: a second one ends the process, for someone who will not wait.
        void OnSignal(PosixSignalContext context) => context.Cancel = asked.TrySetResult(true);

        using var interrupt = PosixSignalRegistration.Create(PosixSignal.SIGINT, OnSignal);
        using var terminate = PosixSignalRegistration.Create(PosixSignal.SIGTERM, OnSignal);
        using CancellationTokenRegistration cancelled = cancellationToken.Register(() => asked.TrySetResult(true));
        using CancellationTokenRegistration stopped = stopping.Register(() => asked.TrySetResult(false));

        // Whoever else stops the server chooses how long it may take; we only wait with them.
        using var grace = new CancellationTokenSource();
        if (await asked.Task.ConfigureAwait(false))
        {
            grace.CancelAfter(Grace);
        }

        await stopAsync(grace.Token).ConfigureAwait(false);
    }
}
