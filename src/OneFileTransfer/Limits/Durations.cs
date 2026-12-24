using System.Runtime.CompilerServices;

namespace RecursiveAI.OneFileTransfer.Limits;

/// <summary>Refuses a configured time where it is set, not where a timer or a date first fails on it.</summary>
internal static class Durations
{
    // The longest wait every timer of the runtime takes: some count its milliseconds in an int.
    public static readonly TimeSpan LongestWait = TimeSpan.FromMilliseconds(int.MaxValue);

    // For a time that is only added to dates.
    public static readonly TimeSpan LongestPeriod = TimeSpan.FromDays(365);

    /// <summary>A time something waits for: up to <see cref="LongestWait"/>, or <see cref="Timeout.InfiniteTimeSpan"/>.</summary>
    public static TimeSpan Wait(TimeSpan value, [CallerMemberName] string name = "") =>
        value == Timeout.InfiniteTimeSpan || (value >= TimeSpan.Zero && value <= LongestWait)
            ? value
            : throw new ArgumentOutOfRangeException(name, value, "A time to wait is between zero and 24 days, or Timeout.InfiniteTimeSpan.");

    /// <summary>How long something lasts or is remembered: up to <see cref="LongestPeriod"/>.</summary>
    public static TimeSpan Period(TimeSpan value, [CallerMemberName] string name = "") =>
        value >= TimeSpan.Zero && value <= LongestPeriod
            ? value
            : throw new ArgumentOutOfRangeException(name, value, "The time is between zero and 365 days.");
}
