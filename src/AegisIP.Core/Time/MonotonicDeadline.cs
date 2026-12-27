namespace AegisIP.Core.Time;

// [Draft / Needs Local Verification] Used by firewall TTL handling until VM restart tests pass.
public readonly record struct MonotonicDeadline(TimeSpan DueAt)
{
    public static MonotonicDeadline Start(IMonotonicClock clock, TimeSpan duration)
    {
        ArgumentNullException.ThrowIfNull(clock);
        if (duration <= TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(duration));

        return new MonotonicDeadline(clock.Now + duration);
    }

    public static MonotonicDeadline Restore(
        IMonotonicClock clock,
        DateTimeOffset nowUtc,
        DateTimeOffset createdAtUtc,
        DateTimeOffset expiresAtUtc)
    {
        ArgumentNullException.ThrowIfNull(clock);
        TimeSpan originalDuration = expiresAtUtc.ToUniversalTime() - createdAtUtc.ToUniversalTime();
        if (originalDuration <= TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(expiresAtUtc));

        TimeSpan remaining = expiresAtUtc.ToUniversalTime() - nowUtc.ToUniversalTime();
        if (remaining <= TimeSpan.Zero)
            remaining = TimeSpan.Zero;
        else if (remaining > originalDuration)
            remaining = originalDuration;

        return new MonotonicDeadline(clock.Now + remaining);
    }

    public bool IsExpired(IMonotonicClock clock)
    {
        ArgumentNullException.ThrowIfNull(clock);
        return clock.Now >= DueAt;
    }
}
