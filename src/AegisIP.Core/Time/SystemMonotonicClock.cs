using System.Diagnostics;

namespace AegisIP.Core.Time;

public sealed class SystemMonotonicClock : IMonotonicClock
{
    private static readonly long StartTimestamp = Stopwatch.GetTimestamp();

    public TimeSpan Now => Stopwatch.GetElapsedTime(StartTimestamp);
}
