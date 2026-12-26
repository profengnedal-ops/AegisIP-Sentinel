using AegisIP.Core.Time;

namespace AegisIP.Core.Tests;

internal sealed class FakeClock : IMonotonicClock
{
    public TimeSpan Now { get; set; } = TimeSpan.Zero;
    public void Advance(TimeSpan delta) => Now += delta;
}
