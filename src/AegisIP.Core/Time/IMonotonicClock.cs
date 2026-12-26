namespace AegisIP.Core.Time;

public interface IMonotonicClock
{
    TimeSpan Now { get; }
}
