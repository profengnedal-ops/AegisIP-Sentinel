namespace AegisIP.Core.Detection;

public sealed class SlidingWindowCounter
{
    private readonly TimeSpan _window;
    private readonly Queue<TimeSpan> _events = new();

    public SlidingWindowCounter(TimeSpan window)
    {
        if (window <= TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(window), "Window must be positive.");
        _window = window;
    }

    public int Record(TimeSpan now)
    {
        _events.Enqueue(now);
        Prune(now);
        return _events.Count;
    }

    public int GetCount(TimeSpan now)
    {
        Prune(now);
        return _events.Count;
    }

    private void Prune(TimeSpan now)
    {
        var cutoff = now - _window;
        while (_events.Count > 0 && _events.Peek() < cutoff)
        {
            _events.Dequeue();
        }
    }
}
