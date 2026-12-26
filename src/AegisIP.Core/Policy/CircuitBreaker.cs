namespace AegisIP.Core.Policy;

public sealed class CircuitBreaker
{
    private readonly int _maxActionsPerHour;
    private readonly Queue<TimeSpan> _actionTimestamps = new();
    private readonly object _lock = new();

    public CircuitBreaker(int maxActionsPerHour)
    {
        if (maxActionsPerHour < 1)
            throw new ArgumentOutOfRangeException(nameof(maxActionsPerHour));
        _maxActionsPerHour = maxActionsPerHour;
    }

    public bool IsTripped { get; private set; }

    public int ActionsInLastHour(TimeSpan now)
    {
        lock (_lock)
        {
            Prune(now);
            return _actionTimestamps.Count;
        }
    }

    public bool TryAcquire(TimeSpan now)
    {
        lock (_lock)
        {
            Prune(now);
            if (_actionTimestamps.Count >= _maxActionsPerHour)
            {
                IsTripped = true;
                return false;
            }
            _actionTimestamps.Enqueue(now);
            IsTripped = false;
            return true;
        }
    }

    public void Reset()
    {
        lock (_lock)
        {
            _actionTimestamps.Clear();
            IsTripped = false;
        }
    }

    private void Prune(TimeSpan now)
    {
        var cutoff = now - TimeSpan.FromHours(1);
        while (_actionTimestamps.Count > 0 && _actionTimestamps.Peek() < cutoff)
        {
            _actionTimestamps.Dequeue();
        }
    }
}
