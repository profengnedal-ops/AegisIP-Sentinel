namespace AegisIP.Core.Detection;

public sealed class UniquePortWindow
{
    private readonly TimeSpan _window;
    private readonly Queue<(TimeSpan Timestamp, int Port)> _events = new();
    private readonly Dictionary<int, int> _portCounts = new();

    public UniquePortWindow(TimeSpan window)
    {
        if (window <= TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(window), "Window must be positive.");
        _window = window;
    }

    public int Record(int port, TimeSpan now)
    {
        _events.Enqueue((now, port));
        _portCounts[port] = _portCounts.TryGetValue(port, out var c) ? c + 1 : 1;
        Prune(now);
        return _portCounts.Count;
    }

    public int GetUniqueCount(TimeSpan now)
    {
        Prune(now);
        return _portCounts.Count;
    }

    private void Prune(TimeSpan now)
    {
        var cutoff = now - _window;
        while (_events.Count > 0 && _events.Peek().Timestamp < cutoff)
        {
            var (_, port) = _events.Dequeue();
            if (_portCounts.TryGetValue(port, out var count))
            {
                if (count <= 1)
                    _portCounts.Remove(port);
                else
                    _portCounts[port] = count - 1;
            }
        }
    }
}
