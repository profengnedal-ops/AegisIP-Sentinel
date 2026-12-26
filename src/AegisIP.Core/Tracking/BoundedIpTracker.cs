using System.Net;
using AegisIP.Core.Detection;
using AegisIP.Core.Models;

namespace AegisIP.Core.Tracking;

public sealed class IpState
{
    public IpState(PolicyConfig config, TimeSpan now)
    {
        LastSeen = now;
        Ports = new UniquePortWindow(config.PortScanWindow);
        AuthFailures = new SlidingWindowCounter(config.AuthFailureWindow);
        Connections = new SlidingWindowCounter(config.ConnectionRateWindow);
        RateEwma = new EwmaDetector(config.EwmaAlpha, config.EwmaWarmupSamples);
    }

    public TimeSpan LastSeen { get; set; }
    public UniquePortWindow Ports { get; }
    public SlidingWindowCounter AuthFailures { get; }
    public SlidingWindowCounter Connections { get; }
    public EwmaDetector RateEwma { get; }
}

public sealed class BoundedIpTracker
{
    private readonly int _capacity;
    private readonly TimeSpan _ttl;
    private readonly PolicyConfig _config;
    private readonly object _lock = new();
    private readonly Dictionary<IPAddress, LinkedListNode<(IPAddress Ip, IpState State)>> _map;
    private readonly LinkedList<(IPAddress Ip, IpState State)> _lru = new();

    public BoundedIpTracker(PolicyConfig config)
    {
        if (config.MaxTrackedIps < 1)
            throw new ArgumentOutOfRangeException(nameof(config.MaxTrackedIps));
        if (config.IpEntryTtl <= TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(config.IpEntryTtl));

        _config = config;
        _capacity = config.MaxTrackedIps;
        _ttl = config.IpEntryTtl;
        _map = new Dictionary<IPAddress, LinkedListNode<(IPAddress, IpState)>>();
    }

    public int Count
    {
        get
        {
            lock (_lock) return _map.Count;
        }
    }

    public int EvictionCount { get; private set; }

    public RawMetrics Record(Observation observation, TimeSpan now)
    {
        lock (_lock)
        {
            EvictExpired(now);

            var ip = observation.RemoteIp.IsIPv4MappedToIPv6
                ? observation.RemoteIp.MapToIPv4()
                : observation.RemoteIp;

            IpState state;
            if (_map.TryGetValue(ip, out var node))
            {
                state = node.Value.State;
                state.LastSeen = now;
                _lru.Remove(node);
                _lru.AddFirst(node);
            }
            else
            {
                while (_map.Count >= _capacity && _lru.Last is { } oldest)
                {
                    _lru.RemoveLast();
                    _map.Remove(oldest.Value.Ip);
                    EvictionCount++;
                }

                state = new IpState(_config, now);
                var newNode = new LinkedListNode<(IPAddress, IpState)>((ip, state));
                _lru.AddFirst(newNode);
                _map[ip] = newNode;
            }

            int uniquePorts = observation.DestinationPort.HasValue &&
                              (observation.Kind == ObservationKind.TcpConnect || observation.Kind == ObservationKind.UdpPacket)
                ? state.Ports.Record(observation.DestinationPort.Value, now)
                : state.Ports.GetUniqueCount(now);

            int authFailures = observation.Kind == ObservationKind.AuthFailure4625
                ? state.AuthFailures.Record(now)
                : state.AuthFailures.GetCount(now);

            int connections = (observation.Kind == ObservationKind.TcpConnect || observation.Kind == ObservationKind.UdpPacket)
                ? state.Connections.Record(now)
                : state.Connections.GetCount(now);

            double metricForEwma = Math.Max(connections, authFailures);
            var (_, zScore, warmedUp) = state.RateEwma.Update(metricForEwma);

            double portSens = observation.DestinationPort.HasValue
                ? GetPortSensitivity(observation.DestinationPort.Value)
                : 0.0;

            return new RawMetrics(
                UniquePortsInWindow: uniquePorts,
                AuthFailuresInWindow: authFailures,
                ConnectionsInWindow: connections,
                EwmaZScore: zScore,
                EwmaWarmedUp: warmedUp,
                PortSensitivity: portSens,
                ReputationScore: observation.NormalizedReputation);
        }
    }

    public int PurgeExpired(TimeSpan now)
    {
        lock (_lock)
        {
            return EvictExpired(now);
        }
    }

    private int EvictExpired(TimeSpan now)
    {
        int removed = 0;
        var cutoff = now - _ttl;
        while (_lru.Last is { } tail && tail.Value.State.LastSeen < cutoff)
        {
            _lru.RemoveLast();
            _map.Remove(tail.Value.Ip);
            removed++;
            EvictionCount++;
        }
        return removed;
    }

    public static double GetPortSensitivity(int port) => port switch
    {
        23 => 1.0,    // Telnet (plaintext)
        445 => 0.95,  // SMB
        3389 => 0.90, // RDP
        22 => 0.70,   // SSH
        135 or 139 => 0.80,
        80 => 0.35,   // HTTP
        443 => 0.15,  // HTTPS
        _ => 0.25
    };
}
