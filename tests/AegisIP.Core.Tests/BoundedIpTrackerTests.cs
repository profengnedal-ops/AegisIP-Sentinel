using System.Net;
using AegisIP.Core.Models;
using AegisIP.Core.Tracking;

namespace AegisIP.Core.Tests;

public class BoundedIpTrackerTests
{
    [Fact]
    public void Tracker_EnforcesCapacityWithLruEviction()
    {
        var clock = new FakeClock();
        var cfg = new PolicyConfig { MaxTrackedIps = 2, IpEntryTtl = TimeSpan.FromMinutes(10) };
        var tracker = new BoundedIpTracker(cfg);

        tracker.Record(new Observation(DateTimeOffset.UtcNow, ObservationKind.TcpConnect, IPAddress.Parse("203.0.113.1"), 443), clock.Now);
        clock.Advance(TimeSpan.FromSeconds(1));
        tracker.Record(new Observation(DateTimeOffset.UtcNow, ObservationKind.TcpConnect, IPAddress.Parse("203.0.113.2"), 443), clock.Now);
        clock.Advance(TimeSpan.FromSeconds(1));
        tracker.Record(new Observation(DateTimeOffset.UtcNow, ObservationKind.TcpConnect, IPAddress.Parse("203.0.113.3"), 443), clock.Now);

        Assert.Equal(2, tracker.Count);
        Assert.Equal(1, tracker.EvictionCount);
    }

    [Fact]
    public void Tracker_PurgesExpiredEntriesByTtl()
    {
        var clock = new FakeClock();
        var cfg = new PolicyConfig { MaxTrackedIps = 100, IpEntryTtl = TimeSpan.FromSeconds(30) };
        var tracker = new BoundedIpTracker(cfg);

        tracker.Record(new Observation(DateTimeOffset.UtcNow, ObservationKind.TcpConnect, IPAddress.Parse("198.51.100.7"), 22), clock.Now);
        clock.Advance(TimeSpan.FromSeconds(31));
        Assert.Equal(1, tracker.PurgeExpired(clock.Now));
        Assert.Equal(0, tracker.Count);
    }
}
