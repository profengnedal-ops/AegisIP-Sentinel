using AegisIP.Core.Detection;
using AegisIP.Core.Models;
using AegisIP.Core.Scoring;

namespace AegisIP.Core.Tests;

public class DetectionTests
{
    [Fact]
    public void SlidingWindowCounter_PrunesExpiredEvents()
    {
        var clock = new FakeClock();
        var counter = new SlidingWindowCounter(TimeSpan.FromSeconds(10));

        Assert.Equal(1, counter.Record(clock.Now));
        clock.Advance(TimeSpan.FromSeconds(5));
        Assert.Equal(2, counter.Record(clock.Now));
        clock.Advance(TimeSpan.FromSeconds(6));
        Assert.Equal(1, counter.GetCount(clock.Now));
    }

    [Fact]
    public void UniquePortWindow_CountsDistinctPortsAndExpiresOldOnes()
    {
        var clock = new FakeClock();
        var window = new UniquePortWindow(TimeSpan.FromSeconds(10));

        Assert.Equal(1, window.Record(80, clock.Now));
        Assert.Equal(1, window.Record(80, clock.Now));
        Assert.Equal(2, window.Record(443, clock.Now));
        clock.Advance(TimeSpan.FromSeconds(11));
        Assert.Equal(0, window.GetUniqueCount(clock.Now));
    }

    [Fact]
    public void EwmaDetector_ReturnsZeroDuringWarmupAndFlagsSpikeAfter()
    {
        var ewma = new EwmaDetector(alpha: 0.25, warmupSamples: 10);
        for (int i = 0; i < 9; i++)
        {
            var (score, _, warmed) = ewma.Update(1.0);
            Assert.False(warmed);
            Assert.Equal(0.0, score);
        }

        var (_, _, warmedAtTen) = ewma.Update(1.0);
        Assert.True(warmedAtTen);

        var (spikeScore, z, _) = ewma.Update(50.0);
        Assert.True(z > 0.0);
        Assert.True(spikeScore > 0.5);
    }

    [Fact]
    public void RiskScorer_SaturateIsMonotonicAndBoundedByOne()
    {
        Assert.Equal(0.0, RiskScorer.Saturate(0, 10));
        Assert.True(RiskScorer.Saturate(5, 10) < RiskScorer.Saturate(20, 10));
        Assert.True(RiskScorer.Saturate(20000, 10) <= 1.0);
    }

    [Fact]
    public void DeterministicRules_FireOnPortScanOrBruteForce()
    {
        var cfg = new PolicyConfig { HardRulePortScanThreshold = 10, HardRuleAuthFailureThreshold = 8 };
        Assert.True(DeterministicRules.Evaluate(10, 0, cfg).Triggered);
        Assert.True(DeterministicRules.Evaluate(0, 8, cfg).Triggered);
        Assert.False(DeterministicRules.Evaluate(3, 2, cfg).Triggered);
    }
}
