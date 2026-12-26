using System.Net;
using AegisIP.Core.Audit;
using AegisIP.Core.Models;
using AegisIP.Core.Policy;

namespace AegisIP.Core.Tests;

public class PolicyAndAuditTests
{
    [Fact]
    public void CidrAllowlist_MatchesLoopbackAndRfc1918()
    {
        var allow = new CidrAllowlist(new PolicyConfig().AllowlistCidrs);
        Assert.True(allow.IsAllowed(IPAddress.Parse("127.0.0.1")));
        Assert.True(allow.IsAllowed(IPAddress.Parse("192.168.1.1")));
        Assert.True(allow.IsAllowed(IPAddress.Parse("10.0.0.5")));
        Assert.True(allow.IsAllowed(IPAddress.Parse("::1")));
        Assert.False(allow.IsAllowed(IPAddress.Parse("203.0.113.42")));
    }

    [Fact]
    public void PolicyGate_RespectsDryRunAndAllowlistAndHardRules()
    {
        var cfg = new PolicyConfig { DryRun = true, HardRulePortScanThreshold = 5 };
        var gate = new PolicyGate(cfg);
        var obs = new Observation(DateTimeOffset.UtcNow, ObservationKind.TcpConnect, IPAddress.Parse("203.0.113.99"), 22);
        var raw = new RawMetrics(UniquePortsInWindow: 6, AuthFailuresInWindow: 0, ConnectionsInWindow: 6, EwmaZScore: 0, EwmaWarmedUp: false, PortSensitivity: 0.7, ReputationScore: 0);

        var decision = gate.Evaluate(obs, raw, TimeSpan.FromSeconds(1));
        Assert.True(decision.RuleOverrideTriggered);
        Assert.Equal(DecisionAction.TempBlock, decision.RecommendedAction);
        Assert.Equal(DecisionAction.Alert, decision.EffectiveAction);
        Assert.True(decision.IsDryRun);

        var lanObs = obs with { RemoteIp = IPAddress.Parse("192.168.1.10") };
        var lanDecision = gate.Evaluate(lanObs, raw, TimeSpan.FromSeconds(2));
        Assert.True(lanDecision.Allowlisted);
        Assert.Equal(DecisionAction.Monitor, lanDecision.EffectiveAction);
    }

    [Fact]
    public void CircuitBreaker_TripsWhenHourlyLimitExceeded()
    {
        var cfg = new PolicyConfig { DryRun = false, MaxAutoBlocksPerHour = 1, HardRuleAuthFailureThreshold = 3 };
        var gate = new PolicyGate(cfg);
        var obs = new Observation(DateTimeOffset.UtcNow, ObservationKind.AuthFailure4625, IPAddress.Parse("203.0.113.50"), 3389);
        var raw = new RawMetrics(0, 5, 5, 0, false, 0.9, 0.5);

        var first = gate.Evaluate(obs, raw, TimeSpan.FromMinutes(1));
        var second = gate.Evaluate(obs, raw, TimeSpan.FromMinutes(2));

        Assert.Equal(DecisionAction.TempBlock, first.EffectiveAction);
        Assert.True(second.CircuitBreakerTripped);
        Assert.Equal(DecisionAction.Alert, second.EffectiveAction);
    }

    [Fact]
    public void HmacAuditChain_DetectsTampering()
    {
        byte[] key = Enumerable.Range(1, 32).Select(i => (byte)i).ToArray();
        var chain = new HmacAuditChain(key);
        var r1 = chain.Append(DateTimeOffset.UtcNow, "event-1");
        var r2 = chain.Append(DateTimeOffset.UtcNow, "event-2");

        Assert.True(HmacAuditChain.VerifyChain(key, new[] { r1, r2 }));

        var tampered = r1 with { Payload = "event-TAMPERED" };
        Assert.False(HmacAuditChain.VerifyChain(key, new[] { tampered, r2 }));
    }
}
