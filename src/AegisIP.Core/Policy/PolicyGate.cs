using AegisIP.Core.Detection;
using AegisIP.Core.Models;
using AegisIP.Core.Scoring;

namespace AegisIP.Core.Policy;

public sealed class PolicyGate
{
    private readonly PolicyConfig _config;
    private readonly CidrAllowlist _allowlist;
    private readonly CircuitBreaker _circuitBreaker;

    public PolicyGate(PolicyConfig config, CidrAllowlist? customAllowlist = null)
    {
        _config = config;
        _config.Weights.Validate();
        _allowlist = customAllowlist ?? new CidrAllowlist(config.AllowlistCidrs);
        _circuitBreaker = new CircuitBreaker(config.MaxAutoBlocksPerHour);
    }

    public SecurityDecision Evaluate(Observation observation, RawMetrics raw, TimeSpan now)
    {
        var (score, scoredAction) = RiskScorer.Score(raw, _config);
        var (ruleTriggered, ruleReason) = DeterministicRules.Evaluate(
            raw.UniquePortsInWindow,
            raw.AuthFailuresInWindow,
            _config);

        var recommended = ruleTriggered ? DecisionAction.TempBlock : scoredAction;
        if (ruleTriggered && score < _config.TempBlockThreshold)
            score = _config.TempBlockThreshold;

        bool allowlisted = _allowlist.IsAllowed(observation.RemoteIp);
        bool breakerTripped = false;
        var effective = recommended;
        string reason = ruleTriggered ? ruleReason : $"Risk score {score:0.##} ({recommended})";

        if (allowlisted && recommended != DecisionAction.Monitor)
        {
            effective = DecisionAction.Monitor;
            reason = $"Allowlisted IP bypassed action ({reason})";
        }
        else if (recommended == DecisionAction.TempBlock)
        {
            if (_config.DryRun)
            {
                effective = DecisionAction.Alert;
                reason = $"[DRY-RUN] Would temp-block: {reason}";
            }
            else if (!_circuitBreaker.TryAcquire(now))
            {
                breakerTripped = true;
                effective = DecisionAction.Alert;
                reason = $"[CIRCUIT-BREAKER] Auto-block paused (cap {_config.MaxAutoBlocksPerHour}/hr): {reason}";
            }
        }

        return new SecurityDecision(
            TimestampUtc: observation.TimestampUtc,
            RemoteIp: observation.RemoteIp,
            RiskScore: score,
            RecommendedAction: recommended,
            EffectiveAction: effective,
            IsDryRun: _config.DryRun,
            Allowlisted: allowlisted,
            CircuitBreakerTripped: breakerTripped,
            RuleOverrideTriggered: ruleTriggered,
            Reason: reason,
            RawMetrics: raw);
    }
}
