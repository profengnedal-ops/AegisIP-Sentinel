using System.Net;

namespace AegisIP.Core.Models;

public enum DecisionAction
{
    Monitor,
    Alert,
    TempBlock
}

public sealed record RawMetrics(
    int UniquePortsInWindow,
    int AuthFailuresInWindow,
    int ConnectionsInWindow,
    double EwmaZScore,
    bool EwmaWarmedUp,
    double PortSensitivity,
    double ReputationScore);

public sealed record SecurityDecision(
    DateTimeOffset TimestampUtc,
    IPAddress RemoteIp,
    double RiskScore,
    DecisionAction RecommendedAction,
    DecisionAction EffectiveAction,
    bool IsDryRun,
    bool Allowlisted,
    bool CircuitBreakerTripped,
    bool RuleOverrideTriggered,
    string Reason,
    RawMetrics RawMetrics);
