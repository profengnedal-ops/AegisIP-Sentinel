using AegisIP.Core.Models;

namespace AegisIP.Core.Scoring;

public enum EventLabel
{
    Unlabeled = 0,
    Legit = 1,
    Attack = 2
}

public sealed record HistoricalEventRecord(
    long EventId,
    string RemoteIp,
    double[] SignalWeights,
    DecisionAction RecordedAction,
    EventLabel Label = EventLabel.Unlabeled,
    DateTimeOffset TimestampUtc = default,
    string ProcessName = "",
    int RemotePort = 0,
    double RiskScore = 0.0,
    string Reason = "");

public sealed record ReplayDiffItem(
    long EventId,
    string RemoteIp,
    DecisionAction OldAction,
    DecisionAction NewAction,
    double NewProbability,
    EventLabel Label);

public sealed record ReplayReport(
    int TotalEvents,
    int ChangedCount,
    int UnchangedCount,
    IReadOnlyDictionary<string, int> Transitions,
    int LegitEscalated,
    int LegitRelieved,
    int AttackCaught,
    int AttackMissed,
    IReadOnlyList<long> EvidenceRefs,
    IReadOnlyList<ReplayDiffItem> Diffs);

/// <summary>
/// Deterministic Replay &amp; Evidence-Based Calibration engine.
/// Proposes and simulates threshold changes without mutating active policy.
/// </summary>
public static class ReplayCalibrator
{
    public static ReplayReport Simulate(
        IReadOnlyList<HistoricalEventRecord> events,
        double candidateAlertThreshold = NoisyOrScorer.DefaultAlertThreshold,
        double candidateBlockThreshold = NoisyOrScorer.DefaultBlockThreshold)
    {
        int changed = 0;
        int unchanged = 0;
        int legitEscalated = 0;
        int legitRelieved = 0;
        int attackCaught = 0;
        int attackMissed = 0;
        var transitions = new Dictionary<string, int>();
        var diffs = new List<ReplayDiffItem>();
        var evidenceRefs = new List<long>();

        foreach (var ev in events)
        {
            double p = NoisyOrScorer.Combine(ev.SignalWeights);
            var newAction = NoisyOrScorer.Classify(p, candidateAlertThreshold, candidateBlockThreshold);

            if (newAction == ev.RecordedAction)
            {
                unchanged++;
                continue;
            }

            changed++;
            evidenceRefs.Add(ev.EventId);
            string key = $"{ev.RecordedAction} -> {newAction}";
            transitions[key] = transitions.GetValueOrDefault(key) + 1;

            int oldRank = (int)ev.RecordedAction;
            int newRank = (int)newAction;

            if (ev.Label == EventLabel.Legit)
            {
                if (newRank > oldRank) legitEscalated++;
                else legitRelieved++;
            }
            else if (ev.Label == EventLabel.Attack)
            {
                if (newRank > oldRank) attackCaught++;
                else attackMissed++;
            }

            diffs.Add(new ReplayDiffItem(ev.EventId, ev.RemoteIp, ev.RecordedAction, newAction, p, ev.Label));
        }

        return new ReplayReport(
            events.Count,
            changed,
            unchanged,
            transitions,
            legitEscalated,
            legitRelieved,
            attackCaught,
            attackMissed,
            evidenceRefs,
            diffs);
    }
}
