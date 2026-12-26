using AegisIP.Core.Models;

namespace AegisIP.Core.Scoring;

public static class RiskScorer
{
    public static double Saturate(double value, double scale)
    {
        if (value <= 0.0) return 0.0;
        if (scale <= 0.0) throw new ArgumentOutOfRangeException(nameof(scale), "Scale must be > 0.");
        return Math.Clamp(1.0 - Math.Exp(-value / scale), 0.0, 1.0);
    }

    public static (double Score, DecisionAction Action) Score(RawMetrics raw, PolicyConfig config, double maxZScore = 6.0)
    {
        config.Weights.Validate();

        double a = raw.EwmaWarmedUp ? Math.Clamp(raw.EwmaZScore / maxZScore, 0.0, 1.0) : 0.0;
        double fPorts = Saturate(raw.UniquePortsInWindow, config.UniquePortScale);
        double fAuth = Saturate(raw.AuthFailuresInWindow, config.AuthFailureScale);
        double fConn = Saturate(raw.ConnectionsInWindow, config.ConnectionScale);
        double f = Math.Max(fPorts, Math.Max(fAuth, fConn));
        double p = Math.Clamp(raw.PortSensitivity, 0.0, 1.0);
        double i = Math.Clamp(raw.ReputationScore, 0.0, 1.0);

        double score =
            config.Weights.AnomalyWeight * a +
            config.Weights.FrequencyWeight * f +
            config.Weights.PortSensitivityWeight * p +
            config.Weights.ReputationWeight * i;

        score = Math.Clamp(score, 0.0, 100.0);

        DecisionAction action = score >= config.TempBlockThreshold
            ? DecisionAction.TempBlock
            : score >= config.AlertThreshold
                ? DecisionAction.Alert
                : DecisionAction.Monitor;

        return (Math.Round(score, 2), action);
    }
}
