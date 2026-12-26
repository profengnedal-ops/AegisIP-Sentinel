using AegisIP.Core.Models;

namespace AegisIP.Core.Scoring;

/// <summary>
/// Deterministic Noisy-OR probability fusion with strict finite [0,1] weight guards.
/// </summary>
public static class NoisyOrScorer
{
    public const double DefaultAlertThreshold = 0.30;
    public const double DefaultBlockThreshold = 0.70;

    public static double Combine(IEnumerable<double> weights)
    {
        double complementProduct = 1.0;
        foreach (double w in weights)
        {
            if (!double.IsFinite(w) || w < 0.0 || w > 1.0)
                throw new ArgumentOutOfRangeException(nameof(weights), $"Signal weight must be finite and in [0,1], got {w}.");

            complementProduct *= (1.0 - w);
        }

        return Math.Round(Math.Clamp(1.0 - complementProduct, 0.0, 1.0), 6);
    }

    public static DecisionAction Classify(
        double probability,
        double alertThreshold = DefaultAlertThreshold,
        double blockThreshold = DefaultBlockThreshold)
    {
        if (!double.IsFinite(probability) || probability < 0.0 || probability > 1.0)
            throw new ArgumentOutOfRangeException(nameof(probability), "Probability must be finite and in [0,1].");

        if (probability >= blockThreshold) return DecisionAction.TempBlock;
        if (probability >= alertThreshold) return DecisionAction.Alert;
        return DecisionAction.Monitor;
    }
}
