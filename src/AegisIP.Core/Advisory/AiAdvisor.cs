using AegisIP.Core.Localization;

namespace AegisIP.Core.Advisory;

public enum AdvisorSeverity
{
    Information,
    Warning,
    Critical
}

public sealed record AiSystemSnapshot(
    bool ServiceAvailable,
    int ActiveTcpConnections,
    double? LatestRiskScore,
    IReadOnlyList<double> SignalWeights,
    bool DryRun,
    bool AuditChainHealthy,
    double AlertThreshold,
    double BlockThreshold);

public sealed record AdvisorFinding(AdvisorSeverity Severity, string Message);

public sealed record AiAdvisorReport(
    bool IsDeterministic,
    IReadOnlyList<AdvisorFinding> Findings);

public interface IAiAdvisorService
{
    bool RequiresExternalConsent { get; }

    AiAdvisorReport Analyze(AiSystemSnapshot snapshot, UiLanguage language);
}

public sealed class DeterministicAiAdvisorService : IAiAdvisorService
{
    public bool RequiresExternalConsent => false;

    private static readonly string[] SignalKeys =
    {
        "SignalPort",
        "SignalFrequency",
        "SignalEwma"
    };

    public AiAdvisorReport Analyze(AiSystemSnapshot snapshot, UiLanguage language)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        Validate(snapshot);

        var findings = new List<AdvisorFinding>();
        if (!snapshot.ServiceAvailable)
        {
            findings.Add(new AdvisorFinding(
                AdvisorSeverity.Warning,
                LanguageCatalog.Translate("AdvisorOffline", language)));
            return new AiAdvisorReport(true, findings);
        }

        if (!snapshot.AuditChainHealthy)
        {
            findings.Add(new AdvisorFinding(
                AdvisorSeverity.Critical,
                LanguageCatalog.Translate("AdvisorAuditFailure", language)));
        }

        findings.Add(new AdvisorFinding(
            snapshot.DryRun ? AdvisorSeverity.Information : AdvisorSeverity.Warning,
            LanguageCatalog.Translate(
                snapshot.DryRun ? "AdvisorDryRun" : "AdvisorLiveConfigured",
                language)));
        findings.Add(new AdvisorFinding(
            AdvisorSeverity.Information,
            LanguageCatalog.Format(
                "AdvisorConnections",
                language,
                snapshot.ActiveTcpConnections)));

        if (snapshot.LatestRiskScore is double score)
        {
            string riskKey = score >= snapshot.BlockThreshold
                ? "AdvisorRiskBlock"
                : score >= snapshot.AlertThreshold
                    ? "AdvisorRiskAlert"
                    : "AdvisorRiskNormal";
            AdvisorSeverity severity = score >= snapshot.BlockThreshold
                ? AdvisorSeverity.Critical
                : score >= snapshot.AlertThreshold
                    ? AdvisorSeverity.Warning
                    : AdvisorSeverity.Information;
            double threshold = score >= snapshot.BlockThreshold
                ? snapshot.BlockThreshold
                : snapshot.AlertThreshold;
            findings.Add(new AdvisorFinding(
                severity,
                LanguageCatalog.Format(riskKey, language, score, threshold)));
        }
        else
        {
            findings.Add(new AdvisorFinding(
                AdvisorSeverity.Information,
                LanguageCatalog.Translate("AdvisorNoRisk", language)));
        }

        if (snapshot.SignalWeights.Count == 0)
        {
            findings.Add(new AdvisorFinding(
                AdvisorSeverity.Information,
                LanguageCatalog.Translate("AdvisorNoSignals", language)));
        }
        else
        {
            string signals = string.Join(
                ", ",
                snapshot.SignalWeights.Select((weight, index) =>
                {
                    string name = index < SignalKeys.Length
                        ? LanguageCatalog.Translate(SignalKeys[index], language)
                        : LanguageCatalog.Format("AdvisorSignal", language, $"Signal {index + 1}", weight);
                    return index < SignalKeys.Length
                        ? LanguageCatalog.Format("AdvisorSignal", language, name, weight)
                        : name;
                }));
            findings.Add(new AdvisorFinding(
                AdvisorSeverity.Information,
                LanguageCatalog.Format("AdvisorSignalSummary", language, signals)));
        }

        return new AiAdvisorReport(true, findings);
    }

    private static void Validate(AiSystemSnapshot snapshot)
    {
        if (snapshot.ActiveTcpConnections < 0)
            throw new ArgumentOutOfRangeException(nameof(snapshot), "TCP connection count cannot be negative.");
        if (!double.IsFinite(snapshot.AlertThreshold) ||
            !double.IsFinite(snapshot.BlockThreshold) ||
            snapshot.AlertThreshold < 0 ||
            snapshot.BlockThreshold > 100 ||
            snapshot.AlertThreshold > snapshot.BlockThreshold)
        {
            throw new ArgumentOutOfRangeException(nameof(snapshot), "Risk thresholds must be ordered within [0, 100].");
        }
        if (snapshot.LatestRiskScore is double score &&
            (!double.IsFinite(score) || score < 0 || score > 100))
        {
            throw new ArgumentOutOfRangeException(nameof(snapshot), "Risk score must be within [0, 100].");
        }
        if (snapshot.SignalWeights.Any(weight => !double.IsFinite(weight) || weight < 0 || weight > 1))
            throw new ArgumentOutOfRangeException(nameof(snapshot), "Signal weights must be finite values within [0, 1].");
    }
}

public static class BootstrapAdminPolicy
{
    public const string InitialAdministratorName = "Admin";

    public static string ValidateUsername(string username)
    {
        if (!string.Equals(username, InitialAdministratorName, StringComparison.Ordinal))
        {
            throw new ArgumentException(
                $"The first administrator username must be '{InitialAdministratorName}'.",
                nameof(username));
        }

        return InitialAdministratorName;
    }
}
