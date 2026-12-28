using AegisIP.Core.Advisory;
using AegisIP.Core.Localization;
using AegisIP.Core.Networking;

namespace AegisIP.Core.Tests;

public sealed class AiAdvisorAndLocalizationTests
{
    [Fact]
    public void LanguageCatalog_ProvidesBothTranslationsForEveryRegisteredKey()
    {
        Assert.NotEmpty(LanguageCatalog.Keys);
        foreach (string key in LanguageCatalog.Keys)
        {
            Assert.False(string.IsNullOrWhiteSpace(LanguageCatalog.Translate(key, UiLanguage.Arabic)));
            Assert.False(string.IsNullOrWhiteSpace(LanguageCatalog.Translate(key, UiLanguage.English)));
        }

        Assert.Equal("Username", LanguageCatalog.Translate("Username", UiLanguage.English));
        Assert.Equal("اسم المستخدم", LanguageCatalog.Translate("Username", UiLanguage.Arabic));
        Assert.Throws<KeyNotFoundException>(() =>
            LanguageCatalog.Translate("UnregisteredTranslation", UiLanguage.English));
    }

    [Fact]
    public void DeterministicAdvisor_UsesSnapshotThresholdsAndSignalsWithoutExternalModel()
    {
        var advisor = new DeterministicAiAdvisorService();
        Assert.False(advisor.RequiresExternalConsent);
        var snapshot = new AiSystemSnapshot(
            ServiceAvailable: true,
            ActiveTcpConnections: 7,
            LatestRiskScore: 75,
            SignalWeights: new[] { 0.25, 0.80, 0.10 },
            DryRun: true,
            AuditChainHealthy: false,
            AlertThreshold: 40,
            BlockThreshold: 70);

        AiAdvisorReport first = advisor.Analyze(snapshot, UiLanguage.English);
        AiAdvisorReport second = advisor.Analyze(snapshot, UiLanguage.English);

        Assert.True(first.IsDeterministic);
        Assert.Equal(first.Findings, second.Findings);
        Assert.Contains(first.Findings, finding => finding.Severity == AdvisorSeverity.Critical);
        Assert.Contains(first.Findings, finding => finding.Message.Contains("75.00", StringComparison.Ordinal));
        Assert.Contains(first.Findings, finding => finding.Message.Contains("80%", StringComparison.Ordinal));
        Assert.Contains(first.Findings, finding => finding.Message.Contains("Dry-Run", StringComparison.Ordinal));

        AiAdvisorReport arabic = advisor.Analyze(snapshot, UiLanguage.Arabic);
        Assert.Contains(arabic.Findings, finding => finding.Message.Contains("سلسلة HMAC", StringComparison.Ordinal));
    }

    [Fact]
    public void DeterministicAdvisor_OfflineSnapshotDoesNotInferThreatMetrics()
    {
        var advisor = new DeterministicAiAdvisorService();
        var snapshot = new AiSystemSnapshot(
            ServiceAvailable: false,
            ActiveTcpConnections: 0,
            LatestRiskScore: null,
            SignalWeights: Array.Empty<double>(),
            DryRun: true,
            AuditChainHealthy: false,
            AlertThreshold: 40,
            BlockThreshold: 70);

        AiAdvisorReport report = advisor.Analyze(snapshot, UiLanguage.Arabic);

        Assert.Single(report.Findings);
        Assert.Contains("الخدمة غير متاحة", report.Findings[0].Message, StringComparison.Ordinal);
    }

    [Fact]
    public void BootstrapAdminPolicy_RequiresCanonicalInitialAccountName()
    {
        Assert.Equal("Admin", BootstrapAdminPolicy.ValidateUsername("Admin"));
        Assert.Throws<ArgumentException>(() => BootstrapAdminPolicy.ValidateUsername("operator"));
        Assert.Throws<ArgumentException>(() => BootstrapAdminPolicy.ValidateUsername("admin"));
    }

    [Fact]
    public void HttpsUriPolicy_RejectsInsecureOrCredentialBearingLinks()
    {
        Assert.Equal("https", HttpsUriPolicy.Validate("https://cybermap.kaspersky.com/").Scheme);
        Assert.Throws<ArgumentException>(() => HttpsUriPolicy.Validate("http://example.com/"));
        Assert.Throws<ArgumentException>(() => HttpsUriPolicy.Validate("https://user:password@example.com/"));
        Assert.Throws<ArgumentException>(() => HttpsUriPolicy.Validate("not a URL"));
    }
}
