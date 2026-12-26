namespace AegisIP.Core.Models;

public sealed record RiskWeights(
    double AnomalyWeight = 25.0,
    double FrequencyWeight = 35.0,
    double PortSensitivityWeight = 20.0,
    double ReputationWeight = 20.0)
{
    public double Total => AnomalyWeight + FrequencyWeight + PortSensitivityWeight + ReputationWeight;

    public void Validate()
    {
        if (AnomalyWeight < 0 || FrequencyWeight < 0 || PortSensitivityWeight < 0 || ReputationWeight < 0)
            throw new ArgumentOutOfRangeException(nameof(AnomalyWeight), "Weights must be non-negative.");
        if (Math.Abs(Total - 100.0) > 1e-6)
            throw new ArgumentException($"Weights must sum to 100. Current sum: {Total}");
    }
}

public sealed record PolicyConfig
{
    public bool DryRun { get; init; } = true;
    public int MaxTrackedIps { get; init; } = 50_000;
    public TimeSpan IpEntryTtl { get; init; } = TimeSpan.FromMinutes(30);
    public TimeSpan PortScanWindow { get; init; } = TimeSpan.FromSeconds(10);
    public TimeSpan AuthFailureWindow { get; init; } = TimeSpan.FromSeconds(60);
    public TimeSpan ConnectionRateWindow { get; init; } = TimeSpan.FromSeconds(10);
    public int HardRulePortScanThreshold { get; init; } = 20;
    public int HardRuleAuthFailureThreshold { get; init; } = 15;
    public double EwmaAlpha { get; init; } = 0.25;
    public int EwmaWarmupSamples { get; init; } = 60;
    public double AlertThreshold { get; init; } = 40.0;
    public double TempBlockThreshold { get; init; } = 70.0;
    public TimeSpan TempBlockDuration { get; init; } = TimeSpan.FromMinutes(30);
    public int MaxAutoBlocksPerHour { get; init; } = 25;
    public double AuthFailureScale { get; init; } = 8.0;
    public double UniquePortScale { get; init; } = 12.0;
    public double ConnectionScale { get; init; } = 25.0;
    public int AuditRetentionDays { get; init; } = 30;
    public RiskWeights Weights { get; init; } = new();
    public IReadOnlyList<string> AllowlistCidrs { get; init; } = new[]
    {
        "127.0.0.0/8",
        "::1/128",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "169.254.0.0/16",
        "fe80::/10"
    };
}
