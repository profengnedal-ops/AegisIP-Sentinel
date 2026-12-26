using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using AegisIP.Core.Models;

namespace AegisIP.Core.Platform;

public static class PolicyRulesetIntegrity
{
    public const string ExpectedHash = "F1CAA7B24AE6049012EB838409A3E220218A7E42504D60A1A01184405280838B";

    public static string ComputeHash(PolicyConfig config)
    {
        ArgumentNullException.ThrowIfNull(config);

        string canonicalManifest = string.Join('\n', new[]
        {
            "schema=1",
            $"dry-run={(config.DryRun ? "true" : "false")}",
            $"max-tracked-ips={config.MaxTrackedIps.ToString(CultureInfo.InvariantCulture)}",
            $"ip-entry-ttl-ticks={config.IpEntryTtl.Ticks.ToString(CultureInfo.InvariantCulture)}",
            $"port-scan-window-ticks={config.PortScanWindow.Ticks.ToString(CultureInfo.InvariantCulture)}",
            $"auth-failure-window-ticks={config.AuthFailureWindow.Ticks.ToString(CultureInfo.InvariantCulture)}",
            $"connection-rate-window-ticks={config.ConnectionRateWindow.Ticks.ToString(CultureInfo.InvariantCulture)}",
            $"hard-port-scan-threshold={config.HardRulePortScanThreshold.ToString(CultureInfo.InvariantCulture)}",
            $"hard-auth-failure-threshold={config.HardRuleAuthFailureThreshold.ToString(CultureInfo.InvariantCulture)}",
            $"ewma-alpha={Format(config.EwmaAlpha)}",
            $"ewma-warmup-samples={config.EwmaWarmupSamples.ToString(CultureInfo.InvariantCulture)}",
            $"alert-threshold={Format(config.AlertThreshold)}",
            $"temp-block-threshold={Format(config.TempBlockThreshold)}",
            $"temp-block-duration-ticks={config.TempBlockDuration.Ticks.ToString(CultureInfo.InvariantCulture)}",
            $"max-auto-blocks-per-hour={config.MaxAutoBlocksPerHour.ToString(CultureInfo.InvariantCulture)}",
            $"auth-failure-scale={Format(config.AuthFailureScale)}",
            $"unique-port-scale={Format(config.UniquePortScale)}",
            $"connection-scale={Format(config.ConnectionScale)}",
            $"audit-retention-days={config.AuditRetentionDays.ToString(CultureInfo.InvariantCulture)}",
            $"weights={Format(config.Weights.AnomalyWeight)},{Format(config.Weights.FrequencyWeight)},{Format(config.Weights.PortSensitivityWeight)},{Format(config.Weights.ReputationWeight)}",
            $"allowlist-cidrs={string.Join(",", config.AllowlistCidrs)}"
        });

        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(canonicalManifest)));
    }

    public static void EnsureDefaultRulesetIntegrity()
    {
        string actualHash = ComputeHash(new PolicyConfig());
        if (!CryptographicOperations.FixedTimeEquals(
                Convert.FromHexString(ExpectedHash),
                Convert.FromHexString(actualHash)))
        {
            throw new InvalidDataException(
                "The built-in policy ruleset does not match its reviewed SHA-256 reference.");
        }
    }

    private static string Format(double value) =>
        value.ToString("R", CultureInfo.InvariantCulture);
}
