using AegisIP.Core.Models;

namespace AegisIP.Core.Detection;

public static class DeterministicRules
{
    public static (bool Triggered, string Reason) Evaluate(
        int uniquePortsInWindow,
        int authFailuresInWindow,
        PolicyConfig config)
    {
        if (uniquePortsInWindow >= config.HardRulePortScanThreshold)
        {
            return (true, $"Hard rule: port scan ({uniquePortsInWindow} unique ports in {config.PortScanWindow.TotalSeconds:0}s)");
        }

        if (authFailuresInWindow >= config.HardRuleAuthFailureThreshold)
        {
            return (true, $"Hard rule: brute-force 4625 ({authFailuresInWindow} failures in {config.AuthFailureWindow.TotalSeconds:0}s)");
        }

        return (false, string.Empty);
    }
}
