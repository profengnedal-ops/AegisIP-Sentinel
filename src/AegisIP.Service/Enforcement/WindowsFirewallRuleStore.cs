using System.Collections;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace AegisIP.Service.Enforcement;

[SupportedOSPlatform("windows")]
internal sealed class WindowsFirewallRuleStore : IDisposable
{
    private const string RulePrefix = "AegisIP_TTL_Block_";
    private const int BlockAction = 0;
    private const int InboundDirection = 1;
    private const int AnyProtocol = 256;
    private const int AllProfiles = 0x7fffffff;

    private readonly object _policy;
    private readonly object _rules;
    private readonly Dictionary<string, FirewallRuleSnapshot> _managedRules =
        new(StringComparer.OrdinalIgnoreCase);

    public WindowsFirewallRuleStore()
    {
        Type policyType = Type.GetTypeFromProgID("HNetCfg.FwPolicy2", throwOnError: true)
            ?? throw new InvalidOperationException("Windows Firewall COM policy is unavailable.");
        _policy = Activator.CreateInstance(policyType)
            ?? throw new InvalidOperationException("Windows Firewall COM policy could not be created.");

        try
        {
            _rules = ((dynamic)_policy).Rules;
            RefreshManagedRules();
        }
        catch
        {
            ReleaseComObject(_policy);
            throw;
        }
    }

    public IReadOnlyCollection<string> ManagedRuleNames => _managedRules.Keys.ToArray();

    public bool EnsureBlock(string ruleName, string remoteIp, string description)
    {
        if (_managedRules.TryGetValue(ruleName, out var existing))
        {
            if (existing.Matches(remoteIp))
                return false;
            Remove(ruleName);
        }

        Type ruleType = Type.GetTypeFromProgID("HNetCfg.FWRule", throwOnError: true)
            ?? throw new InvalidOperationException("Windows Firewall COM rule type is unavailable.");
        object rule = Activator.CreateInstance(ruleType)
            ?? throw new InvalidOperationException("A Windows Firewall rule could not be created.");

        try
        {
            dynamic firewallRule = rule;
            firewallRule.Name = ruleName;
            firewallRule.Description = description;
            firewallRule.Action = BlockAction;
            firewallRule.Direction = InboundDirection;
            firewallRule.Enabled = true;
            firewallRule.Profiles = AllProfiles;
            firewallRule.Protocol = AnyProtocol;
            firewallRule.RemoteAddresses = remoteIp;
            ((dynamic)_rules).Add(rule);
        }
        finally
        {
            ReleaseComObject(rule);
        }

        RefreshManagedRules();
        if (!_managedRules.TryGetValue(ruleName, out var added) || !added.Matches(remoteIp))
            throw new InvalidOperationException("Windows Firewall did not retain the requested AegisIP block rule.");
        return true;
    }

    public bool Remove(string ruleName)
    {
        if (!_managedRules.ContainsKey(ruleName))
            return false;

        ((dynamic)_rules).Remove(ruleName);
        _managedRules.Remove(ruleName);
        return true;
    }

    public int RemoveAll()
    {
        string[] names = _managedRules.Keys.ToArray();
        foreach (string name in names)
            Remove(name);
        return names.Length;
    }

    public int RemoveUnexpected(IReadOnlySet<string> expectedRuleNames)
    {
        string[] unexpected = _managedRules.Keys
            .Where(name => !expectedRuleNames.Contains(name))
            .ToArray();
        foreach (string name in unexpected)
            Remove(name);
        return unexpected.Length;
    }

    private void RefreshManagedRules()
    {
        _managedRules.Clear();
        var enumerator = ((IEnumerable)_rules).GetEnumerator();
        try
        {
            while (enumerator.MoveNext())
            {
                object? ruleObject = enumerator.Current;
                if (ruleObject is null)
                    continue;

                try
                {
                    dynamic rule = ruleObject;
                    string name = (string)rule.Name;
                    if (!name.StartsWith(RulePrefix, StringComparison.Ordinal))
                        continue;

                    _managedRules[name] = new FirewallRuleSnapshot(
                        Convert.ToString(rule.RemoteAddresses, System.Globalization.CultureInfo.InvariantCulture) ?? string.Empty,
                        Convert.ToInt32(rule.Action, System.Globalization.CultureInfo.InvariantCulture),
                        Convert.ToInt32(rule.Direction, System.Globalization.CultureInfo.InvariantCulture),
                        Convert.ToBoolean(rule.Enabled, System.Globalization.CultureInfo.InvariantCulture),
                        Convert.ToInt32(rule.Profiles, System.Globalization.CultureInfo.InvariantCulture),
                        Convert.ToInt32(rule.Protocol, System.Globalization.CultureInfo.InvariantCulture));
                }
                finally
                {
                    ReleaseComObject(ruleObject);
                }
            }
        }
        finally
        {
            (enumerator as IDisposable)?.Dispose();
            ReleaseComObject(enumerator);
        }
    }

    public void Dispose()
    {
        ReleaseComObject(_rules);
        ReleaseComObject(_policy);
    }

    private static void ReleaseComObject(object? value)
    {
        if (value is not null && Marshal.IsComObject(value))
            Marshal.ReleaseComObject(value);
    }

    private sealed record FirewallRuleSnapshot(
        string RemoteAddresses,
        int Action,
        int Direction,
        bool Enabled,
        int Profiles,
        int Protocol)
    {
        public bool Matches(string remoteIp) =>
            string.Equals(RemoteAddresses, remoteIp, StringComparison.OrdinalIgnoreCase) &&
            Action == BlockAction &&
            Direction == InboundDirection &&
            Enabled &&
            Profiles == AllProfiles &&
            Protocol == AnyProtocol;
    }
}
