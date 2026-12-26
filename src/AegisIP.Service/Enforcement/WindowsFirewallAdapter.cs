using System.Net;
using System.Net.NetworkInformation;
using System.Runtime.Versioning;
using AegisIP.Core.Models;
using AegisIP.Core.Policy;
using AegisIP.Storage;

namespace AegisIP.Service.Enforcement;

public sealed record ActiveFirewallBlock(
    string RemoteIp,
    string RuleName,
    long EventId,
    DateTimeOffset ExpiresAtUtc);

public enum FirewallBlockResult
{
    Applied,
    DryRun,
    ProtectedTarget,
    RateLimited,
    ActiveBlockLimitReached
}

[SupportedOSPlatform("windows")]
public sealed class WindowsFirewallAdapter
{
    private const string RulePrefix = "AegisIP_TTL_Block_";
    private const int MaxBlocksPerMinute = 10;
    private const int MaxActiveBlocks = 50;
    private static readonly CidrAllowlist DefaultAllowlist = new(new PolicyConfig().AllowlistCidrs);

    private readonly AtomicLedgerStore _ledger;
    private readonly object _sync = new();
    private readonly Dictionary<string, ActiveFirewallBlock> _activeBlocks =
        new(StringComparer.OrdinalIgnoreCase);
    private volatile bool _dryRun = true;
    private volatile bool _reconciled;

    public bool DryRun
    {
        get => _dryRun;
        set => _dryRun = value;
    }

    public bool IsReady => _reconciled;

    public WindowsFirewallAdapter(AtomicLedgerStore ledger, bool dryRun = true)
    {
        _ledger = ledger;
        _dryRun = dryRun;
    }

    public IReadOnlyCollection<ActiveFirewallBlock> GetActiveBlocks()
    {
        lock (_sync)
            return _activeBlocks.Values.ToArray();
    }

    public FirewallBlockResult ApplyTempBlock(
        string remoteIp,
        TimeSpan ttl,
        string reason,
        long eventId,
        string actor = "policy_gate",
        bool protectedManagementPeer = false)
    {
        if (!IPAddress.TryParse(remoteIp, out var ip) || eventId <= 0)
            throw new ArgumentException("A valid remote IP and event reference are required.");
        if (IPAddress.IsLoopback(ip))
            return RejectProtectedTarget(ip, eventId, actor, "loopback");
        if (ttl <= TimeSpan.Zero || ttl > TimeSpan.FromDays(7))
            throw new ArgumentOutOfRangeException(nameof(ttl), "Firewall block TTL must be between zero and seven days.");

        string canonicalIp = ip.ToString();
        string ruleName = CreateRuleName(ip);
        if (protectedManagementPeer || IsProtectedLocalTarget(ip))
            return RejectProtectedTarget(ip, eventId, actor,
                protectedManagementPeer ? "active-management-connection" : "local-interface-or-gateway");

        DateTimeOffset createdAt = DateTimeOffset.UtcNow;
        DateTimeOffset expiresAt = createdAt.Add(ttl);
        if (DryRun)
        {
            _ledger.AppendAudit(actor, "DRY_RUN_TEMP_BLOCK", canonicalIp, new
            {
                ruleName,
                eventId,
                expiresAt,
                reason
            });
            return FirewallBlockResult.DryRun;
        }

        lock (_sync)
        {
            if (!_reconciled)
                throw new InvalidOperationException("Firewall state has not been reconciled; enforcement remains disabled.");

            try
            {
                FirewallBlockRegistrationResult registration = _ledger.RegisterFirewallBlock(
                    canonicalIp,
                    ruleName,
                    eventId,
                    createdAt,
                    expiresAt,
                    reason,
                    MaxBlocksPerMinute,
                    MaxActiveBlocks);
                if (registration == FirewallBlockRegistrationResult.RateLimited)
                    return FirewallBlockResult.RateLimited;
                if (registration == FirewallBlockRegistrationResult.ActiveBlockLimitReached)
                    return FirewallBlockResult.ActiveBlockLimitReached;

                using var ruleStore = new WindowsFirewallRuleStore();
                bool restored = ruleStore.EnsureBlock(
                    ruleName,
                    canonicalIp,
                    $"AegisIP temporary block; event {eventId}; {reason}");
                _ledger.MarkFirewallBlockActive(canonicalIp, restored);
                _activeBlocks[canonicalIp] = new ActiveFirewallBlock(
                    canonicalIp, ruleName, eventId, expiresAt);
                return FirewallBlockResult.Applied;
            }
            catch
            {
                _reconciled = false;
                throw;
            }
        }
    }

    public bool RollbackBlock(
        string remoteIp,
        string actor = "admin",
        string? actorWindowsSid = null,
        int? actorProcessId = null)
    {
        if (!IPAddress.TryParse(remoteIp, out var ip) || IPAddress.IsLoopback(ip))
            throw new ArgumentException("A valid non-loopback IP address is required.", nameof(remoteIp));

        string canonicalIp = ip.ToString();
        string ruleName = CreateRuleName(ip);
        lock (_sync)
        {
            try
            {
                using var ruleStore = new WindowsFirewallRuleStore();
                bool removed = ruleStore.Remove(ruleName);
                _ledger.RemovePersistedFirewallBlock(
                    canonicalIp, "FIREWALL_BLOCK_ROLLBACK", actor, actorWindowsSid, actorProcessId);
                _ledger.AppendAudit(actor, "FIREWALL_ROLLBACK_RESULT", canonicalIp, new
                {
                    ruleName,
                    removed,
                    actorWindowsSid,
                    actorProcessId
                });
                _activeBlocks.Remove(canonicalIp);
                return removed;
            }
            catch
            {
                _reconciled = false;
                throw;
            }
        }
    }

    public void ReconcilePersistedState(string actor = "firewall_reconciler")
    {
        lock (_sync)
        {
            _reconciled = false;
            try
            {
                using var ruleStore = new WindowsFirewallRuleStore();
                if (DryRun)
                {
                    ruleStore.RemoveAll();
                    _ledger.ClearPersistedFirewallBlocks(actor);
                    _activeBlocks.Clear();
                    _reconciled = true;
                    return;
                }

                IReadOnlyList<StoredFirewallBlock> storedBlocks = _ledger.GetFirewallBlocks();
                DateTimeOffset now = DateTimeOffset.UtcNow;
                var expectedRules = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                _activeBlocks.Clear();
                foreach (StoredFirewallBlock block in storedBlocks)
                {
                    IPAddress ip = ValidateStoredBlock(block);
                    if (block.ExpiresAtUtc <= now)
                    {
                        ruleStore.Remove(block.RuleName);
                        _ledger.RemovePersistedFirewallBlock(
                            block.RemoteIp, "FIREWALL_BLOCK_EXPIRED_ON_RESTART", actor);
                        continue;
                    }

                    bool restored = ruleStore.EnsureBlock(
                        block.RuleName,
                        ip.ToString(),
                        $"AegisIP temporary block; event {block.EventId}; {block.Reason}");
                    _ledger.MarkFirewallBlockActive(block.RemoteIp, restored);
                    _activeBlocks[block.RemoteIp] = new ActiveFirewallBlock(
                        block.RemoteIp, block.RuleName, block.EventId, block.ExpiresAtUtc);
                    expectedRules.Add(block.RuleName);
                }

                ruleStore.RemoveUnexpected(expectedRules);
                _reconciled = true;
            }
            catch
            {
                _activeBlocks.Clear();
                _reconciled = false;
                throw;
            }
        }
    }

    public void ClearManagedBlocks(
        string actor,
        string? actorWindowsSid = null,
        int? actorProcessId = null)
    {
        lock (_sync)
        {
            _reconciled = false;
            using var ruleStore = new WindowsFirewallRuleStore();
            ruleStore.RemoveAll();
            _ledger.ClearPersistedFirewallBlocks(actor, actorWindowsSid, actorProcessId);
            _activeBlocks.Clear();
            _reconciled = true;
        }
    }

    public int PurgeExpiredBlocks()
    {
        lock (_sync)
        {
            try
            {
                StoredFirewallBlock[] expired = _ledger.GetFirewallBlocks()
                    .Where(block => block.ExpiresAtUtc <= DateTimeOffset.UtcNow)
                    .ToArray();
                if (expired.Length == 0)
                    return 0;

                using var ruleStore = new WindowsFirewallRuleStore();
                int removed = 0;
                foreach (StoredFirewallBlock block in expired)
                {
                    ValidateStoredBlock(block);
                    if (ruleStore.Remove(block.RuleName))
                        removed++;
                    _ledger.RemovePersistedFirewallBlock(
                        block.RemoteIp, "FIREWALL_BLOCK_TTL_EXPIRED", "ttl_reaper");
                    _activeBlocks.Remove(block.RemoteIp);
                }

                return removed;
            }
            catch
            {
                _reconciled = false;
                throw;
            }
        }
    }

    public void RetryPendingBlocks()
    {
        lock (_sync)
        {
            if (DryRun || !_reconciled)
                return;

            try
            {
                StoredFirewallBlock[] pending = _ledger.GetFirewallBlocks()
                    .Where(block => string.Equals(block.State, "Pending", StringComparison.Ordinal))
                    .ToArray();
                if (pending.Length == 0)
                    return;

                using var ruleStore = new WindowsFirewallRuleStore();
                foreach (StoredFirewallBlock block in pending)
                {
                    IPAddress ip = ValidateStoredBlock(block);
                    if (block.ExpiresAtUtc <= DateTimeOffset.UtcNow)
                    {
                        ruleStore.Remove(block.RuleName);
                        _ledger.RemovePersistedFirewallBlock(
                            block.RemoteIp, "FIREWALL_BLOCK_TTL_EXPIRED", "ttl_reaper");
                        _activeBlocks.Remove(block.RemoteIp);
                        continue;
                    }

                    bool restored = ruleStore.EnsureBlock(
                        block.RuleName,
                        ip.ToString(),
                        $"AegisIP temporary block; event {block.EventId}; {block.Reason}");
                    _ledger.MarkFirewallBlockActive(block.RemoteIp, restored);
                    _activeBlocks[block.RemoteIp] = new ActiveFirewallBlock(
                        block.RemoteIp, block.RuleName, block.EventId, block.ExpiresAtUtc);
                }
            }
            catch
            {
                _reconciled = false;
                throw;
            }
        }
    }

    private FirewallBlockResult RejectProtectedTarget(
        IPAddress ip,
        long eventId,
        string actor,
        string protection)
    {
        _ledger.AppendAudit(actor, "FIREWALL_BLOCK_REJECTED_PROTECTED_TARGET", ip.ToString(), new
        {
            eventId,
            protection
        });
        return FirewallBlockResult.ProtectedTarget;
    }

    private static IPAddress ValidateStoredBlock(StoredFirewallBlock block)
    {
        if (!IPAddress.TryParse(block.RemoteIp, out var ip) ||
            !string.Equals(block.RuleName, CreateRuleName(ip), StringComparison.Ordinal))
        {
            throw new InvalidDataException("A persisted firewall block has an invalid IP or rule name.");
        }

        return ip;
    }

    private static bool IsProtectedLocalTarget(IPAddress ip)
    {
        if (DefaultAllowlist.IsAllowed(ip) ||
            ip.Equals(IPAddress.Any) ||
            ip.Equals(IPAddress.IPv6Any) ||
            ip.Equals(IPAddress.Broadcast) ||
            ip.IsIPv6LinkLocal ||
            ip.IsIPv6Multicast)
        {
            return true;
        }

        byte[] addressBytes = ip.GetAddressBytes();
        if (addressBytes.Length == 4 && addressBytes[0] >= 224)
            return true;

        foreach (NetworkInterface network in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (network.OperationalStatus != OperationalStatus.Up)
                continue;

            IPInterfaceProperties properties = network.GetIPProperties();
            if (properties.GatewayAddresses.Any(gateway => gateway.Address.Equals(ip)) ||
                properties.UnicastAddresses.Any(unicast => unicast.Address.Equals(ip)))
            {
                return true;
            }
        }

        return false;
    }

    private static string CreateRuleName(IPAddress ip) =>
        RulePrefix + Convert.ToHexString(ip.GetAddressBytes());
}
