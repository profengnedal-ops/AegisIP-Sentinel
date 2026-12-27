using System.Net;
using AegisIP.Core.Models;
using AegisIP.Core.Policy;
using AegisIP.Core.Scoring;
using AegisIP.Core.Time;
using AegisIP.Core.Tracking;
using AegisIP.Ipc;
using AegisIP.Service.Enforcement;
using AegisIP.Service.Sensors;
using AegisIP.Storage;

namespace AegisIP.Service;

// [Draft / Needs Local Verification] TTL and service-worker behavior require isolated VM acceptance tests.
public sealed class SentinelWorker : BackgroundService
{
    private readonly ILogger<SentinelWorker> _logger;
    private readonly AtomicLedgerStore _ledger;
    private readonly WindowsFirewallAdapter _firewall;
    private readonly object _runtimeLock = new();
    private PolicyConfig _config;
    private PolicyGate _gate;
    private BoundedIpTracker _tracker;
    private readonly IMonotonicClock _clock = new SystemMonotonicClock();
    private bool _circuitBreakerTripped;

    public SentinelWorker(ILogger<SentinelWorker> logger, AtomicLedgerStore ledger)
    {
        _logger = logger;
        _ledger = ledger;
        StoredPolicySettings settings = _ledger.GetPolicySettings();
        _config = new PolicyConfig
        {
            DryRun = settings.DryRun,
            AlertThreshold = settings.AlertThreshold,
            TempBlockThreshold = settings.BlockThreshold
        };
        _firewall = new WindowsFirewallAdapter(_ledger, _config.DryRun, _clock);
        _gate = new PolicyGate(_config);
        _tracker = new BoundedIpTracker(_config);
    }

    public WindowsFirewallAdapter Firewall => _firewall;

    public void SetDryRunMode(bool enabled, string actor, string windowsSid, int processId)
    {
        lock (_runtimeLock)
        {
            if (!enabled && !_firewall.IsReady)
                throw new InvalidOperationException("Firewall recovery is incomplete; live enforcement cannot be enabled.");

            _ledger.SetDryRunMode(actor, enabled, windowsSid, processId);
            _config = _config with { DryRun = enabled };
            _firewall.DryRun = enabled;
            _gate = new PolicyGate(_config);
            _circuitBreakerTripped = false;
            if (enabled)
                _firewall.ClearManagedBlocks(actor, windowsSid, processId);
        }
    }

    public void SetPolicyThresholds(
        double alertThreshold,
        double blockThreshold,
        string actor,
        string windowsSid,
        int processId)
    {
        if (!double.IsFinite(alertThreshold) || !double.IsFinite(blockThreshold) ||
            alertThreshold <= 0 || alertThreshold >= blockThreshold || blockThreshold > 1)
        {
            throw new ArgumentOutOfRangeException(nameof(alertThreshold), "Thresholds must satisfy 0 < alert < block <= 1.");
        }

        lock (_runtimeLock)
        {
            _ledger.SetPolicyThresholds(
                actor,
                alertThreshold * 100.0,
                blockThreshold * 100.0,
                windowsSid,
                processId);
            _config = _config with
            {
                AlertThreshold = alertThreshold * 100.0,
                TempBlockThreshold = blockThreshold * 100.0
            };
            _gate = new PolicyGate(_config);
            _circuitBreakerTripped = false;
        }
    }

    public ServiceStatusSnapshot GetStatus(bool auditChainHealthy, int activeRemoteSockets)
    {
        lock (_runtimeLock)
        {
            return new ServiceStatusSnapshot(
                DateTimeOffset.UtcNow,
                _firewall.DryRun,
                _circuitBreakerTripped ||
                    _ledger.IsFirewallCircuitBreakerTripped(DateTimeOffset.UtcNow),
                activeRemoteSockets,
                _tracker.EvictionCount,
                _firewall.GetActiveBlocks().Count,
                0,
                auditChainHealthy,
                _config.AlertThreshold / 100.0,
                _config.TempBlockThreshold / 100.0);
        }
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        _logger.LogInformation("AegisIP SentinelWorker started (DryRun={DryRun}).", _firewall.DryRun);
        try
        {
            _firewall.ReconcilePersistedState();
        }
        catch (Exception ex)
        {
            _logger.LogCritical(ex, "Firewall recovery failed; live enforcement remains disabled.");
        }

        DateTimeOffset nextFirewallRecovery = DateTimeOffset.UtcNow.AddSeconds(30);

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                var connections = IpHelperSensor.CaptureActiveTcpConnections();
                var now = _clock.Now;

                lock (_runtimeLock)
                {
                    foreach (var conn in connections)
                    {
                        if (!IPAddress.TryParse(conn.RemoteIp, out var ip)) continue;

                        var obs = new Observation(
                            DateTimeOffset.UtcNow,
                            ObservationKind.TcpConnect,
                            ip,
                            conn.RemotePort,
                            NetworkProtocol.Tcp,
                            conn.ProcessId,
                            conn.ProcessName);

                        var raw = _tracker.Record(obs, now);
                        var decision = _gate.Evaluate(obs, raw, now);
                        _circuitBreakerTripped |= decision.CircuitBreakerTripped;

                        if (decision.EffectiveAction != DecisionAction.Monitor)
                        {
                            double frequencyWeight = RiskScorer.Saturate(
                                raw.ConnectionsInWindow,
                                _config.ConnectionScale);
                            double anomalyWeight = raw.EwmaWarmedUp
                                ? Math.Clamp(raw.EwmaZScore / 6.0, 0.0, 1.0)
                                : 0.0;
                            long eventId = _ledger.RecordEventAndAudit(
                                conn.RemoteIp,
                                conn.ProcessName,
                                conn.RemotePort,
                                new[] { raw.PortSensitivity, frequencyWeight, anomalyWeight },
                                decision.RiskScore,
                                decision.EffectiveAction,
                                decision.Reason);

                            if (decision.EffectiveAction == DecisionAction.TempBlock)
                            {
                                if (!_firewall.DryRun && !_firewall.IsReady)
                                {
                                    _logger.LogError(
                                        "Firewall enforcement for {RemoteIp} was skipped because recovery is incomplete.",
                                        conn.RemoteIp);
                                }
                                else
                                {
                                    FirewallBlockResult result = _firewall.ApplyTempBlock(
                                        conn.RemoteIp,
                                        _config.TempBlockDuration,
                                        decision.Reason,
                                        eventId,
                                        protectedManagementPeer: IsAdministrativeConnectionPort(conn.LocalPort));
                                    if (result is FirewallBlockResult.RateLimited or FirewallBlockResult.ActiveBlockLimitReached)
                                        _circuitBreakerTripped = true;
                                    if (result == FirewallBlockResult.ProtectedTarget)
                                    {
                                        _logger.LogWarning(
                                            "Firewall block for {RemoteIp} was rejected to protect a local or administrative endpoint.",
                                            conn.RemoteIp);
                                    }
                                }
                            }
                        }
                    }
                }

                if (DateTimeOffset.UtcNow >= nextFirewallRecovery)
                {
                    nextFirewallRecovery = DateTimeOffset.UtcNow.AddSeconds(30);
                    if (!_firewall.IsReady)
                        _firewall.ReconcilePersistedState();
                    else if (!_firewall.DryRun)
                        _firewall.RetryPendingBlocks();
                }

                if (_firewall.IsReady)
                    _firewall.PurgeExpiredBlocks();
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error in SentinelWorker polling loop.");
            }

            await Task.Delay(TimeSpan.FromSeconds(2), stoppingToken);
        }
    }

    private static bool IsAdministrativeConnectionPort(int localPort) =>
        localPort is 22 or 135 or 445 or 3389 or 5985 or 5986;
}
