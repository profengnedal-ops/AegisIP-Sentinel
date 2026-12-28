using System.Collections.ObjectModel;
using System.Globalization;
using System.IO;
using System.Net;
using AegisIP.App.Services;
using AegisIP.Core.Advisory;
using AegisIP.Core.Localization;
using AegisIP.Core.Models;
using AegisIP.Core.Scoring;
using AegisIP.Ipc;

namespace AegisIP.App.ViewModels;

public sealed record ConnectionViewModel(
    long EventId,
    string Timestamp,
    string SourceIp,
    string Prefix,
    string Protocol,
    string Process,
    double Score,
    DecisionAction Decision,
    string DecisionLabel,
    string Action,
    string TriageLabel,
    string Evidence,
    string AuditHashChain);

public sealed class DashboardViewModel : ObservableObject, IDisposable
{
    private readonly ServicePipeClient _pipe;
    private readonly UserAccount _account;
    private readonly LanguageService _language;
    private readonly IAiAdvisorService _advisor;
    private readonly ExternalLinkService _externalLinkService;
    private readonly string _globalThreatMapUrl;
    private DashboardSnapshot? _snapshot;
    private ConnectionViewModel? _selectedEvent;
    private double _alertThreshold = 40;
    private double _blockThreshold = 70;
    private double _portWeight;
    private double _frequencyWeight;
    private double _ewmaWeight;
    private bool _dryRun = true;
    private ReplayReport? _lastReplay;
    private (double Alert, double Block)? _lastReplayThresholds;
    private string _replaySummaryKey = "ReplayInitial";
    private string? _lastErrorKey;
    private string? _advisorErrorKey;
    private AiAdvisorReport? _advisorReport;
    private AiSystemSnapshot? _advisorSnapshot;
    private IpcConnectionState? _failedConnectionState;

    public DashboardViewModel(
        ServicePipeClient pipe,
        UserAccount account,
        LanguageService language,
        string globalThreatMapUrl,
        IAiAdvisorService? advisor = null,
        ExternalLinkService? externalLinkService = null)
    {
        _pipe = pipe;
        _account = account;
        _language = language;
        _globalThreatMapUrl = globalThreatMapUrl;
        _advisor = advisor ?? new DeterministicAiAdvisorService();
        _externalLinkService = externalLinkService ?? new ExternalLinkService();
        DialAction = _language.Translate("DecisionMonitor");
        DialContext = _language.Translate("SelectEvent");
        _language.LanguageChanged += OnLanguageChanged;

        RefreshCommand = new AsyncRelayCommand(RefreshAsync);
        RunReplayCommand = new AsyncRelayCommand(RunReplayAsync);
        ApplyPolicyCommand = new AsyncRelayCommand(
            ApplyPolicyAsync,
            () => _lastReplay is not null &&
                  _lastReplayThresholds == (AlertThreshold, BlockThreshold) &&
                  _account.HasPermission(UserPermissions.ManagePolicy));
        RunAiAdvisorCommand = new AsyncRelayCommand(RunAiAdvisorAsync);
        OpenThreatMapCommand = new RelayCommand(OpenThreatMap);
    }

    public UserAccount Account => _account;
    public ObservableCollection<ConnectionViewModel> Events { get; } = new();
    public AsyncRelayCommand RefreshCommand { get; }
    public AsyncRelayCommand RunReplayCommand { get; }
    public AsyncRelayCommand ApplyPolicyCommand { get; }
    public AsyncRelayCommand RunAiAdvisorCommand { get; }
    public RelayCommand OpenThreatMapCommand { get; }

    public string Integrity => _snapshot is null
        ? _language.Translate("IntegrityUnknown")
        : _language.Translate(_snapshot.Status.AuditChainHealthy ? "IntegrityHealthy" : "IntegrityFailed");

    public string Ruleset => _snapshot is null
        ? _language.Format("RulesetCurrent", AlertThreshold, BlockThreshold)
        : _language.Format(
            "RulesetCurrent",
            _snapshot.Status.AlertThreshold,
            _snapshot.Status.BlockThreshold);

    public string DecisionRatio
    {
        get
        {
            if (Events.Count == 0)
                return _language.Translate("NoDecisions");

            return _language.Format(
                "DecisionCounts",
                Events.Count(item => item.Decision == DecisionAction.Alert),
                Events.Count(item => item.Decision == DecisionAction.TempBlock));
        }
    }

    public string ServiceStatus
    {
        get
        {
            if (_failedConnectionState is IpcConnectionState failure)
            {
                string key = failure switch
                {
                    IpcConnectionState.TimedOut => "StatusTimeout",
                    IpcConnectionState.Rejected => "StatusRejected",
                    IpcConnectionState.Unauthorized => "StatusUnauthorized",
                    _ => "StatusOffline"
                };
                return _language.Translate(key);
            }

            if (_snapshot is null)
                return _language.Translate("StatusOffline");

            string statusKey = _snapshot.Status.DryRun ? "StatusDryRun" : "StatusEnforcement";
            return _language.Format(statusKey, _snapshot.ActiveRemoteSockets);
        }
    }

    public string DialScore { get; private set; } = "0.00";
    public string DialAction { get; private set; } = "MONITOR";
    public string DialContext { get; private set; } = string.Empty;

    public string ReplaySummary => _replaySummaryKey switch
    {
        "ReplayResult" when _lastReplay is not null => _language.Format(
            "ReplayResult",
            _lastReplay.TotalEvents,
            _lastReplay.ChangedCount,
            _lastReplay.LegitEscalated,
            _lastReplay.AttackCaught),
        "IpcFailure" => _pipe.GetLocalizedError(_language),
        _ => _language.Translate(_replaySummaryKey)
    };

    public string LastError => _lastErrorKey switch
    {
        null => string.Empty,
        "IpcFailure" => _pipe.GetLocalizedError(_language),
        _ => _language.Translate(_lastErrorKey)
    };

    public string AdvisorSummary
    {
        get
        {
            if (_advisorErrorKey is not null)
            {
                string error = _advisorErrorKey == "IpcFailure"
                    ? _pipe.GetLocalizedError(_language)
                    : _language.Translate(_advisorErrorKey);
                return error;
            }

            if (_advisorReport is null)
                return $"{_language.Translate("AdvisorNoModel")}{Environment.NewLine}" +
                       _language.Translate("AdvisorNoRun");

            return $"{_language.Translate("AdvisorNoModel")}{Environment.NewLine}" +
                   _language.Translate("AdvisorFindingsHeader") + Environment.NewLine +
                   string.Join(
                       Environment.NewLine,
                       _advisorReport.Findings.Select(finding =>
                           $"[{_language.Translate(SeverityKey(finding.Severity))}] {finding.Message}"));
        }
    }

    public string IpInspectorScope => _language.Translate("InspectorScope");
    public string ActiveConnectionsText => _snapshot is null
        ? _language.Translate("StatusOffline")
        : _language.Format("ActiveConnections", _snapshot.ActiveRemoteSockets);

    public bool DryRun
    {
        get => _dryRun;
        private set => SetProperty(ref _dryRun, value);
    }

    public double PortWeight
    {
        get => _portWeight;
        private set => SetProperty(ref _portWeight, value);
    }

    public double FrequencyWeight
    {
        get => _frequencyWeight;
        private set => SetProperty(ref _frequencyWeight, value);
    }

    public double EwmaWeight
    {
        get => _ewmaWeight;
        private set => SetProperty(ref _ewmaWeight, value);
    }

    public ConnectionViewModel? SelectedEvent
    {
        get => _selectedEvent;
        set
        {
            if (!SetProperty(ref _selectedEvent, value))
                return;

            if (value is not null)
            {
                SelectEvent(value);
                return;
            }

            DialScore = "0.00";
            DialAction = "MONITOR";
            DialContext = _language.Translate("SelectEvent");
            PortWeight = 0;
            FrequencyWeight = 0;
            EwmaWeight = 0;
            RaisePropertyChanged(nameof(DialScore));
            RaisePropertyChanged(nameof(DialAction));
            RaisePropertyChanged(nameof(DialContext));
        }
    }

    public double AlertThreshold
    {
        get => _alertThreshold;
        set
        {
            if (!SetProperty(ref _alertThreshold, value))
                return;
            RaisePropertyChanged(nameof(Ruleset));
            ApplyPolicyCommand.RaiseCanExecuteChanged();
        }
    }

    public double BlockThreshold
    {
        get => _blockThreshold;
        set
        {
            if (!SetProperty(ref _blockThreshold, value))
                return;
            RaisePropertyChanged(nameof(Ruleset));
            ApplyPolicyCommand.RaiseCanExecuteChanged();
        }
    }

    public async Task RefreshAsync()
    {
        if (!_account.HasPermission(UserPermissions.ViewDashboard))
        {
            _lastErrorKey = "IpcDashboardDenied";
            RaisePropertyChanged(nameof(LastError));
            return;
        }

        try
        {
            DashboardSnapshot snapshot = await GetLatestSnapshotAsync();
            ApplySnapshot(snapshot);
            _lastErrorKey = null;
            RaisePropertyChanged(nameof(LastError));
        }
        catch (Exception ex) when (IsIpcFailure(ex))
        {
            _failedConnectionState = _pipe.ConnectionState;
            _lastErrorKey = "IpcFailure";
            RaiseLocalizedStateChanged();
        }
    }

    public void SelectEvent(ConnectionViewModel eventRow)
    {
        DialScore = eventRow.Score.ToString("0.00", CultureInfo.InvariantCulture);
        DialAction = eventRow.DecisionLabel.ToUpperInvariant();
        DialContext = $"{eventRow.SourceIp} | {eventRow.Prefix} | {eventRow.Protocol}";
        double[] weights = GetWeightsForEvent(eventRow.EventId);
        PortWeight = WeightAt(weights, 0);
        FrequencyWeight = WeightAt(weights, 1);
        EwmaWeight = WeightAt(weights, 2);
        RaisePropertyChanged(nameof(DialScore));
        RaisePropertyChanged(nameof(DialAction));
        RaisePropertyChanged(nameof(DialContext));
    }

    private async Task<DashboardSnapshot> GetLatestSnapshotAsync() =>
        await Task.Run(() =>
            _pipe.Send<EmptyPayload, DashboardSnapshot>(
                IpcOperation.GetDashboard,
                new EmptyPayload()));

    private void ApplySnapshot(DashboardSnapshot snapshot)
    {
        _snapshot = snapshot;
        _failedConnectionState = null;
        _dryRun = snapshot.Status.DryRun;
        _alertThreshold = snapshot.Status.AlertThreshold;
        _blockThreshold = snapshot.Status.BlockThreshold;
        RebuildEvents();
        RaiseLocalizedStateChanged();
        RaisePropertyChanged(nameof(DryRun));
        RaisePropertyChanged(nameof(AlertThreshold));
        RaisePropertyChanged(nameof(BlockThreshold));
        ApplyPolicyCommand.RaiseCanExecuteChanged();
    }

    private void RebuildEvents()
    {
        long? selectedId = SelectedEvent?.EventId;
        Events.Clear();
        if (_snapshot is not null)
        {
            foreach (HistoricalEventRecord item in _snapshot.Events)
            {
                Events.Add(new ConnectionViewModel(
                    item.EventId,
                    item.TimestampUtc == default
                        ? _language.Translate("TimestampUnavailable")
                        : item.TimestampUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss"),
                    item.RemoteIp,
                    NormalizePrefix(item.RemoteIp),
                    _language.Translate("ProtocolTcp"),
                    string.IsNullOrWhiteSpace(item.ProcessName)
                        ? _language.Translate("EventUnknown")
                        : item.ProcessName,
                    Math.Clamp(item.RiskScore / 100.0, 0, 1),
                    item.RecordedAction,
                    TranslateDecision(item.RecordedAction),
                    TranslateDecision(item.RecordedAction),
                    TranslateTriage(item.Label),
                    item.Reason,
                    _language.Translate(_snapshot.Status.AuditChainHealthy ? "AuditHealthy" : "AuditFailed")));
            }
        }

        SelectedEvent = (selectedId is null ? null : Events.FirstOrDefault(item => item.EventId == selectedId))
            ?? Events.FirstOrDefault();
        RaisePropertyChanged(nameof(DecisionRatio));
    }

    private double[] GetWeightsForEvent(long eventId) =>
        _snapshot?.Events.FirstOrDefault(item => item.EventId == eventId)?.SignalWeights
        ?? Array.Empty<double>();

    private static double WeightAt(double[] weights, int index) =>
        index < weights.Length ? Math.Clamp(weights[index], 0, 1) : 0;

    private async Task RunReplayAsync()
    {
        if (!_account.HasPermission(UserPermissions.ViewDashboard))
        {
            SetReplayMessage("ReplayPermission");
            return;
        }

        try
        {
            _lastReplay = await Task.Run(() =>
                _pipe.Send<ReplayPayload, ReplayReport>(
                    IpcOperation.RunReplay,
                    new ReplayPayload(AlertThreshold, BlockThreshold)));
            _lastReplayThresholds = (AlertThreshold, BlockThreshold);
            _replaySummaryKey = "ReplayResult";
            ApplyPolicyCommand.RaiseCanExecuteChanged();
            RaisePropertyChanged(nameof(ReplaySummary));
        }
        catch (Exception ex) when (IsIpcFailure(ex))
        {
            _replaySummaryKey = "IpcFailure";
            RaisePropertyChanged(nameof(ReplaySummary));
        }
    }

    private async Task ApplyPolicyAsync()
    {
        if (!_account.HasPermission(UserPermissions.ManagePolicy))
        {
            SetReplayMessage("ApplyPermission");
            return;
        }
        if (_lastReplay is null ||
            _lastReplayThresholds != (AlertThreshold, BlockThreshold))
        {
            SetReplayMessage("ReplayChanged");
            return;
        }

        try
        {
            OperationResult result = await Task.Run(() =>
                _pipe.Send<ApplyPolicyPayload, OperationResult>(
                    IpcOperation.ApplyPolicy,
                    new ApplyPolicyPayload(AlertThreshold, BlockThreshold)));
            _lastReplay = null;
            _lastReplayThresholds = null;
            SetReplayMessage(result.Succeeded ? "PolicyApplied" : "PolicyRejected");
            ApplyPolicyCommand.RaiseCanExecuteChanged();
            await RefreshAsync();
        }
        catch (Exception ex) when (IsIpcFailure(ex))
        {
            _replaySummaryKey = "IpcFailure";
            RaisePropertyChanged(nameof(ReplaySummary));
        }
    }

    private async Task RunAiAdvisorAsync()
    {
        if (!_account.HasPermission(UserPermissions.ViewDashboard))
        {
            _advisorErrorKey = "IpcDashboardDenied";
            RaisePropertyChanged(nameof(AdvisorSummary));
            return;
        }
        if (_advisor.RequiresExternalConsent)
        {
            _advisorErrorKey = "AdvisorConsentRequired";
            RaisePropertyChanged(nameof(AdvisorSummary));
            return;
        }

        try
        {
            ApplySnapshot(await GetLatestSnapshotAsync());
            _advisorSnapshot = ToAdvisorSnapshot(_snapshot!);
            AnalyzeAdvisorSnapshot();
            RaisePropertyChanged(nameof(AdvisorSummary));
        }
        catch (ArgumentException)
        {
            _advisorReport = null;
            _advisorErrorKey = "AdvisorInvalidSnapshot";
            RaisePropertyChanged(nameof(AdvisorSummary));
        }
        catch (Exception ex) when (IsIpcFailure(ex))
        {
            _failedConnectionState = _pipe.ConnectionState;
            _advisorErrorKey = "IpcFailure";
            _lastErrorKey = "IpcFailure";
            RaiseLocalizedStateChanged();
        }
    }

    private AiSystemSnapshot ToAdvisorSnapshot(DashboardSnapshot snapshot)
    {
        HistoricalEventRecord? latest = snapshot.Events
            .OrderByDescending(item => item.TimestampUtc)
            .FirstOrDefault();
        return new AiSystemSnapshot(
            ServiceAvailable: true,
            ActiveTcpConnections: snapshot.ActiveRemoteSockets,
            LatestRiskScore: latest?.RiskScore,
            SignalWeights: latest?.SignalWeights ?? Array.Empty<double>(),
            DryRun: snapshot.Status.DryRun,
            AuditChainHealthy: snapshot.Status.AuditChainHealthy,
            AlertThreshold: snapshot.Status.AlertThreshold,
            BlockThreshold: snapshot.Status.BlockThreshold);
    }

    private void OpenThreatMap()
    {
        try
        {
            _externalLinkService.OpenHttps(_globalThreatMapUrl);
            _lastErrorKey = null;
        }
        catch (ArgumentException)
        {
            _lastErrorKey = "ExternalLinkInvalid";
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception or IOException)
        {
            _lastErrorKey = "ThreatMapOpenFailure";
        }

        RaisePropertyChanged(nameof(LastError));
    }

    private void OnLanguageChanged(object? sender, EventArgs e)
    {
        RebuildEvents();
        if (_advisorSnapshot is not null)
            AnalyzeAdvisorSnapshot();
        RaiseLocalizedStateChanged();
    }

    private void AnalyzeAdvisorSnapshot()
    {
        if (_advisor.RequiresExternalConsent)
        {
            _advisorReport = null;
            _advisorErrorKey = "AdvisorConsentRequired";
            return;
        }

        try
        {
            _advisorReport = _advisor.Analyze(_advisorSnapshot!, _language.CurrentLanguage);
            _advisorErrorKey = null;
        }
        catch (ArgumentException)
        {
            _advisorReport = null;
            _advisorErrorKey = "AdvisorInvalidSnapshot";
        }
    }

    private void RaiseLocalizedStateChanged()
    {
        RaisePropertyChanged(nameof(Integrity));
        RaisePropertyChanged(nameof(Ruleset));
        RaisePropertyChanged(nameof(DecisionRatio));
        RaisePropertyChanged(nameof(ServiceStatus));
        RaisePropertyChanged(nameof(ReplaySummary));
        RaisePropertyChanged(nameof(LastError));
        RaisePropertyChanged(nameof(IpInspectorScope));
        RaisePropertyChanged(nameof(ActiveConnectionsText));
        RaisePropertyChanged(nameof(AdvisorSummary));
        if (SelectedEvent is not null)
            SelectEvent(SelectedEvent);
        else
        {
            DialAction = _language.Translate("DecisionMonitor");
            DialContext = _language.Translate("SelectEvent");
            RaisePropertyChanged(nameof(DialAction));
            RaisePropertyChanged(nameof(DialContext));
        }
        ApplyPolicyCommand.RaiseCanExecuteChanged();
    }

    private void SetReplayMessage(string key)
    {
        _replaySummaryKey = key;
        RaisePropertyChanged(nameof(ReplaySummary));
    }

    private string TranslateDecision(DecisionAction action) =>
        _language.Translate(action switch
        {
            DecisionAction.Alert => "DecisionAlert",
            DecisionAction.TempBlock => "DecisionTempBlock",
            _ => "DecisionMonitor"
        });

    private string TranslateTriage(EventLabel label) =>
        _language.Translate(label switch
        {
            EventLabel.Legit => "TriageLegit",
            EventLabel.Attack => "TriageAttack",
            _ => "TriageUnlabeled"
        });

    private static string SeverityKey(AdvisorSeverity severity) =>
        severity switch
        {
            AdvisorSeverity.Critical => "SeverityCritical",
            AdvisorSeverity.Warning => "SeverityWarning",
            _ => "SeverityInfo"
        };

    private string NormalizePrefix(string remoteIp) =>
        IPAddress.TryParse(remoteIp, out IPAddress? ip)
            ? AegisIP.Core.Scoring.IpNormalizer.GetPrefix(ip)
            : _language.Translate("PrefixUnknown");

    private static bool IsIpcFailure(Exception exception) =>
        exception is IOException or TimeoutException or UnauthorizedAccessException or
            InvalidOperationException or ArgumentException or ObjectDisposedException or
            System.Text.Json.JsonException or PipeRequestException;

    public void Dispose() => _language.LanguageChanged -= OnLanguageChanged;
}
