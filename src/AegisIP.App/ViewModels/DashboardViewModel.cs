using System.Collections.ObjectModel;
using AegisIP.App.Services;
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
    string Action,
    string TriageLabel,
    string Evidence,
    string AuditHashChain);

public sealed class DashboardViewModel : ObservableObject
{
    private readonly ServicePipeClient _pipe;
    private readonly UserAccount _account;
    private DashboardSnapshot? _snapshot;
    private string _integrity = "لم يُقرأ خط أساس التدقيق";
    private string _ruleset = "سياسة محلية";
    private string _decisionRatio = "لا توجد قرارات مسجلة";
    private string _serviceStatus = "غير متصل";
    private string _dialScore = "0.00";
    private string _dialAction = "MONITOR";
    private string _dialContext = "لا توجد بيانات خدمة مسجلة";
    private string _replaySummary = "شغّل المحاكاة التاريخية دون تغيير السياسة.";
    private string _lastError = string.Empty;
    private double _alertThreshold = 0.40;
    private double _blockThreshold = 0.70;
    private string _ipInspectorScope = "TCP/IPv4 — IPv6 وUDP والتقاط الحزم خارج النطاق";
    private bool _dryRun = true;
    private ConnectionViewModel? _selectedEvent;
    private double _portWeight;
    private double _frequencyWeight;
    private double _ewmaWeight;
    private ReplayReport? _lastReplay;
    private (double Alert, double Block)? _lastReplayThresholds;

    public DashboardViewModel(ServicePipeClient pipe, UserAccount account)
    {
        _pipe = pipe;
        _account = account;
        RefreshCommand = new AsyncRelayCommand(RefreshAsync);
        RunReplayCommand = new AsyncRelayCommand(RunReplayAsync);
        ApplyPolicyCommand = new AsyncRelayCommand(
            ApplyPolicyAsync,
            () => _lastReplay is not null &&
                  _lastReplayThresholds == (AlertThreshold, BlockThreshold) &&
                  _account.HasPermission(UserPermissions.ManagePolicy));
    }

    public ObservableCollection<ConnectionViewModel> Events { get; } = new();
    public AsyncRelayCommand RefreshCommand { get; }
    public AsyncRelayCommand RunReplayCommand { get; }
    public AsyncRelayCommand ApplyPolicyCommand { get; }

    public string Integrity { get => _integrity; set => SetProperty(ref _integrity, value); }
    public string Ruleset { get => _ruleset; set => SetProperty(ref _ruleset, value); }
    public string DecisionRatio { get => _decisionRatio; set => SetProperty(ref _decisionRatio, value); }
    public string ServiceStatus { get => _serviceStatus; set => SetProperty(ref _serviceStatus, value); }
    public string DialScore { get => _dialScore; set => SetProperty(ref _dialScore, value); }
    public string DialAction { get => _dialAction; set => SetProperty(ref _dialAction, value); }
    public string DialContext { get => _dialContext; set => SetProperty(ref _dialContext, value); }
    public string ReplaySummary { get => _replaySummary; set => SetProperty(ref _replaySummary, value); }
    public string LastError { get => _lastError; set => SetProperty(ref _lastError, value); }
    public string IpInspectorScope { get => _ipInspectorScope; set => SetProperty(ref _ipInspectorScope, value); }
    public bool DryRun { get => _dryRun; set => SetProperty(ref _dryRun, value); }
    public double PortWeight { get => _portWeight; set => SetProperty(ref _portWeight, value); }
    public double FrequencyWeight { get => _frequencyWeight; set => SetProperty(ref _frequencyWeight, value); }
    public double EwmaWeight { get => _ewmaWeight; set => SetProperty(ref _ewmaWeight, value); }

    public ConnectionViewModel? SelectedEvent
    {
        get => _selectedEvent;
        set
        {
            if (SetSelectedEvent(value))
                RaisePropertyChanged();
        }
    }

    public double AlertThreshold
    {
        get => _alertThreshold;
        set
        {
            SetProperty(ref _alertThreshold, value);
            RaisePropertyChanged(nameof(PolicySummary));
            ApplyPolicyCommand?.RaiseCanExecuteChanged();
        }
    }

    public double BlockThreshold
    {
        get => _blockThreshold;
        set
        {
            SetProperty(ref _blockThreshold, value);
            RaisePropertyChanged(nameof(PolicySummary));
            ApplyPolicyCommand?.RaiseCanExecuteChanged();
        }
    }

    public string PolicySummary => $"Alert {_alertThreshold:0.00} | Block {_blockThreshold:0.00}";

    public async Task RefreshAsync()
    {
        if (!_account.HasPermission(UserPermissions.ViewDashboard))
        {
            LastError = "الحساب لا يملك صلاحية عرض لوحة القيادة.";
            return;
        }

        try
        {
            _snapshot = await Task.Run(() =>
                _pipe.Send<EmptyPayload, DashboardSnapshot>(
                    IpcOperation.GetDashboard,
                    new EmptyPayload()));

            Events.Clear();
            foreach (HistoricalEventRecord item in _snapshot.Events)
            {
                Events.Add(new ConnectionViewModel(
                    item.EventId,
                    item.TimestampUtc == default
                        ? "غير متاح"
                        : item.TimestampUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss"),
                    item.RemoteIp,
                    NormalizePrefix(item.RemoteIp),
                    "TCP/IPv4",
                    string.IsNullOrWhiteSpace(item.ProcessName) ? "غير متاح" : item.ProcessName,
                    Math.Clamp(item.RiskScore / 100.0, 0, 1),
                    item.RecordedAction,
                    item.RecordedAction.ToString(),
                    item.Label.ToString(),
                    item.Reason,
                    _snapshot.Status.AuditChainHealthy ? "INTACT" : "TAMPERED"));
            }

            var status = _snapshot.Status;
            Integrity = status.AuditChainHealthy
                ? "سلسلة HMAC سليمة"
                : "تم اكتشاف تلاعب في السلسلة";
            Ruleset = $"Alert {_snapshot.Status.AlertThreshold:0.00} | Block {_snapshot.Status.BlockThreshold:0.00}";
            AlertThreshold = status.AlertThreshold;
            BlockThreshold = status.BlockThreshold;
            DryRun = status.DryRun;
            DecisionRatio = Events.Count == 0
                ? "لا توجد قرارات مسجلة"
                : $"{Events.Count(item => item.Decision == DecisionAction.Alert)} Alert / " +
                  $"{Events.Count(item => item.Decision == DecisionAction.TempBlock)} Block";
            ServiceStatus = $"{(status.DryRun ? "DRY-RUN" : "ACTIVE")} | Session 0 / LocalSystem | TCP IPv4 / 2s";
            LastError = string.Empty;
            if (Events.Count > 0)
                SelectEvent(Events[0]);
        }
        catch (Exception)
        {
            LastError = _pipe.LastError;
            ServiceStatus = _pipe.ConnectionState switch
            {
                IpcConnectionState.TimedOut => "TIMEOUT | Named Pipe مهلة؛ لا إعادة إرسال تلقائية",
                IpcConnectionState.Rejected => "REJECTED | رُفض الطلب حسب هوية أو صلاحية الخدمة",
                IpcConnectionState.Unauthorized => "UNAUTHORIZED | فشل تحقق LocalSystem/Session 0",
                _ => "SERVICE UNAVAILABLE | Named Pipe غير متصل"
            };
            if (_snapshot is null)
            {
                DialScore = "0.00";
                DialAction = "OFFLINE";
                DialContext = "لا توجد لقطة خدمة موثقة";
            }
        }
    }

    public void SelectEvent(ConnectionViewModel eventRow)
    {
        DialScore = eventRow.Score.ToString("0.00");
        DialAction = eventRow.Decision.ToString().ToUpperInvariant();
        DialContext = $"{eventRow.SourceIp} | {eventRow.Prefix} | TCP {eventRow.Protocol}";
        double[] weights = GetWeightsForEvent(eventRow.EventId);
        PortWeight = WeightAt(weights, 0);
        FrequencyWeight = WeightAt(weights, 1);
        EwmaWeight = WeightAt(weights, 2);
    }

    private bool SetSelectedEvent(ConnectionViewModel? eventRow)
    {
        if (ReferenceEquals(_selectedEvent, eventRow))
            return false;
        _selectedEvent = eventRow;
        if (eventRow is not null)
            SelectEvent(eventRow);
        return true;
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
            ReplaySummary = "الحساب لا يملك صلاحية المحاكاة.";
            return;
        }

        try
        {
            ReplayReport report = await Task.Run(() =>
                _pipe.Send<ReplayPayload, ReplayReport>(
                    IpcOperation.RunReplay,
                    new ReplayPayload(AlertThreshold, BlockThreshold)));
            _lastReplay = report;
            _lastReplayThresholds = (AlertThreshold, BlockThreshold);
            ReplaySummary =
                $"محاكاة {report.TotalEvents} حدثاً: تغيّر {report.ChangedCount} قراراً؛ " +
                $"LegitEscalated={report.LegitEscalated}, AttackCaught={report.AttackCaught}.";
            ApplyPolicyCommand.RaiseCanExecuteChanged();
        }
        catch (Exception)
        {
            ReplaySummary = _pipe.LastError;
        }
    }

    private async Task ApplyPolicyAsync()
    {
        if (!_account.HasPermission(UserPermissions.ManagePolicy))
        {
            ReplaySummary = "الحساب لا يملك صلاحية اعتماد السياسة.";
            return;
        }
        if (_lastReplay is null ||
            _lastReplayThresholds != (AlertThreshold, BlockThreshold))
        {
            ReplaySummary = "تغيّرت العتبات بعد المحاكاة؛ أعد تشغيل Replay قبل الاعتماد.";
            return;
        }

        try
        {
            OperationResult result = await Task.Run(() =>
                _pipe.Send<ApplyPolicyPayload, OperationResult>(
                    IpcOperation.ApplyPolicy,
                    new ApplyPolicyPayload(AlertThreshold, BlockThreshold)));
            ReplaySummary = result.Succeeded
                ? "تم اعتماد السياسة في الخدمة وسجل التدقيق."
                : "رفضت الخدمة اعتماد السياسة.";
            _lastReplay = null;
            _lastReplayThresholds = null;
            ApplyPolicyCommand.RaiseCanExecuteChanged();
            await RefreshAsync();
        }
        catch (Exception)
        {
            ReplaySummary = _pipe.LastError;
        }
    }

    private static string NormalizePrefix(string remoteIp)
    {
        if (System.Net.IPAddress.TryParse(remoteIp, out var ip))
            return AegisIP.Core.Scoring.IpNormalizer.GetPrefix(ip);
        return "غير معروف";
    }
}
