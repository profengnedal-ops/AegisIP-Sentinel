using System.IO;
using System.Net;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Shapes;
using AegisIP.Core.Models;
using AegisIP.Core.Scoring;
using AegisIP.Ipc;

namespace AegisIP.App;

public sealed record ConnectionRow(
    long EventId,
    string RemoteIp,
    string Prefix,
    int RemotePort,
    string ProcessLabel,
    bool IsCgnat,
    double Probability,
    DecisionAction Action,
    string Reason,
    double PortWeight,
    double FreqWeight,
    double EwmaWeight);

public partial class MainWindow : Window
{
    private SentinelPipeClient? _client;
    private UserAccount? _currentAccount;
    private ReplayReport? _lastReplay;
    private (double Alert, double Block)? _lastReplayThresholds;
    private double _alertThreshold = 0.40;
    private double _blockThreshold = 0.70;
    private bool _updatingControls;
    private string? _legacyArchivePath;
    private string? _legacyArchiveError;

    public MainWindow()
    {
        InitializeComponent();
        try
        {
            _legacyArchivePath = LegacyStoreArchiver.ArchiveCurrentProfile();
        }
        catch (Exception ex)
        {
            _legacyArchiveError = ex.Message;
        }
        ConfigureAuthScreen();
    }

    private SentinelPipeClient GetClient()
    {
        if (_client?.IsConnected == true) return _client;
        _client?.Dispose();
        _client = new SentinelPipeClient();
        return _client;
    }

    private void ConfigureAuthScreen()
    {
        if (_legacyArchiveError is not null)
        {
            TxtAuthError.Text = $"تعذرت أرشفة قاعدة البيانات المحلية القديمة: {_legacyArchiveError}";
            return;
        }

        try
        {
            bool initialized = GetClient()
                .Send<EmptyPayload, SetupStatus>(IpcOperation.GetSetupStatus, new EmptyPayload())
                .AdminInitialized;
            if (!initialized)
            {
                TxtAuthTitle.Text = "🆕 إعداد التشغيل الأول";
                TxtAuthSubtitle.Text = "أنشئ حساب المشرف الأول. يتطلب الإعداد جلسة Windows بصلاحيات مسؤول.";
                BtnAuth.Content = "إنشاء حساب المشرف والدخول";
            }
            else
            {
                TxtAuthTitle.Text = "🔐 تسجيل الدخول";
                TxtAuthSubtitle.Text = "سجّل الدخول بحساب المشرف أو حساب مستخدم مُنح الصلاحيات.";
                BtnAuth.Content = "تسجيل الدخول";
            }
        }
        catch (Exception ex)
        {
            TxtAuthError.Text = $"خدمة AegisIP غير متاحة أو تعذر التحقق من هويتها: {ex.Message}";
        }

        if (_legacyArchivePath is not null)
            TxtAuthSubtitle.Text += " تم حفظ نسخة من سجل هذا الملف الشخصي القديم في مجلد archive؛ سيبدأ سجل الخدمة مركزياً وجديداً.";
    }

    private void BtnAuth_Click(object sender, RoutedEventArgs e)
    {
        if (_legacyArchiveError is not null)
        {
            TxtAuthError.Text = $"لا يمكن المتابعة قبل أرشفة قاعدة البيانات القديمة: {_legacyArchiveError}";
            return;
        }

        string username = TxtUser.Text.Trim();
        string password = TxtPass.Password;
        TxtAuthError.Text = string.Empty;

        try
        {
            var client = GetClient();
            bool adminInitialized = client
                .Send<EmptyPayload, SetupStatus>(IpcOperation.GetSetupStatus, new EmptyPayload())
                .AdminInitialized;
            AuthenticatedSession session = adminInitialized
                ? client.Send<CredentialsPayload, AuthenticatedSession>(
                    IpcOperation.Authenticate, new CredentialsPayload(username, password))
                : client.Send<CredentialsPayload, AuthenticatedSession>(
                    IpcOperation.CreateFirstAdmin, new CredentialsPayload(username, password));

            _currentAccount = session.Account;
            TxtPass.Clear();
            TxtSessionUser.Text = $"{session.Account.Username} ({session.Account.Role})";
            AuthGatePanel.Visibility = Visibility.Collapsed;
            BtnLogout.Visibility = Visibility.Visible;

            if (session.Account.HasPermission(UserPermissions.ViewDashboard))
                RefreshLiveConnections();
            else
                ApplyAuthorization(null);
        }
        catch (Exception ex)
        {
            TxtAuthError.Text = ex.Message;
            if (ex is IOException or UnauthorizedAccessException)
            {
                _client?.Dispose();
                _client = null;
            }
        }
    }

    private bool HasPermission(UserPermissions permission) =>
        _currentAccount?.HasPermission(permission) == true;

    private bool RequirePermission(UserPermissions permission)
    {
        if (HasPermission(permission)) return true;
        TxtEnforcementStatus.Text = $"رفض الإجراء: الحساب لا يملك صلاحية {permission}.";
        return false;
    }

    private void ApplyAuthorization(DashboardSnapshot? snapshot)
    {
        if (_currentAccount is null) return;

        bool canView = _currentAccount.HasPermission(UserPermissions.ViewDashboard);
        DashboardPanel.Visibility = canView ? Visibility.Visible : Visibility.Collapsed;
        AccessDeniedPanel.Visibility = canView ? Visibility.Collapsed : Visibility.Visible;
        BtnManageUsers.Visibility = _currentAccount.Role == UserRole.Admin
            ? Visibility.Visible
            : Visibility.Collapsed;
        ChkDryRun.IsEnabled = _currentAccount.HasPermission(UserPermissions.ManageFirewall);
        BtnLabelLegit.IsEnabled = _currentAccount.HasPermission(UserPermissions.ManageEvents);
        BtnLabelAttack.IsEnabled = _currentAccount.HasPermission(UserPermissions.ManageEvents);
        BtnRollback.IsEnabled = _currentAccount.HasPermission(UserPermissions.ManageFirewall);
        BtnRunReplay.IsEnabled = canView;
        BtnRefresh.IsEnabled = canView;
        BtnApplyPolicy.IsEnabled =
            _lastReplay is not null && _currentAccount.HasPermission(UserPermissions.ManagePolicy);

        if (snapshot is not null)
        {
            _alertThreshold = snapshot.Status.AlertThreshold;
            _blockThreshold = snapshot.Status.BlockThreshold;
            _updatingControls = true;
            ChkDryRun.IsChecked = snapshot.Status.DryRun;
            _updatingControls = false;
            UpdateTelemetryBar(snapshot);
        }
    }

    private void UpdateTelemetryBar(DashboardSnapshot snapshot)
    {
        var status = snapshot.Status;
        TxtIntegrity.Text = status.AuditChainHealthy
            ? "SECURE (DPAPI LocalMachine + HMAC)"
            : "ALERT: CHAIN TAMPERED";
        TxtIntegrity.Foreground = status.AuditChainHealthy ? Brushes.LightGreen : Brushes.IndianRed;
        TxtPolicyKpi.Text = $"Alert {_alertThreshold:0.00} | Block {_blockThreshold:0.00}";
        TxtModeKpi.Text = status.DryRun ? "DRY-RUN (Shadow Mode)" : "ACTIVE (Service)";

        var events = snapshot.Events;
        int total = events.Count;
        int alerts = events.Count(item => item.RecordedAction == DecisionAction.Alert);
        int blocks = events.Count(item => item.RecordedAction == DecisionAction.TempBlock);
        TxtDecisionRatio.Text = total == 0
            ? "NO RECORDED ALERTS"
            : $"ALT {alerts * 100.0 / total:0.0}% | BLK {blocks * 100.0 / total:0.0}%";
        TxtTotalEvents.Text = $"{total} Service Events";
        TxtTrackedCount.Text = $"{snapshot.ActiveRemoteSockets} Active Remote Sockets";
        TxtAuditBox.Text = status.AuditChainHealthy
            ? $"Service Chain: INTACT\nEvents: {total}\nDPAPI machine-protected HMAC key"
            : "Chain Integrity: TAMPER DETECTED!";
    }

    private void ChkDryRun_Changed(object sender, RoutedEventArgs e)
    {
        if (_updatingControls || _currentAccount is null) return;
        if (!RequirePermission(UserPermissions.ManageFirewall))
        {
            ChkDryRun.IsChecked = true;
            return;
        }

        RunServiceAction(() =>
        {
            GetClient().Send(
                IpcOperation.SetDryRunMode,
                new DryRunPayload(ChkDryRun.IsChecked == true));
            RefreshLiveConnections();
        });
    }

    private void BtnRefresh_Click(object sender, RoutedEventArgs e) =>
        RunServiceAction(RefreshLiveConnections);

    private void NavDashboard_Click(object sender, RoutedEventArgs e) =>
        RunServiceAction(RefreshLiveConnections);

    private void NavSockets_Click(object sender, RoutedEventArgs e) =>
        RunServiceAction(RefreshLiveConnections);

    private void NavReplay_Click(object sender, RoutedEventArgs e) =>
        RunServiceAction(() => BtnRunReplay_Click(sender, e));

    private void NavAudit_Click(object sender, RoutedEventArgs e) =>
        RunServiceAction(RefreshLiveConnections);

    private void BtnManageUsers_Click(object sender, RoutedEventArgs e)
    {
        if (_currentAccount?.Role != UserRole.Admin)
        {
            TxtEnforcementStatus.Text = "إدارة الحسابات متاحة للمشرف فقط.";
            return;
        }

        RunServiceAction(() =>
        {
            var window = new UserManagementWindow(GetClient()) { Owner = this };
            window.ShowDialog();
            RefreshLiveConnections();
        });
    }

    private void BtnLogout_Click(object sender, RoutedEventArgs e)
    {
        _client?.Dispose();
        _client = null;
        _currentAccount = null;
        _lastReplay = null;
        _lastReplayThresholds = null;
        BtnApplyPolicy.IsEnabled = false;
        BtnManageUsers.Visibility = Visibility.Collapsed;
        BtnLogout.Visibility = Visibility.Collapsed;
        TxtSessionUser.Text = string.Empty;
        DashboardPanel.Visibility = Visibility.Collapsed;
        AccessDeniedPanel.Visibility = Visibility.Collapsed;
        AuthGatePanel.Visibility = Visibility.Visible;
        TxtPass.Clear();
        ConfigureAuthScreen();
    }

    private void RefreshLiveConnections()
    {
        if (!RequirePermission(UserPermissions.ViewDashboard)) return;

        DashboardSnapshot snapshot = GetClient()
            .Send<EmptyPayload, DashboardSnapshot>(IpcOperation.GetDashboard, new EmptyPayload());
        var rows = snapshot.Events.Select(ToConnectionRow).ToList();
        GridConnections.ItemsSource = rows;
        DrawTopology(rows);
        if (rows.Count > 0)
        {
            UpdateDialAndBars(rows[0]);
        }
        else
        {
            TxtDialScore.Text = "0.00";
            TxtDialAction.Text = "MONITOR";
            TxtDialContext.Text = "No service events recorded";
            TxtAggSummary.Text = "No recorded alerts";
        }

        ApplyAuthorization(snapshot);
    }

    private static ConnectionRow ToConnectionRow(HistoricalEventRecord item)
    {
        string prefix = IPAddress.TryParse(item.RemoteIp, out var ip)
            ? IpNormalizer.GetPrefix(ip)
            : "Invalid IP";
        double[] weights = item.SignalWeights;
        return new ConnectionRow(
            item.EventId,
            item.RemoteIp,
            prefix,
            item.RemotePort,
            item.ProcessName,
            IPAddress.TryParse(item.RemoteIp, out var parsedIp) && IpNormalizer.IsCgnat(parsedIp),
            Math.Clamp(item.RiskScore / 100.0, 0.0, 1.0),
            item.RecordedAction,
            item.Reason,
            WeightAt(weights, 0),
            WeightAt(weights, 1),
            WeightAt(weights, 2));
    }

    private static double WeightAt(double[] weights, int index) =>
        index < weights.Length ? Math.Clamp(weights[index], 0.0, 1.0) : 0.0;

    private void GridConnections_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (GridConnections.SelectedItem is ConnectionRow row)
            UpdateDialAndBars(row);
    }

    private void UpdateDialAndBars(ConnectionRow row)
    {
        TxtDialScore.Text = $"{row.Probability:0.00}";
        TxtDialAction.Text = row.Action.ToString().ToUpperInvariant();
        var color = row.Action == DecisionAction.TempBlock ? Brushes.IndianRed
                  : row.Action == DecisionAction.Alert ? Brushes.Orange
                  : Brushes.LightGreen;
        TxtDialAction.Foreground = color;
        DialRing.Stroke = color;
        TxtDialContext.Text = $"{row.RemoteIp} | {row.Prefix} | Port {row.RemotePort}";

        TxtSig1Label.Text = $"PortSensitivity: {row.PortWeight:0.00}";
        BarSig1.Value = row.PortWeight;
        TxtSig2Label.Text = $"ConnectionFrequency: {row.FreqWeight:0.00}";
        BarSig2.Value = row.FreqWeight;
        TxtSig3Label.Text = $"EwmaAnomaly: {row.EwmaWeight:0.00}";
        BarSig3.Value = row.EwmaWeight;
        TxtAggSummary.Text = $"Risk: {row.Probability:0.00} — [{row.Action}]";
        TxtAggSummary.Foreground = color;
    }

    private void DrawTopology(IReadOnlyList<ConnectionRow> rows)
    {
        TopologyCanvas.Children.Clear();
        double width = TopologyCanvas.ActualWidth > 40 ? TopologyCanvas.ActualWidth : 340;
        double height = TopologyCanvas.ActualHeight > 40 ? TopologyCanvas.ActualHeight : 170;
        double centerX = width / 2.0;
        double centerY = height / 2.0;

        var sample = rows.DistinctBy(row => row.RemoteIp).Take(7).ToList();
        for (int i = 0; i < sample.Count; i++)
        {
            double angle = (2 * Math.PI * i) / Math.Max(1, sample.Count);
            double x = centerX + Math.Cos(angle) * (width * 0.34);
            double y = centerY + Math.Sin(angle) * (height * 0.34);
            var row = sample[i];
            var stroke = row.Action == DecisionAction.TempBlock ? Brushes.IndianRed
                       : row.Action == DecisionAction.Alert ? Brushes.Orange
                       : Brushes.DeepSkyBlue;

            TopologyCanvas.Children.Add(new Line
            {
                X1 = centerX,
                Y1 = centerY,
                X2 = x,
                Y2 = y,
                Stroke = stroke,
                StrokeThickness = 1.6,
                Opacity = 0.75
            });
            var node = new Ellipse { Width = 14, Height = 14, Fill = stroke };
            Canvas.SetLeft(node, x - 7);
            Canvas.SetTop(node, y - 7);
            TopologyCanvas.Children.Add(node);

            var label = new TextBlock { Text = row.RemoteIp, FontSize = 9, Foreground = Brushes.LightGray };
            Canvas.SetLeft(label, x - 26);
            Canvas.SetTop(label, y + 8);
            TopologyCanvas.Children.Add(label);
        }

        var host = new Ellipse
        {
            Width = 24,
            Height = 24,
            Fill = Brushes.DodgerBlue,
            Stroke = Brushes.White,
            StrokeThickness = 2
        };
        Canvas.SetLeft(host, centerX - 12);
        Canvas.SetTop(host, centerY - 12);
        TopologyCanvas.Children.Add(host);
    }

    private void BtnLabelLegit_Click(object sender, RoutedEventArgs e) =>
        LabelSelected(EventLabel.Legit);

    private void BtnLabelAttack_Click(object sender, RoutedEventArgs e) =>
        LabelSelected(EventLabel.Attack);

    private void LabelSelected(EventLabel label)
    {
        if (!RequirePermission(UserPermissions.ManageEvents)) return;
        if (GridConnections.SelectedItem is not ConnectionRow row) return;

        RunServiceAction(() =>
        {
            GetClient().Send(IpcOperation.LabelEvent, new LabelEventPayload(row.EventId, label));
            TxtEnforcementStatus.Text = $"تم تصنيف الحدث #{row.EventId} ({row.RemoteIp}) كـ {label}.";
            RefreshLiveConnections();
        });
    }

    private void BtnRollback_Click(object sender, RoutedEventArgs e)
    {
        if (!RequirePermission(UserPermissions.ManageFirewall)) return;
        if (GridConnections.SelectedItem is not ConnectionRow row) return;

        RunServiceAction(() =>
        {
            var result = GetClient().Send<RollbackBlockPayload, OperationResult>(
                IpcOperation.RollbackBlock, new RollbackBlockPayload(row.RemoteIp));
            TxtEnforcementStatus.Text = result.Succeeded
                ? $"تم التراجع عن قاعدة الجدار الخاصة بـ {row.RemoteIp}."
                : "لم تُزل قاعدة حقيقية؛ تأكد من وضع Dry-Run وحالة الخدمة.";
            RefreshLiveConnections();
        });
    }

    private void BtnRunReplay_Click(object sender, RoutedEventArgs e)
    {
        if (!RequirePermission(UserPermissions.ViewDashboard)) return;
        if (!double.TryParse(TxtAlertThresh.Text, out double alert) ||
            !double.TryParse(TxtBlockThresh.Text, out double block) ||
            alert <= 0 || alert >= block || block > 1)
        {
            TxtReplaySummary.Text = "عتبات غير صالحة: يجب أن يكون 0 < Alert < Block <= 1";
            return;
        }

        RunServiceAction(() =>
        {
            _lastReplay = GetClient().Send<ReplayPayload, ReplayReport>(
                IpcOperation.RunReplay, new ReplayPayload(alert, block));
            _lastReplayThresholds = (alert, block);
            BtnApplyPolicy.IsEnabled = HasPermission(UserPermissions.ManagePolicy);
            TxtReplaySummary.Text =
                $"Replay ({_lastReplay.TotalEvents} أحداث): تغيّر {_lastReplay.ChangedCount} | " +
                $"LegitEscalated: {_lastReplay.LegitEscalated} | AttackCaught: {_lastReplay.AttackCaught} | " +
                $"Refs: [{string.Join(", ", _lastReplay.EvidenceRefs.Take(10))}]";
        });
    }

    private void BtnApplyPolicy_Click(object sender, RoutedEventArgs e)
    {
        if (!RequirePermission(UserPermissions.ManagePolicy)) return;
        if (_lastReplay is null) return;
        if (!double.TryParse(TxtAlertThresh.Text, out double alert) ||
            !double.TryParse(TxtBlockThresh.Text, out double block) ||
            _lastReplayThresholds != (alert, block))
        {
            TxtReplaySummary.Text = "تغيّرت العتبات بعد المحاكاة؛ أعد تشغيل Replay قبل الاعتماد.";
            BtnApplyPolicy.IsEnabled = false;
            return;
        }

        RunServiceAction(() =>
        {
            GetClient().Send(IpcOperation.ApplyPolicy, new ApplyPolicyPayload(alert, block));
            TxtEnforcementStatus.Text = "تم حفظ السياسة في الخدمة وسجل التدقيق.";
            BtnApplyPolicy.IsEnabled = false;
            RefreshLiveConnections();
        });
    }

    private void RunServiceAction(Action action)
    {
        try
        {
            action();
        }
        catch (PipeRequestException ex)
        {
            TxtEnforcementStatus.Text = ex.Message;
        }
        catch (Exception ex)
        {
            TxtEnforcementStatus.Text = $"تعذر تنفيذ طلب الخدمة: {ex.Message}";
            if (ex is IOException or UnauthorizedAccessException)
            {
                _client?.Dispose();
                _client = null;
            }
        }
    }

    protected override void OnClosed(EventArgs e)
    {
        _client?.Dispose();
        base.OnClosed(e);
    }
}
