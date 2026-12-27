using System.Windows;
using AegisIP.App.Services;
using AegisIP.Ipc;
using Microsoft.Win32;

namespace AegisIP.App.ViewModels;

public sealed class MainWindowViewModel : ObservableObject
{
    private readonly ServicePipeClient _pipe = new();
    private ObservableObject? _activeView;
    private string _sessionUser = "غير مسجل";
    private FlowDirection _interfaceFlowDirection = FlowDirection.RightToLeft;

    public MainWindowViewModel()
    {
        Login = new LoginViewModel(() => _pipe, OnAuthenticatedAsync);
        ActiveView = Login;
        LogoutCommand = new RelayCommand(LogOut);
        ToggleLanguageCommand = new RelayCommand(ToggleLanguage);
        SystemEvents.SessionSwitch += OnSessionSwitch;
    }

    private LoginViewModel _login = null!;

    public LoginViewModel Login
    {
        get => _login;
        private set
        {
            _login = value;
            RaisePropertyChanged();
        }
    }

    public RelayCommand LogoutCommand { get; }
    public DashboardViewModel? Dashboard { get; private set; }

    public ObservableObject? ActiveView
    {
        get => _activeView;
        private set => SetProperty(ref _activeView, value);
    }

    public string SessionUser
    {
        get => _sessionUser;
        private set => SetProperty(ref _sessionUser, value);
    }

    public FlowDirection InterfaceFlowDirection
    {
        get => _interfaceFlowDirection;
        private set
        {
            FlowDirection previous = _interfaceFlowDirection;
            SetProperty(ref _interfaceFlowDirection, value);
            if (previous != value)
                RaisePropertyChanged(nameof(LanguageLabel));
        }
    }

    public string LanguageLabel =>
        InterfaceFlowDirection == FlowDirection.RightToLeft ? "English / LTR" : "العربية / RTL";

    public RelayCommand ToggleLanguageCommand { get; }

    private void ToggleLanguage() =>
        InterfaceFlowDirection = InterfaceFlowDirection == FlowDirection.RightToLeft
            ? FlowDirection.LeftToRight
            : FlowDirection.RightToLeft;

    private async Task OnAuthenticatedAsync(AuthenticatedSession session)
    {
        SessionUser = $"{session.Account.Username} ({session.Account.Role})";
        Dashboard = new DashboardViewModel(_pipe, session.Account);
        ActiveView = Dashboard;
        if (session.Account.HasPermission(AegisIP.Core.Models.UserPermissions.ViewDashboard))
            await Dashboard.RefreshAsync();
        RaisePropertyChanged(nameof(Dashboard));
    }

    private void LogOut()
    {
        _pipe.ResetAfterSessionSwitch();
        Dashboard = null;
        SessionUser = "غير مسجل";
        Login = new LoginViewModel(() => _pipe, OnAuthenticatedAsync);
        RaisePropertyChanged(nameof(Dashboard));
        ActiveView = Login;
    }

    private void OnSessionSwitch(object sender, SessionSwitchEventArgs e)
    {
        if (!Application.Current.Dispatcher.HasShutdownStarted)
        {
            Application.Current.Dispatcher.BeginInvoke(() =>
            {
                LogOut();
            });
        }
    }

    public void Dispose()
    {
        SystemEvents.SessionSwitch -= OnSessionSwitch;
        _pipe.Dispose();
    }
}
