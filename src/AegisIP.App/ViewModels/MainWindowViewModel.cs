using System.IO;
using System.Windows;
using AegisIP.App.Services;
using AegisIP.Core.Localization;
using AegisIP.Ipc;
using Microsoft.Win32;

namespace AegisIP.App.ViewModels;

public sealed class MainWindowViewModel : ObservableObject
{
    private readonly ServicePipeClient _pipe = new();
    private readonly UserPreferencesStore _preferencesStore = new();
    private readonly LanguageService _language;
    private UserPreferences _preferences;
    private ObservableObject? _activeView;
    private string _sessionUser;
    private FlowDirection _interfaceFlowDirection;
    private string? _preferenceError;

    public MainWindowViewModel()
    {
        _preferences = _preferencesStore.Load();
        _language = new LanguageService(ParseLanguage(_preferences.LanguageCode));
        _interfaceFlowDirection = _language.CurrentLanguage == UiLanguage.Arabic
            ? FlowDirection.RightToLeft
            : FlowDirection.LeftToRight;
        _sessionUser = _language.Translate("UserNotLoggedIn");
        _language.LanguageChanged += OnLanguageChanged;

        Login = CreateLoginViewModel();
        ActiveView = Login;
        LogoutCommand = new RelayCommand(LogOut);
        ToggleLanguageCommand = new RelayCommand(ToggleLanguage);
        SystemEvents.SessionSwitch += OnSessionSwitch;
    }

    private LoginViewModel _login = null!;

    public LanguageService Language => _language;
    public string WindowTitle => _language.Translate("WindowTitle");
    public string PreferenceNotice => _preferenceError is null
        ? string.Empty
        : $"{_language.Translate("SettingsSaveFailure")} {_preferenceError}";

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
    public RelayCommand ToggleLanguageCommand { get; }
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

    public string LanguageButtonLabel => _language.ToggleTargetLabel;

    public FlowDirection InterfaceFlowDirection
    {
        get => _interfaceFlowDirection;
        private set
        {
            FlowDirection previous = _interfaceFlowDirection;
            SetProperty(ref _interfaceFlowDirection, value);
            if (previous != value)
                RaisePropertyChanged(nameof(LanguageButtonLabel));
        }
    }

    private void ToggleLanguage()
    {
        _language.Toggle();
        InterfaceFlowDirection = _language.CurrentLanguage == UiLanguage.Arabic
            ? FlowDirection.RightToLeft
            : FlowDirection.LeftToRight;
        _preferences = _preferences with { LanguageCode = _language.Code };
        try
        {
            _preferencesStore.Save(_preferences);
            _preferenceError = null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            _preferenceError = ex.Message;
        }

        RaisePropertyChanged(nameof(PreferenceNotice));
    }

    private async Task OnAuthenticatedAsync(AuthenticatedSession session)
    {
        SessionUser = _language.Format(
            "ServiceSessionUser",
            session.Account.Username,
            session.Account.Role);
        Dashboard?.Dispose();
        Dashboard = new DashboardViewModel(
            _pipe,
            session.Account,
            _language,
            _preferences.GlobalThreatMapUrl);
        ActiveView = Dashboard;
        if (session.Account.HasPermission(AegisIP.Core.Models.UserPermissions.ViewDashboard))
            await Dashboard.RefreshAsync();
        RaisePropertyChanged(nameof(Dashboard));
    }

    private void LogOut()
    {
        _pipe.ResetAfterSessionSwitch();
        Dashboard?.Dispose();
        Dashboard = null;
        SessionUser = _language.Translate("UserNotLoggedIn");
        Login.Dispose();
        Login = CreateLoginViewModel();
        RaisePropertyChanged(nameof(Dashboard));
        ActiveView = Login;
    }

    private void OnSessionSwitch(object sender, SessionSwitchEventArgs e)
    {
        Application? application = Application.Current;
        if (application is not null && !application.Dispatcher.HasShutdownStarted)
        {
            application.Dispatcher.BeginInvoke(() =>
            {
                LogOut();
            });
        }
    }

    public void Dispose()
    {
        SystemEvents.SessionSwitch -= OnSessionSwitch;
        _language.LanguageChanged -= OnLanguageChanged;
        Login.Dispose();
        Dashboard?.Dispose();
        _pipe.Dispose();
    }

    private LoginViewModel CreateLoginViewModel() =>
        new(() => _pipe, OnAuthenticatedAsync, _language);

    private void OnLanguageChanged(object? sender, EventArgs e)
    {
        RaisePropertyChanged(nameof(WindowTitle));
        RaisePropertyChanged(nameof(LanguageButtonLabel));
        RaisePropertyChanged(nameof(SessionUser));
        RaisePropertyChanged(nameof(PreferenceNotice));
        SessionUser = Dashboard is null
            ? _language.Translate("UserNotLoggedIn")
            : _language.Format(
                "ServiceSessionUser",
                Dashboard.Account.Username,
                Dashboard.Account.Role);
    }

    private static UiLanguage ParseLanguage(string code) =>
        code switch
        {
            "AR" => UiLanguage.Arabic,
            "EN" => UiLanguage.English,
            _ => throw new InvalidDataException("The user preferences contain an unsupported language code.")
        };
}
