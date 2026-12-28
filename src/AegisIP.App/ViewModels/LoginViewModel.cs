using System.ComponentModel;
using System.IO;
using System.Text.Json;
using AegisIP.App.Services;
using AegisIP.Ipc;

namespace AegisIP.App.ViewModels;

public sealed class LoginViewModel : ObservableObject
{
    private readonly Func<ServicePipeClient> _pipeFactory;
    private readonly Func<AuthenticatedSession, Task> _onAuthenticated;
    private readonly LanguageService _language;
    private string _username = "Admin";
    private string _password = string.Empty;
    private string? _errorKey;
    private bool _firstAdminRequired;

    public LoginViewModel(
        Func<ServicePipeClient> pipeFactory,
        Func<AuthenticatedSession, Task> onAuthenticated,
        LanguageService language)
    {
        _pipeFactory = pipeFactory;
        _onAuthenticated = onAuthenticated;
        _language = language;
        _language.LanguageChanged += OnLanguageChanged;
        SubmitCommand = new AsyncRelayCommand(SubmitAsync);
        RefreshSetupStatusAsync();
    }

    public string Username
    {
        get => _username;
        set => SetProperty(ref _username, value);
    }

    public string Password
    {
        get => _password;
        set => SetProperty(ref _password, value);
    }

    public bool IsFirstAdminSetup
    {
        get => _firstAdminRequired;
        private set
        {
            if (SetProperty(ref _firstAdminRequired, value))
            {
                RaisePropertyChanged(nameof(Title));
                RaisePropertyChanged(nameof(Subtitle));
                RaisePropertyChanged(nameof(SubmitButtonText));
            }
        }
    }

    public string Title => _language.Translate(IsFirstAdminSetup ? "BootstrapTitle" : "LoginTitle");
    public string Subtitle => _language.Translate(IsFirstAdminSetup ? "BootstrapSubtitle" : "LoginSubtitle");
    public string SubmitButtonText => _language.Translate(IsFirstAdminSetup ? "BootstrapButton" : "LoginButton");
    public string PasswordRotationHint => _language.Translate("PasswordRotationHint");
    public string Error
    {
        get
        {
            if (_errorKey is null)
                return string.Empty;

            string message = _errorKey == "IpcFailure"
                ? _pipeFactory().GetLocalizedError(_language)
                : _language.Translate(_errorKey);
            return message;
        }
    }

    public AsyncRelayCommand SubmitCommand { get; }

    private async void RefreshSetupStatusAsync()
    {
        try
        {
            SetupStatus status = await Task.Run(() =>
                _pipeFactory().Send<EmptyPayload, SetupStatus>(
                    IpcOperation.GetSetupStatus,
                    new EmptyPayload()));
            IsFirstAdminSetup = !status.AdminInitialized;
            if (IsFirstAdminSetup)
                Username = "Admin";
            ClearError();
        }
        catch (Exception ex) when (IsIpcFailure(ex))
        {
            SetError("IpcFailure");
        }
    }

    private async Task SubmitAsync()
    {
        ClearError();
        if (string.IsNullOrWhiteSpace(Username) || Password.Length < 8)
        {
            SetError("LoginValidation");
            Password = string.Empty;
            return;
        }

        try
        {
            AuthenticatedSession session = await Task.Run(() =>
            {
                var pipe = _pipeFactory();
                bool initialized = pipe
                    .Send<EmptyPayload, SetupStatus>(IpcOperation.GetSetupStatus, new EmptyPayload())
                    .AdminInitialized;
                var credentials = new CredentialsPayload(Username, Password);
                AuthenticatedSession result = initialized
                    ? pipe.Send<CredentialsPayload, AuthenticatedSession>(IpcOperation.Authenticate, credentials)
                    : pipe.Send<CredentialsPayload, AuthenticatedSession>(IpcOperation.CreateFirstAdmin, credentials);
                pipe.MarkAuthenticated();
                return result;
            });

            Password = string.Empty;
            await _onAuthenticated(session);
        }
        catch (Exception ex) when (IsIpcFailure(ex))
        {
            SetError("IpcFailure");
        }
        finally
        {
            Password = string.Empty;
        }
    }

    private void SetError(string key)
    {
        _errorKey = key;
        RaisePropertyChanged(nameof(Error));
    }

    private void ClearError()
    {
        _errorKey = null;
        RaisePropertyChanged(nameof(Error));
    }

    private void OnLanguageChanged(object? sender, EventArgs e)
    {
        RaisePropertyChanged(nameof(Title));
        RaisePropertyChanged(nameof(Subtitle));
        RaisePropertyChanged(nameof(SubmitButtonText));
        RaisePropertyChanged(nameof(PasswordRotationHint));
        RaisePropertyChanged(nameof(Error));
    }

    private static bool IsIpcFailure(Exception exception) =>
        exception is IOException or TimeoutException or UnauthorizedAccessException or
            InvalidOperationException or ArgumentException or ObjectDisposedException or
            JsonException or PipeRequestException or Win32Exception;

    public void Dispose() => _language.LanguageChanged -= OnLanguageChanged;
}
