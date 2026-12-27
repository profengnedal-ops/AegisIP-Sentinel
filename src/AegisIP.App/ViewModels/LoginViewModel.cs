using AegisIP.App.Services;
using AegisIP.Ipc;

namespace AegisIP.App.ViewModels;

public sealed class LoginViewModel : ObservableObject
{
    private readonly Func<ServicePipeClient> _pipeFactory;
    private readonly Func<AuthenticatedSession, Task> _onAuthenticated;
    private string _username = string.Empty;
    private string _password = string.Empty;
    private string _title = "تسجيل الدخول";
    private string _subtitle = "الدخول يتم عبر حسابات الخدمة وحرم صلاحياتها.";
    private string _error = string.Empty;
    private bool _firstAdminRequired;

    public LoginViewModel(
        Func<ServicePipeClient> pipeFactory,
        Func<AuthenticatedSession, Task> onAuthenticated)
    {
        _pipeFactory = pipeFactory;
        _onAuthenticated = onAuthenticated;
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

    public string Title
    {
        get => _title;
        set => SetProperty(ref _title, value);
    }

    public string Subtitle
    {
        get => _subtitle;
        set => SetProperty(ref _subtitle, value);
    }

    public string Error
    {
        get => _error;
        set => SetProperty(ref _error, value);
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
            _firstAdminRequired = !status.AdminInitialized;
            Title = _firstAdminRequired ? "إعداد المشرف الأول" : "تسجيل الدخول";
            Subtitle = _firstAdminRequired
                ? "أنشئ حساب المشرف الأول. يتطلب الإجراء جلسة Windows بصلاحيات مسؤول."
                : "الدخول يتم عبر حسابات الخدمة وحرم صلاحياتها.";
            Error = string.Empty;
        }
        catch (Exception ex)
        {
            var pipe = _pipeFactory();
            Error = ex is TimeoutException
                ? "مهلة الاتصال: لم تستجب خدمة AegisIP خلال المهلة. لا يُعاد الطلب تلقائياً."
                : pipe.LastError;
        }
    }

    private async Task SubmitAsync()
    {
        Error = string.Empty;
        if (string.IsNullOrWhiteSpace(Username) || Password.Length < 8)
        {
            Error = "أدخل اسم مستخدم صالحاً وكلمة مرور لا تقل عن 8 أحرف.";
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
        catch (Exception ex)
        {
            var pipe = _pipeFactory();
            Error = ex is TimeoutException
                ? "مهلة الطلب: لم تُصدر النتيجة خلال المهلة؛ تحقق من حالة المصادقة قبل إعادة المحاولة."
                : pipe.LastError;
        }
    }
}
