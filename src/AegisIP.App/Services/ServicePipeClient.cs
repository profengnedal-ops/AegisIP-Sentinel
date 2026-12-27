using System.IO;
using AegisIP.Ipc;

namespace AegisIP.App.Services;

/// <summary>
/// WPF-only IPC boundary. It never opens the service SQLite database or data directory.
/// [Draft / Needs Local Verification] Live Session 0 behavior is pending isolated VM testing.
/// </summary>
public sealed class ServicePipeClient : IDisposable
{
    private SentinelPipeClient? _client;

    public bool IsConnected => _client?.IsConnected == true;
    public IpcConnectionState ConnectionState { get; private set; } = IpcConnectionState.Disconnected;
    public string LastError { get; private set; } = "لم تبدأ قناة Named Pipe.";

    public TResponse Send<TRequest, TResponse>(IpcOperation operation, TRequest payload)
    {
        try
        {
            var client = GetClientForUnregisteredSession();
            var response = client.Send<TRequest, TResponse>(operation, payload);
            ConnectionState = IpcConnectionState.Connected;
            LastError = string.Empty;
            return response;
        }
        catch (Exception ex)
        {
            UpdateFailure(ex);
            throw;
        }
    }

    public void Send<TRequest>(IpcOperation operation, TRequest payload)
    {
        try
        {
            var client = GetClientForUnregisteredSession();
            client.Send(operation, payload);
            ConnectionState = IpcConnectionState.Connected;
            LastError = string.Empty;
        }
        catch (Exception ex)
        {
            UpdateFailure(ex);
            throw;
        }
    }

    public void MarkAuthenticated()
    {
        if (_client?.IsConnected != true)
            throw new IOException("Cannot retain authentication because the authenticated pipe session is no longer connected.");

        ConnectionState = IpcConnectionState.Connected;
        LastError = string.Empty;
    }

    public void Reconnect(int timeoutMilliseconds = 30000)
    {
        _client?.Dispose();
        _client = new SentinelPipeClient(requestTimeoutMilliseconds: timeoutMilliseconds);
        ConnectionState = IpcConnectionState.Connected;
        LastError = string.Empty;
    }

    public void ResetAfterSessionSwitch()
    {
        _client?.Dispose();
        _client = null;
        ConnectionState = IpcConnectionState.Disconnected;
        LastError = "تمت إعادة قفل الجلسة؛ يلزم مصادقة Windows جديدة.";
    }

    private SentinelPipeClient GetClientForUnregisteredSession()
    {
        _client ??= new SentinelPipeClient(requestTimeoutMilliseconds: 30000);
        if (!_client.IsConnected)
        {
            _client.Dispose();
            _client = new SentinelPipeClient(requestTimeoutMilliseconds: 30000);
        }
        return _client;
    }

    public void Dispose()
    {
        _client?.Dispose();
        _client = null;
        ConnectionState = IpcConnectionState.Disconnected;
    }

    private void UpdateFailure(Exception exception)
    {
        if (exception is TimeoutException)
        {
            ConnectionState = IpcConnectionState.TimedOut;
            LastError = "مهلة Named Pipe: لم تستجب الخدمة خلال المهلة. لا يُعاد تنفيذ الأمر المتغير للحالة تلقائياً.";
        }
        else if (exception is PipeRequestException)
        {
            ConnectionState = IpcConnectionState.Rejected;
            LastError = $"رفضت الخدمة الطلب: {exception.Message}";
        }
        else if (exception is UnauthorizedAccessException)
        {
            ConnectionState = IpcConnectionState.Unauthorized;
            LastError = $"هوية/صلاحية غير معتمدة: {exception.Message}";
        }
        else
        {
            ConnectionState = IpcConnectionState.ServiceUnavailable;
            LastError = $"خدمة AegisIP غير متاحة: {exception.Message}";
        }

        _client?.Dispose();
        _client = null;
    }
}

public enum IpcConnectionState
{
    Disconnected,
    Connected,
    TimedOut,
    Rejected,
    Unauthorized,
    ServiceUnavailable
}
