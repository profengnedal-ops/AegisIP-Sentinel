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
    public string LastErrorKey { get; private set; } = "IpcNotStarted";

    public string GetLocalizedError(LanguageService language)
    {
        ArgumentNullException.ThrowIfNull(language);
        return language.Translate(LastErrorKey);
    }

    public TResponse Send<TRequest, TResponse>(IpcOperation operation, TRequest payload)
    {
        try
        {
            var client = GetClientForUnregisteredSession();
            var response = client.Send<TRequest, TResponse>(operation, payload);
            ConnectionState = IpcConnectionState.Connected;
            ClearFailure();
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
            ClearFailure();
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
        {
            var exception = new IOException(
                "Cannot retain authentication because the authenticated pipe session is no longer connected.");
            UpdateFailure(exception);
            throw exception;
        }

        ConnectionState = IpcConnectionState.Connected;
        ClearFailure();
    }

    public void Reconnect(int timeoutMilliseconds = 30000)
    {
        _client?.Dispose();
        _client = new SentinelPipeClient(requestTimeoutMilliseconds: timeoutMilliseconds);
        ConnectionState = IpcConnectionState.Connected;
        ClearFailure();
    }

    public void ResetAfterSessionSwitch()
    {
        _client?.Dispose();
        _client = null;
        ConnectionState = IpcConnectionState.Disconnected;
        LastErrorKey = "IpcSessionReset";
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
            LastErrorKey = "IpcTimeout";
        }
        else if (exception is PipeRequestException)
        {
            ConnectionState = IpcConnectionState.Rejected;
            LastErrorKey = "IpcRejected";
        }
        else if (exception is UnauthorizedAccessException)
        {
            ConnectionState = IpcConnectionState.Unauthorized;
            LastErrorKey = "IpcUnauthorized";
        }
        else
        {
            ConnectionState = IpcConnectionState.ServiceUnavailable;
            LastErrorKey = "IpcUnavailable";
        }

        _client?.Dispose();
        _client = null;
    }

    private void ClearFailure()
    {
        LastErrorKey = "IpcNotStarted";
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
