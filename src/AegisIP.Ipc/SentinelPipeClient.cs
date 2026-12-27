using System.Buffers.Binary;
using System.Diagnostics;
using System.IO.Pipes;
using System.Security.Principal;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.Win32.SafeHandles;

namespace AegisIP.Ipc;

// [Draft / Needs Local Verification] The handshake and timeout behavior require live Windows service testing.
public sealed class SentinelPipeClient : IDisposable
{
    private static readonly JsonSerializerOptions JsonOptions = CreateJsonOptions();
    private readonly NamedPipeClientStream _pipe;
    private readonly SemaphoreSlim _sendLock = new(1, 1);
    private readonly TimeSpan _requestTimeout;

    public bool IsConnected => _pipe.IsConnected;

    public SentinelPipeClient(
        int connectTimeoutMilliseconds = 3000,
        int requestTimeoutMilliseconds = 30000)
    {
        if (connectTimeoutMilliseconds <= 0)
            throw new ArgumentOutOfRangeException(nameof(connectTimeoutMilliseconds));
        if (requestTimeoutMilliseconds <= 0)
            throw new ArgumentOutOfRangeException(nameof(requestTimeoutMilliseconds));

        _requestTimeout = TimeSpan.FromMilliseconds(requestTimeoutMilliseconds);
        _pipe = new NamedPipeClientStream(
            ".",
            PipeConstants.ControlPipeName,
            PipeDirection.InOut,
            PipeOptions.Asynchronous,
            TokenImpersonationLevel.Impersonation);

        try
        {
            _pipe.Connect(connectTimeoutMilliseconds);
            VerifyServiceProcess();

            ProtocolHandshakeResponse handshake = Send<ProtocolHandshakeRequest, ProtocolHandshakeResponse>(
                IpcOperation.Handshake,
                new ProtocolHandshakeRequest(
                    PipeProtocol.CurrentVersion,
                    PipeProtocol.CurrentVersion,
                    "AegisIP.WPF"));
            if (handshake.NegotiatedVersion != PipeProtocol.CurrentVersion)
                throw new PipeProtocolException("The service negotiated an unexpected IPC protocol version.");
        }
        catch
        {
            _pipe.Dispose();
            throw;
        }
    }

    public TResponse Send<TRequest, TResponse>(IpcOperation operation, TRequest payload) =>
        SendAsync<TRequest, TResponse>(operation, payload).GetAwaiter().GetResult();

    public async Task<TResponse> SendAsync<TRequest, TResponse>(
        IpcOperation operation,
        TRequest payload,
        CancellationToken cancellationToken = default)
    {
        using var timeout = new CancellationTokenSource(_requestTimeout);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(
            cancellationToken, timeout.Token);

        bool lockAcquired = false;
        try
        {
            await _sendLock.WaitAsync(linked.Token).ConfigureAwait(false);
            lockAcquired = true;

            if (!_pipe.IsConnected)
                throw new IOException("The AegisIP service pipe is disconnected. Reconnect before retrying.");

            int protocolVersion = operation == IpcOperation.Handshake
                ? PipeProtocol.HandshakeVersion
                : PipeProtocol.CurrentVersion;
            Guid requestId = Guid.NewGuid();
            var request = new IpcRequest(
                protocolVersion,
                requestId,
                operation,
                JsonSerializer.SerializeToElement(payload, JsonOptions));
            byte[] requestBytes = JsonSerializer.SerializeToUtf8Bytes(request, JsonOptions);
            if (requestBytes.Length > PipeConstants.MaxFrameBytes)
                throw new InvalidDataException("The request exceeds the allowed IPC message size.");

            await WriteFrameAsync(requestBytes, linked.Token).ConfigureAwait(false);
            byte[] responseBytes = await ReadFrameAsync(linked.Token).ConfigureAwait(false);
            var response = JsonSerializer.Deserialize<IpcResponse>(responseBytes, JsonOptions)
                ?? throw new InvalidDataException("The service returned an empty IPC response.");

            if (response.ProtocolVersion != PipeProtocol.CurrentVersion)
                throw new PipeProtocolException("The service returned an unsupported IPC protocol version.");
            if (response.RequestId != requestId)
                throw new InvalidDataException("The service returned a mismatched IPC request identifier.");
            if (!response.Success)
                throw new PipeRequestException(response.Error ?? "The service rejected the request.");

            return response.Payload.Deserialize<TResponse>(JsonOptions)
                ?? throw new InvalidDataException("The service returned an invalid IPC payload.");
        }
        catch (OperationCanceledException ex)
        {
            _pipe.Dispose();
            if (cancellationToken.IsCancellationRequested)
                throw;
            throw new TimeoutException(
                "The AegisIP service did not respond before the IPC request timeout. The operation may have completed; reconnect and verify its state before retrying.",
                ex);
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or ObjectDisposedException)
        {
            _pipe.Dispose();
            throw;
        }
        finally
        {
            if (lockAcquired)
                _sendLock.Release();
        }
    }

    public void Send<TRequest>(IpcOperation operation, TRequest payload) =>
        _ = Send<TRequest, OperationResult>(operation, payload);

    private async Task WriteFrameAsync(byte[] bytes, CancellationToken cancellationToken)
    {
        byte[] header = new byte[sizeof(int)];
        BinaryPrimitives.WriteInt32LittleEndian(header, bytes.Length);
        await _pipe.WriteAsync(header, cancellationToken).ConfigureAwait(false);
        await _pipe.WriteAsync(bytes, cancellationToken).ConfigureAwait(false);
        await _pipe.FlushAsync(cancellationToken).ConfigureAwait(false);
    }

    private async Task<byte[]> ReadFrameAsync(CancellationToken cancellationToken)
    {
        byte[] header = new byte[sizeof(int)];
        await _pipe.ReadExactlyAsync(header, cancellationToken).ConfigureAwait(false);
        int length = BinaryPrimitives.ReadInt32LittleEndian(header);
        if (length is <= 0 or > PipeConstants.MaxFrameBytes)
            throw new InvalidDataException("The service returned an invalid IPC frame length.");

        byte[] bytes = new byte[length];
        await _pipe.ReadExactlyAsync(bytes, cancellationToken).ConfigureAwait(false);
        return bytes;
    }

    private static JsonSerializerOptions CreateJsonOptions()
    {
        var options = new JsonSerializerOptions();
        options.Converters.Add(new JsonStringEnumConverter());
        return options;
    }

    private void VerifyServiceProcess()
    {
        if (!OperatingSystem.IsWindows() ||
            !GetNamedPipeServerProcessId(_pipe.SafePipeHandle, out uint processId) ||
            processId == 0)
        {
            throw new UnauthorizedAccessException("The named-pipe server process could not be verified.");
        }

        using var process = Process.GetProcessById(checked((int)processId));
        if (process.SessionId != 0 ||
            !string.Equals(process.ProcessName, "AegisIP.Service", StringComparison.OrdinalIgnoreCase))
        {
            throw new UnauthorizedAccessException("The named-pipe endpoint is not the AegisIP Windows service.");
        }

        using var processHandle = OpenProcess(0x1000, false, processId);
        if (processHandle.IsInvalid || !OpenProcessToken(processHandle, 0x0008, out var token))
            throw new UnauthorizedAccessException("The AegisIP service process token could not be verified.");

        using (token)
        using (var identity = new WindowsIdentity(token.DangerousGetHandle()))
        {
            if (!string.Equals(identity.User?.Value, "S-1-5-18", StringComparison.Ordinal))
                throw new UnauthorizedAccessException("The named-pipe server is not running as LocalSystem.");
        }
    }

    [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
    [return: System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.Bool)]
    private static extern bool GetNamedPipeServerProcessId(SafePipeHandle pipe, out uint serverProcessId);

    [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
    private static extern SafeProcessHandle OpenProcess(uint desiredAccess, bool inheritHandle, uint processId);

    [System.Runtime.InteropServices.DllImport("advapi32.dll", SetLastError = true)]
    [return: System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.Bool)]
    private static extern bool OpenProcessToken(
        SafeProcessHandle process,
        uint desiredAccess,
        out SafeAccessTokenHandle token);

    public void Dispose() => _pipe.Dispose();
}

public sealed class PipeRequestException(string message) : Exception(message);
