using System.Buffers.Binary;
using System.Diagnostics;
using System.IO.Pipes;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace AegisIP.Ipc;

public sealed class SentinelPipeClient : IDisposable
{
    private static readonly JsonSerializerOptions JsonOptions = CreateJsonOptions();
    private readonly NamedPipeClientStream _pipe;
    private readonly object _sync = new();
    public bool IsConnected => _pipe.IsConnected;

    public SentinelPipeClient(int connectTimeoutMilliseconds = 3000)
    {
        _pipe = new NamedPipeClientStream(
            ".",
            PipeConstants.ControlPipeName,
            PipeDirection.InOut,
            PipeOptions.None,
            TokenImpersonationLevel.Impersonation);
        _pipe.Connect(connectTimeoutMilliseconds);
        VerifyServiceProcess();
    }

    public TResponse Send<TRequest, TResponse>(IpcOperation operation, TRequest payload)
    {
        lock (_sync)
        {
            if (!_pipe.IsConnected)
                throw new IOException("The AegisIP service pipe is disconnected. Sign in again.");

            Guid requestId = Guid.NewGuid();
            var request = new IpcRequest(
                requestId,
                operation,
                JsonSerializer.SerializeToElement(payload, JsonOptions));
            byte[] requestBytes = JsonSerializer.SerializeToUtf8Bytes(request, JsonOptions);
            if (requestBytes.Length > PipeConstants.MaxFrameBytes)
                throw new InvalidDataException("The request exceeds the allowed IPC message size.");

            WriteFrame(requestBytes);
            byte[] responseBytes = ReadFrame();
            var response = JsonSerializer.Deserialize<IpcResponse>(responseBytes, JsonOptions)
                ?? throw new InvalidDataException("The service returned an empty IPC response.");

            if (response.RequestId != requestId)
                throw new InvalidDataException("The service returned a mismatched IPC request identifier.");
            if (!response.Success)
                throw new PipeRequestException(response.Error ?? "The service rejected the request.");

            return response.Payload.Deserialize<TResponse>(JsonOptions)
                ?? throw new InvalidDataException("The service returned an invalid IPC payload.");
        }
    }

    public void Send<TRequest>(IpcOperation operation, TRequest payload) =>
        _ = Send<TRequest, OperationResult>(operation, payload);

    private void WriteFrame(byte[] bytes)
    {
        Span<byte> header = stackalloc byte[sizeof(int)];
        BinaryPrimitives.WriteInt32LittleEndian(header, bytes.Length);
        _pipe.Write(header);
        _pipe.Write(bytes);
        _pipe.Flush();
    }

    private byte[] ReadFrame()
    {
        Span<byte> header = stackalloc byte[sizeof(int)];
        _pipe.ReadExactly(header);
        int length = BinaryPrimitives.ReadInt32LittleEndian(header);
        if (length is <= 0 or > PipeConstants.MaxFrameBytes)
            throw new InvalidDataException("The service returned an invalid IPC frame length.");

        byte[] bytes = new byte[length];
        _pipe.ReadExactly(bytes);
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
            _pipe.Dispose();
            throw new UnauthorizedAccessException("The named-pipe server process could not be verified.");
        }

        try
        {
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
        catch
        {
            _pipe.Dispose();
            throw;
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
