using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.IO.Pipes;
using System.Net;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
using System.Text.Json.Serialization;
using AegisIP.Core.Advisory;
using AegisIP.Core.Models;
using AegisIP.Core.Scoring;
using AegisIP.Ipc;
using AegisIP.Service.Enforcement;
using AegisIP.Service.Sensors;
using AegisIP.Storage;
using Microsoft.Win32.SafeHandles;

namespace AegisIP.Service.Ipc;

// [Draft / Needs Local Verification] Identity checks and handshake need installed-service acceptance testing.
public sealed class SentinelPipeServer : BackgroundService
{
    private static readonly JsonSerializerOptions JsonOptions = CreateJsonOptions();
    private readonly ILogger<SentinelPipeServer> _logger;
    private readonly AtomicLedgerStore _ledger;
    private readonly SentinelWorker _runtime;
    private readonly WindowsFirewallAdapter _firewall;
    private readonly SemaphoreSlim _connectionSlots = new(32, 32);
    private readonly object _loginLock = new();
    private readonly Dictionary<string, LoginAttempt> _loginAttempts = new(StringComparer.Ordinal);

    public SentinelPipeServer(
        ILogger<SentinelPipeServer> logger,
        AtomicLedgerStore ledger,
        SentinelWorker runtime)
    {
        _logger = logger;
        _ledger = ledger;
        _runtime = runtime;
        _firewall = runtime.Firewall;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        bool firstInstance = true;
        while (!stoppingToken.IsCancellationRequested)
        {
            await _connectionSlots.WaitAsync(stoppingToken);
            NamedPipeServerStream? pipe = null;
            try
            {
                pipe = CreateServerPipe(firstInstance);
                firstInstance = false;
                await pipe.WaitForConnectionAsync(stoppingToken);
                _ = HandleAndReleaseAsync(pipe, stoppingToken);
                pipe = null;
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                pipe?.Dispose();
                _connectionSlots.Release();
                break;
            }
            catch (Exception ex)
            {
                pipe?.Dispose();
                _connectionSlots.Release();
                _logger.LogError(ex, "Unable to accept an AegisIP named-pipe connection.");
                await Task.Delay(TimeSpan.FromSeconds(1), stoppingToken);
            }
        }
    }

    private async Task HandleAndReleaseAsync(NamedPipeServerStream pipe, CancellationToken stoppingToken)
    {
        try
        {
            await HandleConnectionAsync(pipe, stoppingToken);
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "AegisIP pipe client disconnected after an IPC error.");
        }
        finally
        {
            pipe.Dispose();
            _connectionSlots.Release();
        }
    }

    private async Task HandleConnectionAsync(NamedPipeServerStream pipe, CancellationToken stoppingToken)
    {
        ClientIdentity client = CaptureClientIdentity(pipe);
        Session? session = null;
        bool handshakeComplete = false;

        while (pipe.IsConnected && !stoppingToken.IsCancellationRequested)
        {
            using var readTimeout = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);
            readTimeout.CancelAfter(!handshakeComplete || session is null
                ? TimeSpan.FromSeconds(30)
                : TimeSpan.FromMinutes(10));
            IpcRequest request = await ReadRequestAsync(pipe, readTimeout.Token);

            IpcResponse response;
            ClientIdentity currentClient = CaptureClientIdentity(pipe);
            if (currentClient.ProcessId != client.ProcessId ||
                currentClient.SessionId != client.SessionId ||
                !string.Equals(currentClient.WindowsSid, client.WindowsSid, StringComparison.Ordinal))
            {
                response = Failure(request, "The Windows identity or session changed during the pipe connection.");
                await WriteResponseAsync(pipe, response, stoppingToken);
                break;
            }

            if (!handshakeComplete)
            {
                if (request.Operation != IpcOperation.Handshake ||
                    request.ProtocolVersion != PipeProtocol.HandshakeVersion)
                {
                    response = Failure(request, "A compatible IPC handshake is required before other operations.");
                    await WriteResponseAsync(pipe, response, stoppingToken);
                    break;
                }

                try
                {
                    ProtocolHandshakeRequest handshake = ReadPayload<ProtocolHandshakeRequest>(request);
                    int negotiatedVersion = PipeProtocol.NegotiateVersion(handshake);
                    JsonElement payload = JsonSerializer.SerializeToElement(
                        new ProtocolHandshakeResponse(negotiatedVersion, "AegisIP.Service"),
                        JsonOptions);
                    response = new IpcResponse(
                        negotiatedVersion,
                        request.RequestId,
                        true,
                        payload);
                    handshakeComplete = true;
                }
                catch (Exception ex) when (ex is ArgumentException or PipeProtocolException)
                {
                    response = Failure(request, ex.Message);
                    await WriteResponseAsync(pipe, response, stoppingToken);
                    break;
                }
            }
            else if (request.Operation == IpcOperation.Handshake ||
                     request.ProtocolVersion != PipeProtocol.CurrentVersion)
            {
                response = Failure(request, "The IPC protocol version is unsupported or the handshake was repeated.");
                await WriteResponseAsync(pipe, response, stoppingToken);
                break;
            }
            else
            {
                try
                {
                    JsonElement payload = Dispatch(request, client, session, stoppingToken,
                        updatedSession => session = updatedSession);
                    response = new IpcResponse(
                        PipeProtocol.CurrentVersion,
                        request.RequestId,
                        true,
                        payload);
                }
                catch (UnauthorizedAccessException)
                {
                    response = Failure(request, "The authenticated account or Windows identity is not authorized.");
                }
                catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or FormatException)
                {
                    response = Failure(request, ex.Message);
                }
                catch (Exception ex)
                {
                    _logger.LogError(ex, "AegisIP IPC operation {Operation} failed for {WindowsSid}.",
                        request.Operation, client.WindowsSid);
                    response = Failure(request, "The service could not complete the requested operation.");
                }
            }

            await WriteResponseAsync(pipe, response, stoppingToken);
        }
    }

    private JsonElement Dispatch(
        IpcRequest request,
        ClientIdentity client,
        Session? session,
        CancellationToken stoppingToken,
        Action<Session?> setSession)
    {
        stoppingToken.ThrowIfCancellationRequested();

        switch (request.Operation)
        {
            case IpcOperation.GetSetupStatus:
                return JsonSerializer.SerializeToElement(new SetupStatus(_ledger.HasAdminAccount()), JsonOptions);

            case IpcOperation.CreateFirstAdmin:
            {
                if (session is not null || !client.IsWindowsAdministrator)
                    throw new UnauthorizedAccessException();
                if (_ledger.HasAdminAccount())
                    throw new InvalidOperationException("An administrator account has already been initialized.");

                var credentials = ReadPayload<CredentialsPayload>(request);
                string administratorName = BootstrapAdminPolicy.ValidateUsername(credentials.Username);
                _ledger.CreateAdminAccount(
                    administratorName,
                    credentials.Password,
                    client.WindowsSid,
                    client.ProcessId);
                var administrator = _ledger.GetAccount(administratorName)
                    ?? throw new InvalidOperationException("The initial administrator account could not be loaded.");
                setSession(new Session(administrator));
                return JsonSerializer.SerializeToElement(new AuthenticatedSession(administrator), JsonOptions);
            }

            case IpcOperation.Authenticate:
            {
                if (session is not null)
                    throw new InvalidOperationException("This pipe session is already authenticated.");
                if (!AllowAuthenticationAttempt(client.WindowsSid))
                    throw new UnauthorizedAccessException();

                var credentials = ReadPayload<CredentialsPayload>(request);
                var account = _ledger.Authenticate(credentials.Username, credentials.Password);
                if (account is null)
                {
                    RegisterAuthenticationFailure(client.WindowsSid);
                    throw new UnauthorizedAccessException();
                }

                RegisterAuthenticationSuccess(client.WindowsSid);
                setSession(new Session(account));
                return JsonSerializer.SerializeToElement(new AuthenticatedSession(account), JsonOptions);
            }

            default:
            {
                var account = RequireSession(session);
                switch (request.Operation)
                {
                    case IpcOperation.GetDashboard:
                    {
                        RequirePermission(account.Username, UserPermissions.ViewDashboard);
                        var connections = IpHelperSensor.CaptureActiveTcpConnections();
                        var status = _runtime.GetStatus(_ledger.VerifyChain(), connections.Count);
                        return JsonSerializer.SerializeToElement(
                            new DashboardSnapshot(_ledger.GetHistoricalEvents(1000), connections.Count, status),
                            JsonOptions);
                    }

                    case IpcOperation.LabelEvent:
                    {
                        RequirePermission(account.Username, UserPermissions.ManageEvents);
                        var label = ReadPayload<LabelEventPayload>(request);
                        _ledger.LabelEvent(label.EventId, label.Label, account.Username,
                            client.WindowsSid, client.ProcessId);
                        return SerializeSuccess();
                    }

                    case IpcOperation.RollbackBlock:
                    {
                        RequirePermission(account.Username, UserPermissions.ManageFirewall);
                        var rollback = ReadPayload<RollbackBlockPayload>(request);
                        if (!IPAddress.TryParse(rollback.RemoteIp, out _))
                            throw new ArgumentException("A valid IP address is required.");
                        bool removed = _firewall.RollbackBlock(
                            rollback.RemoteIp, account.Username, client.WindowsSid, client.ProcessId);
                        return JsonSerializer.SerializeToElement(new OperationResult(removed), JsonOptions);
                    }

                    case IpcOperation.SetDryRunMode:
                    {
                        RequirePermission(account.Username, UserPermissions.ManageFirewall);
                        var dryRun = ReadPayload<DryRunPayload>(request);
                        _runtime.SetDryRunMode(dryRun.Enabled, account.Username,
                            client.WindowsSid, client.ProcessId);
                        return SerializeSuccess();
                    }

                    case IpcOperation.RunReplay:
                    {
                        RequirePermission(account.Username, UserPermissions.ViewDashboard);
                        var replay = ReadPayload<ReplayPayload>(request);
                        ValidateThresholds(replay.AlertThreshold, replay.BlockThreshold);
                        var report = ReplayCalibrator.Simulate(
                            _ledger.GetHistoricalEvents(500),
                            replay.AlertThreshold,
                            replay.BlockThreshold);
                        return JsonSerializer.SerializeToElement(report, JsonOptions);
                    }

                    case IpcOperation.ApplyPolicy:
                    {
                        RequirePermission(account.Username, UserPermissions.ManagePolicy);
                        var policy = ReadPayload<ApplyPolicyPayload>(request);
                        _runtime.SetPolicyThresholds(
                            policy.AlertThreshold,
                            policy.BlockThreshold,
                            account.Username,
                            client.WindowsSid,
                            client.ProcessId);
                        return SerializeSuccess();
                    }

                    case IpcOperation.GetUsers:
                        RequireAdministrator(account.Username);
                        return JsonSerializer.SerializeToElement(new UserList(_ledger.GetAccounts()), JsonOptions);

                    case IpcOperation.CreateUser:
                    {
                        RequireAdministrator(account.Username);
                        var user = ReadPayload<CreateUserPayload>(request);
                        _ledger.CreateUserAccount(account.Username, user.Username, user.Password, user.Permissions,
                            client.WindowsSid, client.ProcessId);
                        return SerializeSuccess();
                    }

                    case IpcOperation.UpdateUserPermissions:
                    {
                        RequireAdministrator(account.Username);
                        var update = ReadPayload<UpdatePermissionsPayload>(request);
                        _ledger.UpdateUserPermissions(account.Username, update.Username, update.Permissions,
                            client.WindowsSid, client.ProcessId);
                        return SerializeSuccess();
                    }

                    default:
                        throw new ArgumentException("The requested IPC operation is not supported.");
                }
            }
        }
    }

    private static NamedPipeServerStream CreateServerPipe(bool firstInstance)
    {
        var security = new PipeSecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        security.AddAccessRule(new PipeAccessRule(
            new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
            PipeAccessRights.FullControl,
            AccessControlType.Allow));
        security.AddAccessRule(new PipeAccessRule(
            new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
            PipeAccessRights.FullControl,
            AccessControlType.Allow));
        security.AddAccessRule(new PipeAccessRule(
            new SecurityIdentifier(WellKnownSidType.InteractiveSid, null),
            PipeAccessRights.ReadWrite,
            AccessControlType.Allow));

        PipeOptions options = PipeOptions.Asynchronous;
        if (firstInstance) options |= PipeOptions.FirstPipeInstance;
        return NamedPipeServerStreamAcl.Create(
            PipeConstants.ControlPipeName,
            PipeDirection.InOut,
            NamedPipeServerStream.MaxAllowedServerInstances,
            PipeTransmissionMode.Byte,
            options,
            PipeConstants.MaxFrameBytes,
            PipeConstants.MaxFrameBytes,
            security);
    }

    private static ClientIdentity CaptureClientIdentity(NamedPipeServerStream pipe)
    {
        if (!GetNamedPipeClientProcessId(pipe.SafePipeHandle, out uint processId) || processId == 0)
            throw new UnauthorizedAccessException("Windows could not identify the named-pipe client process.");

        ClientIdentity? identity = null;
        pipe.RunAsClient(() =>
        {
            using var windowsIdentity = WindowsIdentity.GetCurrent(true)
                ?? throw new UnauthorizedAccessException("The pipe client identity could not be impersonated.");
            string sid = windowsIdentity.User?.Value
                ?? throw new UnauthorizedAccessException("The pipe client has no Windows SID.");
            var groupSids = windowsIdentity.Groups?
                .Select(group => group.Value ?? string.Empty)
                .ToHashSet(StringComparer.Ordinal)
                ?? new HashSet<string>(StringComparer.Ordinal);
            bool interactive = groupSids.Contains(
                new SecurityIdentifier(WellKnownSidType.InteractiveSid, null).Value);
            bool network = groupSids.Contains(
                new SecurityIdentifier(WellKnownSidType.NetworkSid, null).Value);
            bool administrator = new WindowsPrincipal(windowsIdentity).IsInRole(
                new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null));
            identity = new ClientIdentity(sid, checked((int)processId), interactive && !network, administrator);
        });

        var client = identity ?? throw new UnauthorizedAccessException("The pipe client identity is unavailable.");
        if (!client.IsInteractiveLocalUser)
            throw new UnauthorizedAccessException("Only local interactive Windows sessions may use this pipe.");

        using var process = Process.GetProcessById(client.ProcessId);
        int sessionId = process.SessionId;
        if (sessionId == 0)
            throw new UnauthorizedAccessException("Session-zero processes may not use the interactive control pipe.");

        return client with { SessionId = sessionId };
    }

    private bool AllowAuthenticationAttempt(string sid)
    {
        lock (_loginLock)
        {
            if (!_loginAttempts.TryGetValue(sid, out var state))
                return true;
            if (DateTimeOffset.UtcNow - state.WindowStartedUtc >= TimeSpan.FromMinutes(1))
            {
                _loginAttempts.Remove(sid);
                return true;
            }

            return state.Failures < 5;
        }
    }

    private void RegisterAuthenticationFailure(string sid)
    {
        lock (_loginLock)
        {
            if (!_loginAttempts.TryGetValue(sid, out var state) ||
                DateTimeOffset.UtcNow - state.WindowStartedUtc >= TimeSpan.FromMinutes(1))
            {
                _loginAttempts[sid] = new LoginAttempt(DateTimeOffset.UtcNow, 1);
                return;
            }

            _loginAttempts[sid] = state with { Failures = state.Failures + 1 };
        }
    }

    private void RegisterAuthenticationSuccess(string sid)
    {
        lock (_loginLock)
            _loginAttempts.Remove(sid);
    }

    private UserAccount RequireSession(Session? session)
    {
        if (session is null)
            throw new UnauthorizedAccessException();
        return _ledger.GetAccount(session.Account.Username)
            ?? throw new UnauthorizedAccessException();
    }

    private void RequirePermission(string username, UserPermissions permission)
    {
        if (!_ledger.HasPermission(username, permission))
            throw new UnauthorizedAccessException();
    }

    private void RequireAdministrator(string username)
    {
        if (_ledger.GetAccount(username)?.Role != UserRole.Admin)
            throw new UnauthorizedAccessException();
    }

    private static void ValidateThresholds(double alert, double block)
    {
        if (!double.IsFinite(alert) || !double.IsFinite(block) ||
            alert <= 0 || alert >= block || block > 1)
        {
            throw new ArgumentOutOfRangeException(nameof(alert), "Thresholds must satisfy 0 < alert < block <= 1.");
        }
    }

    private static T ReadPayload<T>(IpcRequest request) =>
        request.Payload.Deserialize<T>(JsonOptions)
        ?? throw new ArgumentException("The IPC request payload is invalid.");

    private static JsonElement SerializeSuccess() =>
        JsonSerializer.SerializeToElement(new OperationResult(true), JsonOptions);

    private static IpcResponse Failure(IpcRequest request, string message) =>
        new(
            PipeProtocol.CurrentVersion,
            request.RequestId,
            false,
            JsonSerializer.SerializeToElement(new OperationResult(false), JsonOptions),
            message);

    private static async Task<IpcRequest> ReadRequestAsync(Stream stream, CancellationToken cancellationToken)
    {
        byte[] header = new byte[sizeof(int)];
        await stream.ReadExactlyAsync(header, cancellationToken);
        int length = BinaryPrimitives.ReadInt32LittleEndian(header);
        if (length is <= 0 or > PipeConstants.MaxFrameBytes)
            throw new InvalidDataException("The IPC frame length is invalid.");

        byte[] frame = new byte[length];
        await stream.ReadExactlyAsync(frame, cancellationToken);
        return JsonSerializer.Deserialize<IpcRequest>(frame, JsonOptions)
            ?? throw new InvalidDataException("The IPC request is empty.");
    }

    private static async Task WriteResponseAsync(
        Stream stream,
        IpcResponse response,
        CancellationToken cancellationToken)
    {
        byte[] frame = JsonSerializer.SerializeToUtf8Bytes(response, JsonOptions);
        if (frame.Length > PipeConstants.MaxFrameBytes)
            throw new InvalidDataException("The IPC response exceeds the allowed message size.");

        byte[] header = new byte[sizeof(int)];
        BinaryPrimitives.WriteInt32LittleEndian(header, frame.Length);
        await stream.WriteAsync(header, cancellationToken);
        await stream.WriteAsync(frame, cancellationToken);
        await stream.FlushAsync(cancellationToken);
    }

    private static JsonSerializerOptions CreateJsonOptions()
    {
        var options = new JsonSerializerOptions();
        options.Converters.Add(new JsonStringEnumConverter());
        return options;
    }

    [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
    [return: System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.Bool)]
    private static extern bool GetNamedPipeClientProcessId(SafePipeHandle pipe, out uint clientProcessId);

    private sealed record Session(UserAccount Account);
    private sealed record ClientIdentity(
        string WindowsSid,
        int ProcessId,
        bool IsInteractiveLocalUser,
        bool IsWindowsAdministrator,
        int SessionId = 0);
    private sealed record LoginAttempt(DateTimeOffset WindowStartedUtc, int Failures);
}
