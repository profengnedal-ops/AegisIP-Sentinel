using System.Text.Json;
using AegisIP.Core.Models;
using AegisIP.Core.Scoring;

namespace AegisIP.Ipc;

// [Draft / Needs Local Verification] Protocol version negotiation requires live service/app interoperability tests.
public static class PipeConstants
{
    public const string ControlPipeName = "AegisIP.Sentinel.Control";
    public const int MaxFrameBytes = 1024 * 1024;
}

public static class PipeProtocol
{
    public const int HandshakeVersion = 0;
    public const int CurrentVersion = 1;

    public static int NegotiateVersion(ProtocolHandshakeRequest request)
    {
        if (request.MinimumVersion < 1 || request.MaximumVersion < request.MinimumVersion)
            throw new PipeProtocolException("The client supplied an invalid protocol version range.");

        if (CurrentVersion < request.MinimumVersion || CurrentVersion > request.MaximumVersion)
            throw new PipeProtocolException("The client and service do not share a supported IPC protocol version.");

        return CurrentVersion;
    }
}

public enum IpcOperation
{
    Handshake,
    GetSetupStatus,
    CreateFirstAdmin,
    Authenticate,
    GetDashboard,
    LabelEvent,
    RollbackBlock,
    SetDryRunMode,
    RunReplay,
    ApplyPolicy,
    GetUsers,
    CreateUser,
    UpdateUserPermissions
}

public sealed record IpcRequest(
    int ProtocolVersion,
    Guid RequestId,
    IpcOperation Operation,
    JsonElement Payload);

public sealed record IpcResponse(
    int ProtocolVersion,
    Guid RequestId,
    bool Success,
    JsonElement Payload,
    string? Error = null);

public sealed record ProtocolHandshakeRequest(
    int MinimumVersion,
    int MaximumVersion,
    string ClientName);

public sealed record ProtocolHandshakeResponse(
    int NegotiatedVersion,
    string ServiceName);

public sealed record EmptyPayload;
public sealed record SetupStatus(bool AdminInitialized);
public sealed record CredentialsPayload(string Username, string Password);
public sealed record AuthenticatedSession(UserAccount Account);
public sealed record DashboardSnapshot(
    IReadOnlyList<HistoricalEventRecord> Events,
    int ActiveRemoteSockets,
    ServiceStatusSnapshot Status);
public sealed record LabelEventPayload(long EventId, EventLabel Label);
public sealed record RollbackBlockPayload(string RemoteIp);
public sealed record DryRunPayload(bool Enabled);
public sealed record ReplayPayload(double AlertThreshold, double BlockThreshold);
public sealed record ApplyPolicyPayload(double AlertThreshold, double BlockThreshold);
public sealed record UserList(IReadOnlyList<UserAccount> Accounts);
public sealed record CreateUserPayload(string Username, string Password, UserPermissions Permissions);
public sealed record UpdatePermissionsPayload(string Username, UserPermissions Permissions);
public sealed record OperationResult(bool Succeeded);

public sealed record ControlCommand(
    ControlCommandKind Kind,
    string? TargetIpOrCidr = null,
    bool? DryRunEnabled = null,
    string? Reason = null);

public enum ControlCommandKind
{
    TempBlockIp,
    PermanentBlockIp,
    UnblockIp,
    AddAllowlistCidr,
    SetDryRunMode,
    ResetCircuitBreaker
}

public sealed class PipeProtocolException(string message) : IOException(message);

public sealed record ServiceStatusSnapshot(
    DateTimeOffset TimestampUtc,
    bool DryRun,
    bool CircuitBreakerTripped,
    int TrackedIpCount,
    long TrackerEvictions,
    int ActiveTempBlocks,
    int ActivePermanentBlocks,
    bool AuditChainHealthy,
    double AlertThreshold = 40.0,
    double BlockThreshold = 70.0);
