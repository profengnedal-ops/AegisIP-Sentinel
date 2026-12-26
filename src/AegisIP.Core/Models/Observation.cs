using System.Net;

namespace AegisIP.Core.Models;

public enum ObservationKind
{
    TcpConnect,
    UdpPacket,
    AuthFailure4625,
    AuthSuccess4624,
    ProcessCreate4688,
    DnsQuery
}

public enum NetworkProtocol
{
    Unknown,
    Tcp,
    Udp
}

public sealed record Observation(
    DateTimeOffset TimestampUtc,
    ObservationKind Kind,
    IPAddress RemoteIp,
    int? DestinationPort = null,
    NetworkProtocol Protocol = NetworkProtocol.Unknown,
    int? ProcessId = null,
    string? ProcessName = null,
    double ReputationScore = 0.0,
    string? Source = null)
{
    public double NormalizedReputation => Math.Clamp(ReputationScore, 0.0, 1.0);
}
