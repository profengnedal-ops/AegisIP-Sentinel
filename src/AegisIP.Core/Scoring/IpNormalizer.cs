using System.Net;
using System.Net.Sockets;

namespace AegisIP.Core.Scoring;

/// <summary>
/// Normalizes IPv4/IPv6 addresses, extracts /24 or /64 prefixes, detects CGNAT (100.64.0.0/10),
/// and applies calibrated port sensitivity (e.g. de-escalating HTTP port 80).
/// </summary>
public static class IpNormalizer
{
    public static bool IsCgnat(IPAddress ip)
    {
        if (ip.AddressFamily != AddressFamily.InterNetwork)
            return false;

        Span<byte> bytes = stackalloc byte[4];
        if (!ip.TryWriteBytes(bytes, out _))
            return false;

        // 100.64.0.0/10 => first byte == 100, second byte in [64..127]
        return bytes[0] == 100 && bytes[1] >= 64 && bytes[1] <= 127;
    }

    public static string GetPrefix(IPAddress ip)
    {
        if (ip.AddressFamily == AddressFamily.InterNetwork)
        {
            Span<byte> b = stackalloc byte[4];
            ip.TryWriteBytes(b, out _);
            return $"{b[0]}.{b[1]}.{b[2]}.0/24";
        }

        if (ip.AddressFamily == AddressFamily.InterNetworkV6)
        {
            Span<byte> b = stackalloc byte[16];
            ip.TryWriteBytes(b, out _);
            return $"{b[0]:x2}{b[1]:x2}:{b[2]:x2}{b[3]:x2}:{b[4]:x2}{b[5]:x2}:{b[6]:x2}{b[7]:x2}::/64";
        }

        return ip.ToString();
    }

    public static double GetCalibratedPortSensitivity(int port, bool isAuthorizedLocalService = false)
    {
        return port switch
        {
            23 => 0.85,  // Telnet (cleartext control) - high risk
            445 => 0.70, // SMB exposure
            3389 => 0.55,// RDP
            21 => 0.35,  // FTP - moderate/contextual
            80 => isAuthorizedLocalService ? 0.05 : 0.10, // HTTP de-escalated to avoid false positives
            _ => 0.0
        };
    }
}
