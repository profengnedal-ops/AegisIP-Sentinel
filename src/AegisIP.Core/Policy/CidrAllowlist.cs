using System.Net;
using System.Net.Sockets;

namespace AegisIP.Core.Policy;

public sealed class CidrAllowlist
{
    private readonly List<(byte[] NetworkBytes, int PrefixLength, AddressFamily Family)> _entries = new();

    public CidrAllowlist(IEnumerable<string> cidrs)
    {
        foreach (var raw in cidrs)
        {
            if (string.IsNullOrWhiteSpace(raw)) continue;
            Add(raw.Trim());
        }
    }

    public void Add(string cidrOrIp)
    {
        var parts = cidrOrIp.Split('/', StringSplitOptions.TrimEntries);
        if (!IPAddress.TryParse(parts[0], out var address))
            throw new FormatException($"Invalid IP or CIDR entry: '{cidrOrIp}'");

        if (address.IsIPv4MappedToIPv6)
            address = address.MapToIPv4();

        var bytes = address.GetAddressBytes();
        int maxBits = bytes.Length * 8;
        int prefix = parts.Length == 2 ? int.Parse(parts[1]) : maxBits;
        if (prefix < 0 || prefix > maxBits)
            throw new ArgumentOutOfRangeException(nameof(cidrOrIp), $"Invalid prefix length in '{cidrOrIp}'");

        _entries.Add((bytes, prefix, address.AddressFamily));
    }

    public bool IsAllowed(IPAddress address)
    {
        if (address.IsIPv4MappedToIPv6)
            address = address.MapToIPv4();

        var target = address.GetAddressBytes();
        foreach (var (network, prefix, family) in _entries)
        {
            if (family != address.AddressFamily) continue;
            if (Matches(target, network, prefix)) return true;
        }
        return false;
    }

    private static bool Matches(byte[] target, byte[] network, int prefixBits)
    {
        int fullBytes = prefixBits / 8;
        int remBits = prefixBits % 8;

        for (int i = 0; i < fullBytes; i++)
        {
            if (target[i] != network[i]) return false;
        }

        if (remBits > 0)
        {
            byte mask = (byte)(0xFF << (8 - remBits));
            if ((target[fullBytes] & mask) != (network[fullBytes] & mask))
                return false;
        }

        return true;
    }
}
