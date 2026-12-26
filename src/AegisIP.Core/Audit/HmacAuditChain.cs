using System.Security.Cryptography;
using System.Text;

namespace AegisIP.Core.Audit;

public sealed record AuditRecord(
    long Sequence,
    DateTimeOffset TimestampUtc,
    string Payload,
    string PreviousMacHex,
    string MacHex);

public sealed class HmacAuditChain
{
    public const string GenesisMac = "0000000000000000000000000000000000000000000000000000000000000000";
    private readonly byte[] _key;
    private long _sequence;
    private string _lastMac = GenesisMac;

    public HmacAuditChain(byte[] secretKey)
    {
        if (secretKey is null || secretKey.Length < 32)
            throw new ArgumentException("HMAC secret key must be at least 32 bytes.", nameof(secretKey));
        _key = (byte[])secretKey.Clone();
    }

    public AuditRecord Append(DateTimeOffset timestampUtc, string payload)
    {
        _sequence++;
        var mac = ComputeMac(_key, _sequence, timestampUtc, payload, _lastMac);
        var record = new AuditRecord(_sequence, timestampUtc, payload, _lastMac, mac);
        _lastMac = mac;
        return record;
    }

    public static bool VerifyChain(byte[] secretKey, IReadOnlyList<AuditRecord> records)
    {
        string expectedPrev = GenesisMac;
        for (int i = 0; i < records.Count; i++)
        {
            var r = records[i];
            if (r.Sequence != i + 1) return false;
            if (!CryptographicOperations.FixedTimeEquals(
                    Encoding.ASCII.GetBytes(r.PreviousMacHex),
                    Encoding.ASCII.GetBytes(expectedPrev)))
                return false;

            string recomputed = ComputeMac(secretKey, r.Sequence, r.TimestampUtc, r.Payload, r.PreviousMacHex);
            if (!CryptographicOperations.FixedTimeEquals(
                    Encoding.ASCII.GetBytes(r.MacHex),
                    Encoding.ASCII.GetBytes(recomputed)))
                return false;

            expectedPrev = r.MacHex;
        }
        return true;
    }

    private static string ComputeMac(
        byte[] key,
        long sequence,
        DateTimeOffset timestampUtc,
        string payload,
        string prevMacHex)
    {
        string canonical = $"{sequence}|{timestampUtc:O}|{prevMacHex}|{payload}";
        using var hmac = new HMACSHA256(key);
        byte[] digest = hmac.ComputeHash(Encoding.UTF8.GetBytes(canonical));
        return Convert.ToHexString(digest).ToLowerInvariant();
    }
}
