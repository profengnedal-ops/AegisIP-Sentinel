using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;

namespace AegisIP.Service.Sensors;

public sealed record LiveTcpConnection(
    string LocalIp,
    int LocalPort,
    string RemoteIp,
    int RemotePort,
    int ProcessId,
    string ProcessName);

/// <summary>
/// Native Windows IP Helper (iphlpapi.dll) TCP connection &amp; PID sensor.
/// Works identically on both 64-bit (win-x64) and 32-bit (win-x86) Windows.
/// </summary>
public static class IpHelperSensor
{
    private const int AfInet = 2;
    private const int TcpTableOwnerPidAll = 5;

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetExtendedTcpTable(
        IntPtr pTcpTable,
        ref int pdwSize,
        bool bOrder,
        int ulAf,
        int tableClass,
        uint reserved = 0);

    [StructLayout(LayoutKind.Sequential)]
    private struct MibTcpRowOwnerPid
    {
        public uint State;
        public uint LocalAddr;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 4)]
        public byte[] LocalPort;
        public uint RemoteAddr;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 4)]
        public byte[] RemotePort;
        public int OwningPid;
    }

    public static IReadOnlyList<LiveTcpConnection> CaptureActiveTcpConnections()
    {
        var results = new List<LiveTcpConnection>();
        if (!OperatingSystem.IsWindows()) return results;

        int buffSize = 0;
        GetExtendedTcpTable(IntPtr.Zero, ref buffSize, true, AfInet, TcpTableOwnerPidAll);
        if (buffSize <= 0) return results;

        IntPtr tcpTablePtr = Marshal.AllocHGlobal(buffSize);
        try
        {
            uint ret = GetExtendedTcpTable(tcpTablePtr, ref buffSize, true, AfInet, TcpTableOwnerPidAll);
            if (ret != 0) return results;

            int rowCount = Marshal.ReadInt32(tcpTablePtr);
            IntPtr rowPtr = IntPtr.Add(tcpTablePtr, sizeof(int));
            int rowSize = Marshal.SizeOf<MibTcpRowOwnerPid>();

            for (int i = 0; i < rowCount; i++)
            {
                var row = Marshal.PtrToStructure<MibTcpRowOwnerPid>(rowPtr);
                rowPtr = IntPtr.Add(rowPtr, rowSize);

                var remoteIp = new IPAddress(row.RemoteAddr);
                if (IPAddress.IsLoopback(remoteIp) || remoteIp.Equals(IPAddress.Any))
                    continue;

                var localIp = new IPAddress(row.LocalAddr);
                int localPort = (row.LocalPort[0] << 8) + row.LocalPort[1];
                int remotePort = (row.RemotePort[0] << 8) + row.RemotePort[1];

                string procName = ResolveProcessName(row.OwningPid);
                results.Add(new LiveTcpConnection(
                    localIp.ToString(),
                    localPort,
                    remoteIp.ToString(),
                    remotePort,
                    row.OwningPid,
                    procName));
            }
        }
        finally
        {
            Marshal.FreeHGlobal(tcpTablePtr);
        }

        return results;
    }

    private static string ResolveProcessName(int pid)
    {
        if (pid <= 4) return pid == 0 ? "Idle" : "System";
        try
        {
            using var proc = Process.GetProcessById(pid);
            return proc.ProcessName;
        }
        catch
        {
            return $"PID:{pid}";
        }
    }
}
