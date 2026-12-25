using CyberSecurityMonitor.Models;
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;

namespace CyberSecurityMonitor.Services
{
    public class NetworkMonitorService
    {
        private const int AF_INET = 2;
        private const int TCP_TABLE_OWNER_PID_ALL = 5;

        [DllImport("iphlpapi.dll", SetLastError = true)]
        private static extern uint GetExtendedTcpTable(
            IntPtr pTcpTable,
            ref int dwOutBufLen,
            bool sort,
            int ipVersion,
            int tblClass,
            uint reserved);

        [StructLayout(LayoutKind.Sequential)]
        private struct MIB_TCPROW_OWNER_PID
        {
            public uint State;
            public uint LocalAddr;
            public uint LocalPort;
            public uint RemoteAddr;
            public uint RemotePort;
            public uint OwningPid;
        }

        public List<NetworkConnection> GetActiveConnections()
        {
            List<NetworkConnection> connections = new();

            int bufferSize = 0;

            GetExtendedTcpTable(
                IntPtr.Zero,
                ref bufferSize,
                true,
                AF_INET,
                TCP_TABLE_OWNER_PID_ALL,
                0);

            IntPtr buffer = Marshal.AllocHGlobal(bufferSize);

            try
            {
                uint result = GetExtendedTcpTable(
                    buffer,
                    ref bufferSize,
                    true,
                    AF_INET,
                    TCP_TABLE_OWNER_PID_ALL,
                    0);

                if (result != 0)
                    return connections;

                int count = Marshal.ReadInt32(buffer);
                IntPtr rowPointer = IntPtr.Add(buffer, 4);

                int rowSize = Marshal.SizeOf<MIB_TCPROW_OWNER_PID>();

                for (int i = 0; i < count; i++)
                {
                    MIB_TCPROW_OWNER_PID row =
                        Marshal.PtrToStructure<MIB_TCPROW_OWNER_PID>(rowPointer);

                    int processId = (int)row.OwningPid;
                    string processName = "Unknown";

                    try
                    {
                        using Process process = Process.GetProcessById(processId);
                        processName = process.ProcessName;
                    }
                    catch
                    {
                        // Process may have exited or access may be denied.
                    }

                    NetworkConnection item = new()
                    {
                        LocalAddress = new IPAddress(row.LocalAddr).ToString(),
                        LocalPort = (ushort)IPAddress.NetworkToHostOrder((short)row.LocalPort),

                        RemoteAddress = new IPAddress(row.RemoteAddr).ToString(),
                        RemotePort = (ushort)IPAddress.NetworkToHostOrder((short)row.RemotePort),

                        State = ((TcpState)row.State).ToString(),

                        ProcessId = processId,
                        ProcessName = processName
                    };

                    connections.Add(item);

                    rowPointer = IntPtr.Add(rowPointer, rowSize);
                }
            }
            finally
            {
                Marshal.FreeHGlobal(buffer);
            }

            return connections;
        }
    }
}