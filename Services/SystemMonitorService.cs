using System;
using System.Diagnostics;
using System.Runtime.InteropServices;

namespace CyberSecurityMonitor.Services
{
    public class SystemMonitorService
    {
        public SystemInfo GetSystemInfo()
        {
            int processCount = 0;

            Process[] processes = Process.GetProcesses();

            foreach (Process process in processes)
            {
                processCount++;

                process.Dispose();
            }

            TimeSpan uptime = TimeSpan.FromMilliseconds(
                Environment.TickCount64
            );

            return new SystemInfo
            {
                ComputerName = Environment.MachineName,
                UserName = Environment.UserName,
                OperatingSystem = RuntimeInformation.OSDescription,
                ProcessCount = processCount,
                Uptime = $"{uptime.Days} days, {uptime.Hours} hours, {uptime.Minutes} minutes"
            };
        }
    }

    public class SystemInfo
    {
        public string ComputerName { get; set; } = "";
        public string UserName { get; set; } = "";
        public string OperatingSystem { get; set; } = "";
        public int ProcessCount { get; set; }
        public string Uptime { get; set; } = "";
    }
}
