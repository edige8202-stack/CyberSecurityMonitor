using System;
using System.Collections.Generic;
using System.Diagnostics;
using CyberSecurityMonitor.Models;

namespace CyberSecurityMonitor.Services
{
    public class FirewallService
    {
        public List<FirewallStatus> GetFirewallStatus()
        {
            List<FirewallStatus> statuses = new();

            ProcessStartInfo startInfo = new()
            {
                FileName = "powershell.exe",
                Arguments = "-NoProfile -NonInteractive -Command \"Get-NetFirewallProfile | ForEach-Object { Write-Output ($_.Name + '|' + $_.Enabled) }\"",
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true
            };

            using Process process = Process.Start(startInfo)!;

            string output = process.StandardOutput.ReadToEnd();
            process.WaitForExit();

            foreach (string line in output.Split(
                new[] { '\r', '\n' },
                StringSplitOptions.RemoveEmptyEntries))
            {
                string[] parts = line.Split('|');

                if (parts.Length != 2)
                    continue;

                string state = parts[1].Trim().Equals(
                    "True",
                    StringComparison.OrdinalIgnoreCase)
                    ? "Enabled"
                    : parts[1].Trim().Equals(
                        "False",
                        StringComparison.OrdinalIgnoreCase)
                        ? "Disabled"
                        : "Unknown";

                statuses.Add(new FirewallStatus
                {
                    ProfileName = parts[0].Trim(),
                    State = state
                });
            }

            return statuses;
        }
    }
}
