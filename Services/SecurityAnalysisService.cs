using CyberSecurityMonitor.Models;
using System.Collections.Generic;
using System.Linq;
using System.Net;

namespace CyberSecurityMonitor.Services
{
    public class SecurityAnalysisService
    {
        private readonly int[] suspiciousPorts =
        {
            23, 2323, 4444, 5555, 31337
        };

        public List<SecurityFinding> AnalyzeConnections(
            List<NetworkConnection> connections)
        {
            List<SecurityFinding> findings = new();

            var establishedConnections = connections
                .Where(c => c.State == "Established")
                .Where(c => !IsLocalOrUnspecified(c.RemoteAddress))
                .ToList();

            foreach (var connection in establishedConnections)
            {
                
                if (connection.ProcessName == "Unknown")
                {
                    findings.Add(new SecurityFinding
                    {
                        Severity = "Medium",
                        Title = "Unknown Process",
                        Description = "Could not identify the process owning this connection.",
                        ProcessName = connection.ProcessName,
                        ProcessId = connection.ProcessId,
                        RemoteAddress = connection.RemoteAddress,
                        RemotePort = connection.RemotePort
                    });
                }

                
                if (suspiciousPorts.Contains(connection.RemotePort))
                {
                    findings.Add(new SecurityFinding
                    {
                        Severity = "Medium",
                        Title = "Unusual Remote Port",
                        Description = $"Connection uses unusual port {connection.RemotePort}. Further investigation is recommended.",
                        ProcessName = connection.ProcessName,
                        ProcessId = connection.ProcessId,
                        RemoteAddress = connection.RemoteAddress,
                        RemotePort = connection.RemotePort
                    });
                }
            }

           
            var processGroups = establishedConnections
                .GroupBy(c => c.ProcessId);

            foreach (var group in processGroups)
            {
                if (group.Count() > 20)
                {
                    var process = group.First();

                    findings.Add(new SecurityFinding
                    {
                        Severity = "Low",
                        Title = "High Connection Count",
                        Description = $"Process has {group.Count()} established connections.",
                        ProcessName = process.ProcessName,
                        ProcessId = process.ProcessId,
                        RemoteAddress = process.RemoteAddress,
                        RemotePort = process.RemotePort
                    });
                }
            }

            return findings;
        }

        private bool IsLocalOrUnspecified(string address)
        {
            if (!IPAddress.TryParse(address, out IPAddress? ip))
                return true;

            if (IPAddress.IsLoopback(ip))
                return true;

            if (ip.Equals(IPAddress.Any) ||
                ip.Equals(IPAddress.IPv6Any))
                return true;

            return false;
        }
    }
}
