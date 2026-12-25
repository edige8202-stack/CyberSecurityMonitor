namespace CyberSecurityMonitor.Models
{
    public class SecurityFinding
    {
        public string Severity { get; set; } = string.Empty;

        public string Title { get; set; } = string.Empty;

        public string Description { get; set; } = string.Empty;

        public string ProcessName { get; set; } = string.Empty;

        public int ProcessId { get; set; }

        public string RemoteAddress { get; set; } = string.Empty;

        public int RemotePort { get; set; }
    }
}
