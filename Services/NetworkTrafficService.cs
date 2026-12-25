using System.Linq;
using System.Net.NetworkInformation;

namespace CyberSecurityMonitor.Services
{
    public class NetworkTrafficService
    {
        public (long Received, long Sent) GetTraffic()
        {
            long received = 0;
            long sent = 0;

            foreach (var adapter in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (adapter.OperationalStatus != OperationalStatus.Up)
                    continue;

                if (adapter.NetworkInterfaceType == NetworkInterfaceType.Loopback ||
                    adapter.NetworkInterfaceType == NetworkInterfaceType.Tunnel)
                    continue;

                var stats = adapter.GetIPv4Statistics();

                received += stats.BytesReceived;
                sent += stats.BytesSent;
            }

            return (received, sent);
        }
    }
}
