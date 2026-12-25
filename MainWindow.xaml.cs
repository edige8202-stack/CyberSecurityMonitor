using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;

using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Shapes;
using System.Windows.Threading;

using Microsoft.Win32;

using CyberSecurityMonitor.Services;

namespace CyberSecurityMonitor
{
    public partial class MainWindow : Window
    {
        // Service

        private readonly SystemMonitorService _systemMonitorService = new();
        private readonly NetworkMonitorService _networkMonitorService = new();
        private readonly FirewallService _firewallService = new();
        private readonly SecurityAnalysisService _securityAnalysisService = new();
        private readonly OllamaService _ollamaService = new();
        private readonly NetworkTrafficService _networkTrafficService = new();


        // Dashboard

        private bool _dashboardIsRefreshing = false;


        // Network traffic

        private DispatcherTimer _trafficTimer;

        private long _previousReceived;
        private long _previousSent;
        private DateTime _previousTrafficTime;

        private readonly List<double> _downloadHistory = new();
        private readonly List<double> _uploadHistory = new();

        private const int MaxTrafficSamples = 30;

        private double _downloadPeak;
        private double _uploadPeak;

        private double _downloadTotal;
        private double _uploadTotal;

        private int _trafficSampleCount;


        // Security report

        private string _currentReport = string.Empty;


        // Конструктор

        public MainWindow()
        {
            InitializeComponent();

            // Navigation
            UpdateNavigation("Dashboard");

            // Window events
            Loaded += Window_Loaded;

            // Redraw chart when its size changes
            TrafficChartCanvas.SizeChanged += (s, e) =>
            {
                DrawTrafficChart();
            };

            // Network traffic timer
            _trafficTimer = new DispatcherTimer
            {
                Interval = TimeSpan.FromSeconds(1)
            };

            _trafficTimer.Tick += (s, e) => UpdateNetworkTraffic();
            _trafficTimer.Start();
        }


        // AI chat

        private async void SendChat_Click(object sender, RoutedEventArgs e)
        {
            await SendChatMessageAsync();
        }

        private async void ChatInput_KeyDown(object sender, KeyEventArgs e)
        {
            if (e.Key == Key.Enter)
            {
                e.Handled = true;
                await SendChatMessageAsync();
            }
        }

        private async Task SendChatMessageAsync()
        {
            string message = ChatInput.Text.Trim();

            if (string.IsNullOrWhiteSpace(message))
                return;

            ChatInput.Clear();
            SendChatButton.IsEnabled = false;

            AddChatMessage(message, true);

            TextBlock responseText = AddChatMessage("Thinking...", false);

            try
            {
                string answer;

                string normalizedMessage = message.ToLowerInvariant();

                bool analyzePc =
                    normalizedMessage.Contains("analyze my pc") ||
                    normalizedMessage.Contains("analyze my computer") ||
                    normalizedMessage.Contains("проанализируй мой пк") ||
                    normalizedMessage.Contains("проанализируй пк") ||
                    normalizedMessage.Contains("проверь мой пк") ||
                    normalizedMessage.Contains("проверь компьютер") ||
                    normalizedMessage.Contains("анализ компьютера") ||
                    normalizedMessage.Contains("анализ пк");

                if (analyzePc)
                {
                    responseText.Text = "Collecting system information...";

                    string systemData = await Task.Run(() =>
                    {
                        var systemInfo = _systemMonitorService.GetSystemInfo();

                        var connections =
                            _networkMonitorService.GetActiveConnections();

                        var firewall =
                            _firewallService.GetFirewallStatus();

                        var findings =
                            _securityAnalysisService.AnalyzeConnections(connections);

                        var data = new
                        {
                            System = systemInfo,
                            NetworkConnections = connections,
                            FirewallProfiles = firewall,
                            SecurityFindings = findings
                        };

                        return JsonSerializer.Serialize(
                            data,
                            new JsonSerializerOptions
                            {
                                WriteIndented = true
                            });
                    });

                    responseText.Text = "Sending system data to AI...";

                    string prompt = $"""
Ты — локальный AI-ассистент по кибербезопасности Windows.

Тебе переданы реальные данные, собранные C#-программой
с компьютера пользователя.

ТВОЯ ЗАДАЧА:
Провести технический анализ предоставленных данных
и составить понятный отчёт на русском языке.

ДАННЫЕ КОМПЬЮТЕРА:
{systemData}

ПРАВИЛА АНАЛИЗА:

1. SYSTEM INFORMATION
- Проанализируй информацию об операционной системе.
- Укажи количество запущенных процессов, если оно присутствует.
- Не придумывай загрузку CPU, RAM или другие показатели,
  если их нет в данных.

2. NETWORK CONNECTIONS
- Анализируй каждое доступное сетевое соединение.
- Учитывай Local IP, Remote IP, порты, State,
  Process Name и PID, если эти поля присутствуют.
- Обращай внимание на необычные соединения.
- Не объявляй IP-адрес опасным только потому,
  что он неизвестен.

3. FIREWALL
- Проверь состояние каждого профиля Windows Firewall.
- Domain, Private и Public — это названия профилей Firewall.
- Enabled означает, что профиль включён.
- Disabled означает, что профиль выключен.
- Не путай профили Firewall с процессами,
  сетевыми соединениями или временем работы.

4. SECURITY FINDINGS
- Изучи найденные программой проблемы.
- Объясни, почему каждая проблема заслуживает внимания.
- Не представляй предварительные подозрения как доказанные угрозы.

5. CONCLUSIONS
- Разделяй подтверждённые факты и предположения.
- Не называй процесс вирусом без достаточных доказательств.
- Не выдумывай IP-адреса, PID, порты и показатели.
- Если данных недостаточно, прямо сообщи об этом.
- Не рекомендуй опасные изменения системных настроек.

ФОРМАТ ОТЧЁТА:

1. Общий статус компьютера
2. Системная информация
3. Анализ сетевых соединений
4. Состояние Windows Firewall
5. Обнаруженные проблемы
6. Рекомендации

В конце дай общую оценку:
- LOW RISK
- MEDIUM RISK
- HIGH RISK

Объясни, на основании каких конкретных данных
ты выбрал эту оценку.

ВАЖНО:
Если данных недостаточно для оценки, так и напиши.
Не выдумывай результаты проверки.

Отвечай на русском языке.
""";

                    answer = await _ollamaService.SendMessageAsync(prompt);
                }
                else
                {
                    answer = await _ollamaService.SendMessageAsync(message);
                }

                responseText.Text = answer;
            }
            catch (HttpRequestException)
            {
                responseText.Text =
                    "Cannot connect to Ollama. Please start Ollama and try again.";
            }
            catch (TaskCanceledException)
            {
                responseText.Text =
                    "The AI response took too long. Please try again.";
            }
            catch (Exception ex)
            {
                responseText.Text = "AI error: " + ex.Message;
            }
            finally
            {
                SendChatButton.IsEnabled = true;
                ChatInput.Focus();
                ChatScrollViewer.ScrollToEnd();
            }
        }

        private TextBlock AddChatMessage(string message, bool isUser)
        {
            TextBlock textBlock = new TextBlock
            {
                Text = message,
                Foreground = isUser ? Brushes.White : Brushes.LightGray,
                FontSize = 12,
                TextWrapping = TextWrapping.Wrap
            };

            Border bubble = new Border
            {
                Background = isUser
                    ? new SolidColorBrush(Color.FromRgb(79, 70, 229))
                    : new SolidColorBrush(Color.FromRgb(27, 41, 66)),

                CornerRadius = new CornerRadius(10),
                Padding = new Thickness(12),

                Margin = new Thickness(
                    isUser ? 35 : 0,
                    0,
                    isUser ? 0 : 20,
                    10),

                HorizontalAlignment = isUser
                    ? HorizontalAlignment.Right
                    : HorizontalAlignment.Left,

                Child = textBlock
            };

            ChatMessagesPanel.Children.Add(bubble);
            ChatScrollViewer.ScrollToEnd();

            return textBlock;
        }


        // Security analysis

        private void ShowSecurityAnalysis_Click(
            object sender, RoutedEventArgs e)
        {
            DashboardContent.Visibility = Visibility.Collapsed;
            NetworkContent.Visibility = Visibility.Collapsed;
            FirewallContent.Visibility = Visibility.Collapsed;
            SecurityAnalysisContent.Visibility = Visibility.Visible;
            SecurityReportContent.Visibility = Visibility.Collapsed;

            UpdateNavigation("SecurityAnalysis");
        }

        private async void RunSecurityAnalysis_Click(
            object sender, RoutedEventArgs e)
        {
            RunScanButton.IsEnabled = false;
            ScanProgressBar.Visibility = Visibility.Visible;

            ScanLogList.Items.Clear();
            SecurityFindingsDataGrid.ItemsSource = null;

            ConnectionsScannedText.Text = "0";
            ProcessesScannedText.Text = "0";
            FindingsCountText.Text = "0";

            try
            {
                AnalysisStatusText.Text = "Initializing scanner...";
                AddScanLog("Security scanner initialized.");

                AnalysisStatusText.Text = "Collecting TCP connections...";
                AddScanLog("Collecting active TCP connections...");

                var connections = await Task.Run(() =>
                    _networkMonitorService.GetActiveConnections());

                ConnectionsScannedText.Text =
                    connections.Count.ToString();

                ProcessesScannedText.Text =
                    connections.Select(c => c.ProcessId)
                               .Distinct()
                               .Count()
                               .ToString();

                AddScanLog(
                    $"Collected {connections.Count} TCP connections.");

                AnalysisStatusText.Text = "Analyzing network activity...";
                AddScanLog("Analyzing network activity...");

                var findings = await Task.Run(() =>
                    _securityAnalysisService.AnalyzeConnections(connections));

                FindingsCountText.Text = findings.Count.ToString();
                SecurityFindingsDataGrid.ItemsSource = findings;

                AddScanLog(
                    $"Analysis completed. Findings: {findings.Count}");

                AnalysisStatusText.Text =
                    $"Scan complete | {connections.Count} connections | {findings.Count} findings";

                AddScanLog("Security scan completed successfully.");
            }
            catch (Exception ex)
            {
                AnalysisStatusText.Text = "Scan failed.";
                AddScanLog("ERROR: " + ex.Message);
            }
            finally
            {
                ScanProgressBar.Visibility = Visibility.Collapsed;
                RunScanButton.IsEnabled = true;
            }
        }

        private void AddScanLog(string message)
        {
            string logEntry = $"[{DateTime.Now:HH:mm:ss}]  {message}";

            ScanLogList.Items.Add(logEntry);

            ScanLogList.ScrollIntoView(
                ScanLogList.Items[ScanLogList.Items.Count - 1]);
        }


        // FIREWALL

        private async void CheckFirewall_Click(
            object sender, RoutedEventArgs e)
        {
            FirewallStatusText.Text = "Checking...";

            var statuses = await Task.Run(() =>
                _firewallService.GetFirewallStatus());

            bool allEnabled = statuses.Count == 3 &&
                statuses.All(status => status.State == "Enabled");

            FirewallStatusText.Text = allEnabled
                ? "Protected"
                : "Check required";
        }

        private void CheckFirewallPage_Click(
            object sender, RoutedEventArgs e)
        {
            var statuses = _firewallService.GetFirewallStatus();

            FirewallDataGrid.ItemsSource = statuses;

            bool allEnabled = statuses.Count == 3 &&
                statuses.All(status => status.State == "Enabled");

            FirewallStatusText.Text = allEnabled
                ? "Protected"
                : "Check required";
        }

        private void ShowFirewall_Click(
            object sender, RoutedEventArgs e)
        {
            DashboardContent.Visibility = Visibility.Collapsed;
            NetworkContent.Visibility = Visibility.Collapsed;
            FirewallContent.Visibility = Visibility.Visible;
            SecurityAnalysisContent.Visibility = Visibility.Collapsed;
            SecurityReportContent.Visibility = Visibility.Collapsed;

            UpdateNavigation("Firewall");
        }


        // Security report
        private void ShowSecurityReport_Click(
            object sender, RoutedEventArgs e)
        {
            DashboardContent.Visibility = Visibility.Collapsed;
            NetworkContent.Visibility = Visibility.Collapsed;
            FirewallContent.Visibility = Visibility.Collapsed;
            SecurityAnalysisContent.Visibility = Visibility.Collapsed;
            SecurityReportContent.Visibility = Visibility.Visible;

            UpdateNavigation("SecurityReport");
        }

        private async void GenerateReport_Click(
            object sender, RoutedEventArgs e)
        {
            ReportStatusText.Text = "Collecting system information...";
            ExportReportButton.IsEnabled = false;
            _currentReport = string.Empty;

            try
            {
                string report = await Task.Run(() =>
                {
                    var systemInfo = _systemMonitorService.GetSystemInfo();
                    var connections = _networkMonitorService.GetActiveConnections();
                    var firewall = _firewallService.GetFirewallStatus();

                    var findings =
                        _securityAnalysisService.AnalyzeConnections(connections);

                    StringBuilder sb = new StringBuilder();

                    sb.AppendLine("========================================");
                    sb.AppendLine("       CYBER SECURITY MONITOR");
                    sb.AppendLine("             SECURITY REPORT");
                    sb.AppendLine("========================================");
                    sb.AppendLine();

                    sb.AppendLine($"Generated: {DateTime.Now}");
                    sb.AppendLine();

                    // SYSTEM INFORMATION

                    sb.AppendLine("1. SYSTEM INFORMATION");
                    sb.AppendLine("----------------------------------------");
                    sb.AppendLine($"Computer: {systemInfo.ComputerName}");
                    sb.AppendLine($"User: {systemInfo.UserName}");
                    sb.AppendLine($"Operating System: {systemInfo.OperatingSystem}");
                    sb.AppendLine($"Running Processes: {systemInfo.ProcessCount}");
                    sb.AppendLine($"System Uptime: {systemInfo.Uptime}");
                    sb.AppendLine();

                    // NETWORK ANALYSIS

                    sb.AppendLine("2. NETWORK ANALYSIS");
                    sb.AppendLine("----------------------------------------");
                    sb.AppendLine($"Active TCP Connections: {connections.Count}");
                    sb.AppendLine();

                    foreach (var connection in connections)
                    {
                        sb.AppendLine(
                            $"{connection.LocalAddress}:{connection.LocalPort} -> " +
                            $"{connection.RemoteAddress}:{connection.RemotePort}");

                        sb.AppendLine($"State: {connection.State}");
                        sb.AppendLine(
                            $"Process: {connection.ProcessName} (PID: {connection.ProcessId})");

                        sb.AppendLine();
                    }

                    // FIREWALL

                    sb.AppendLine("3. WINDOWS FIREWALL");
                    sb.AppendLine("----------------------------------------");

                    foreach (var profile in firewall)
                    {
                        sb.AppendLine($"{profile.ProfileName}: {profile.State}");
                    }

                    bool allEnabled = firewall.Count == 3 &&
                        firewall.All(p => p.State == "Enabled");

                    sb.AppendLine();

                    sb.AppendLine(allEnabled
                        ? "Firewall status: All profiles are enabled."
                        : "Firewall status: One or more profiles require attention.");

                    sb.AppendLine();

                    // Результаты поиска угроз

                    sb.AppendLine("4. SECURITY FINDINGS");
                    sb.AppendLine("----------------------------------------");
                    sb.AppendLine($"Total findings: {findings.Count}");
                    sb.AppendLine();

                    if (findings.Count == 0)
                    {
                        sb.AppendLine(
                            "No findings were detected by the current analysis rules.");
                    }
                    else
                    {
                        foreach (var finding in findings)
                        {
                            sb.AppendLine($"Severity: {finding.Severity}");
                            sb.AppendLine($"Title: {finding.Title}");
                            sb.AppendLine($"Description: {finding.Description}");
                            sb.AppendLine($"Process: {finding.ProcessName}");
                            sb.AppendLine($"PID: {finding.ProcessId}");
                            sb.AppendLine($"Remote Address: {finding.RemoteAddress}");
                            sb.AppendLine($"Remote Port: {finding.RemotePort}");
                            sb.AppendLine();
                        }
                    }

                    // Краткое содержание

                    sb.AppendLine("5. SUMMARY");
                    sb.AppendLine("----------------------------------------");
                    sb.AppendLine($"System processes: {systemInfo.ProcessCount}");
                    sb.AppendLine($"Network connections: {connections.Count}");
                    sb.AppendLine($"Security findings: {findings.Count}");

                    sb.AppendLine(
                        $"Firewall profiles enabled: {firewall.Count(p => p.State == "Enabled")}/3");

                    sb.AppendLine();

                    sb.AppendLine("IMPORTANT:");
                    sb.AppendLine("This report is based on system information,");
                    sb.AppendLine("TCP connections and the application's analysis rules.");
                    sb.AppendLine("It is not a full antivirus or malware scan.");

                    return sb.ToString();
                });

                _currentReport = report;
                ReportTextBox.Text = report;

                ExportReportButton.IsEnabled = true;
                ReportStatusText.Text = "Report generated successfully.";
            }
            catch (Exception ex)
            {
                ReportStatusText.Text = "Report generation failed.";
                ReportTextBox.Text = "Error: " + ex.Message;
            }
        }

        private void ExportReport_Click(
            object sender, RoutedEventArgs e)
        {
            if (string.IsNullOrWhiteSpace(_currentReport))
                return;

            SaveFileDialog dialog = new SaveFileDialog
            {
                Filter = "Text files (*.txt)|*.txt",
                FileName = $"SecurityReport_{DateTime.Now:yyyyMMdd_HHmmss}.txt"
            };

            if (dialog.ShowDialog() == true)
            {
                File.WriteAllText(
                    dialog.FileName,
                    _currentReport,
                    Encoding.UTF8);

                ReportStatusText.Text = "Report exported successfully.";
            }
        }


        // Системная информация

        private async void Window_Loaded(
            object sender, RoutedEventArgs e)
        {
            await RefreshDashboardAsync();
        }

        private async void RefreshSystemInfo_Click(
            object sender, RoutedEventArgs e)
        {
            await RefreshDashboardAsync();
        }

        private async Task RefreshDashboardAsync()
        {
            if (_dashboardIsRefreshing)
                return;

            _dashboardIsRefreshing = true;

            try
            {
                var data = await Task.Run(() =>
                {
                    var systemInfo = _systemMonitorService.GetSystemInfo();

                    var connections =
                        _networkMonitorService.GetActiveConnections();

                    var firewall =
                        _firewallService.GetFirewallStatus();

                    var findings =
                        _securityAnalysisService.AnalyzeConnections(connections);

                    return (
                        SystemInfo: systemInfo,
                        Connections: connections,
                        Firewall: firewall,
                        Findings: findings
                    );
                });

                // SYSTEM INFORMATION

                ComputerNameText.Text =
                    $"Computer: {data.SystemInfo.ComputerName}";

                UserNameText.Text =
                    $"User: {data.SystemInfo.UserName}";

                OperatingSystemText.Text =
                    $"OS: {data.SystemInfo.OperatingSystem}";

                ProcessCountText.Text =
                    $"Running processes: {data.SystemInfo.ProcessCount}";

                UptimeText.Text =
                    $"System uptime: {data.SystemInfo.Uptime}";

                DashboardProcessCountText.Text =
                    data.SystemInfo.ProcessCount.ToString();

                // NETWORK

                NetworkStatusText.Text =
                    data.Connections.Count.ToString();

                // FIREWALL

                int enabledProfiles = data.Firewall.Count(
                    p => p.State == "Enabled");

                FirewallStatusText.Text =
                    $"{enabledProfiles}/3";

                // счетчик security

                int score = 100;

                if (enabledProfiles < 3)
                    score -= 25;

                score -= Math.Min(data.Findings.Count * 10, 50);

                score = Math.Max(0, score);

                SecurityScoreText.Text = score.ToString();
                SecurityScoreBar.Value = score;

                if (score >= 80)
                {
                    SecurityScoreText.Foreground = Brushes.LightGreen;
                    SecurityScoreBar.Foreground = Brushes.LightGreen;
                }
                else if (score >= 50)
                {
                    SecurityScoreText.Foreground = Brushes.Orange;
                    SecurityScoreBar.Foreground = Brushes.Orange;
                }
                else
                {
                    SecurityScoreText.Foreground = Brushes.IndianRed;
                    SecurityScoreBar.Foreground = Brushes.IndianRed;
                }

                // активности

                AddDashboardActivity(
                    $"System information collected: {data.SystemInfo.ProcessCount} processes");

                AddDashboardActivity(
                    $"Network scan completed: {data.Connections.Count} TCP connections");

                AddDashboardActivity(
                    $"Firewall check completed: {enabledProfiles}/3 profiles enabled");

                AddDashboardActivity(
                    $"Security analysis completed: {data.Findings.Count} findings");
            }
            catch (Exception ex)
            {
                AddDashboardActivity(
                    "Dashboard update failed: " + ex.Message);

                MessageBox.Show(
                    ex.Message,
                    "Dashboard Error",
                    MessageBoxButton.OK,
                    MessageBoxImage.Warning);
            }
            finally
            {
                _dashboardIsRefreshing = false;
            }
        }

        private void AddDashboardActivity(string message)
        {
            string entry = $"[{DateTime.Now:HH:mm:ss}]  {message}";

            DashboardActivityList.Items.Insert(0, entry);

            // Оставить только последние 8 записей

            while (DashboardActivityList.Items.Count > 8)
            {
                DashboardActivityList.Items.RemoveAt(
                    DashboardActivityList.Items.Count - 1);
            }
        }


        // network monitor

        private void ShowNetworkMonitor_Click(
            object sender, RoutedEventArgs e)
        {
            DashboardContent.Visibility = Visibility.Collapsed;
            NetworkContent.Visibility = Visibility.Visible;
            FirewallContent.Visibility = Visibility.Collapsed;
            SecurityAnalysisContent.Visibility = Visibility.Collapsed;
            SecurityReportContent.Visibility = Visibility.Collapsed;

            UpdateNavigation("Network");
        }

        private void RefreshNetworkConnections_Click(
            object sender, RoutedEventArgs e)
        {
            RefreshNetworkConnections();
        }

        private void RefreshNetworkConnections()
        {
            var connections =
                _networkMonitorService.GetActiveConnections();

            ConnectionsDataGrid.ItemsSource = connections;

            NetworkStatusText.Text =
                $"{connections.Count} TCP connections";
        }

        private void UpdateNetworkTraffic()
        {
            var traffic = _networkTrafficService.GetTraffic();

            if (_previousTrafficTime != DateTime.MinValue)
            {
                double seconds =
                    (DateTime.Now - _previousTrafficTime).TotalSeconds;

                if (seconds > 0)
                {
                    double downloadSpeed = Math.Max(
                        0,
                        (traffic.Received - _previousReceived) /
                        seconds / 1024 / 1024
                    );

                    double uploadSpeed = Math.Max(
                        0,
                        (traffic.Sent - _previousSent) /
                        seconds / 1024 / 1024
                    );

                    // Текущая скорость

                    DownloadSpeedText.Text =
                        $"{downloadSpeed:F2} MB/s";

                    UploadSpeedText.Text =
                        $"{uploadSpeed:F2} MB/s";

                    // Сохранить историю

                    _downloadHistory.Add(downloadSpeed);
                    _uploadHistory.Add(uploadSpeed);

                    if (_downloadHistory.Count > MaxTrafficSamples)
                    {
                        _downloadHistory.RemoveAt(0);
                        _uploadHistory.RemoveAt(0);
                    }

                    // Макс. скорость

                    _downloadPeak = Math.Max(
                        _downloadPeak,
                        downloadSpeed);

                    _uploadPeak = Math.Max(
                        _uploadPeak,
                        uploadSpeed);

                    // Средник вычисления

                    _downloadTotal += downloadSpeed;
                    _uploadTotal += uploadSpeed;

                    _trafficSampleCount++;

                    // ГРАФА

                    DrawTrafficChart();
                }
            }

            // СОХРАНИТЬ ТЕКУЩИЕ СЧЕТЧИКИ

            _previousReceived = traffic.Received;
            _previousSent = traffic.Sent;
            _previousTrafficTime = DateTime.Now;
        }

        private void DrawTrafficChart()
        {
            TrafficChartCanvas.Children.Clear();

            double width = TrafficChartCanvas.ActualWidth;
            double height = TrafficChartCanvas.ActualHeight;


            if (width <= 0 || height <= 0)
                return;


            if (_downloadHistory.Count < 2)
                return;

            double maxSpeed = Math.Max(
                0.1,
                Math.Max(
                    _downloadHistory.Max(),
                    _uploadHistory.Max()
                )
            );

            PointCollection downloadPoints = new();
            PointCollection uploadPoints = new();

            // Сгенерировать точки графика

            for (int i = 0; i < _downloadHistory.Count; i++)
            {
                double x =
                    i * width / (_downloadHistory.Count - 1);

                double downloadY =
                    height -
                    (_downloadHistory[i] / maxSpeed * (height - 10)) - 5;

                double uploadY =
                    height -
                    (_uploadHistory[i] / maxSpeed * (height - 10)) - 5;

                downloadPoints.Add(new Point(x, downloadY));
                uploadPoints.Add(new Point(x, uploadY));
            }

            // DOWNLOAD

            Polyline downloadLine = new()
            {
                Points = downloadPoints,
                Stroke = Brushes.LightGreen,
                StrokeThickness = 2
            };

            // UPLOAD

            Polyline uploadLine = new()
            {
                Points = uploadPoints,
                Stroke = Brushes.DodgerBlue,
                StrokeThickness = 2
            };

            TrafficChartCanvas.Children.Add(downloadLine);
            TrafficChartCanvas.Children.Add(uploadLine);
        }


        // НАВИГАЦИЯ

        private void ShowDashboard_Click(
            object sender, RoutedEventArgs e)
        {
            DashboardContent.Visibility = Visibility.Visible;
            NetworkContent.Visibility = Visibility.Collapsed;
            FirewallContent.Visibility = Visibility.Collapsed;
            SecurityAnalysisContent.Visibility = Visibility.Collapsed;
            SecurityReportContent.Visibility = Visibility.Collapsed;

            UpdateNavigation("Dashboard");
        }

        private void UpdateNavigation(string activePage)
        {
            // Обновление кнопок дл навигации

            DashboardButton.Background = Brushes.Transparent;
            DashboardButton.Foreground = Brushes.LightGray;

            NetworkButton.Background = Brushes.Transparent;
            NetworkButton.Foreground = Brushes.LightGray;

            FirewallButton.Background = Brushes.Transparent;
            FirewallButton.Foreground = Brushes.LightGray;

            SecurityAnalysisButton.Background = Brushes.Transparent;
            SecurityAnalysisButton.Foreground = Brushes.LightGray;

            SecurityReportButton.Background = Brushes.Transparent;
            SecurityReportButton.Foreground = Brushes.LightGray;

            // Выбор активной кнопки

            Button activeButton = activePage switch
            {
                "Dashboard" => DashboardButton,
                "Network" => NetworkButton,
                "Firewall" => FirewallButton,
                "SecurityReport" => SecurityReportButton,
                "SecurityAnalysis" => SecurityAnalysisButton,
                _ => DashboardButton
            };

            activeButton.Background =
                new SolidColorBrush(Color.FromRgb(37, 99, 235));

            activeButton.Foreground = Brushes.White;
        }
    }
}
