using System;
using System.Collections.Generic;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;

namespace CyberSecurityMonitor.Services
{
    public class OllamaService
    {
        private readonly HttpClient _httpClient = new()
        {
            Timeout = TimeSpan.FromMinutes(2)
        };

        private readonly List<Dictionary<string, string>> _messages = new();

        public async Task<string> SendMessageAsync(string message)
        {
            _messages.Add(new Dictionary<string, string>
            {
                ["role"] = "user",
                ["content"] = message
            });

            var requestData = new
            {
                model = "qwen2.5:1.5b",
                messages = _messages,
                stream = false
            };

            string json = JsonSerializer.Serialize(requestData);

            using var content = new StringContent(
                json,
                Encoding.UTF8,
                "application/json");

            using var response = await _httpClient.PostAsync(
                "http://localhost:11434/api/chat",
                content);

            string responseText = await response.Content.ReadAsStringAsync();

            response.EnsureSuccessStatusCode();

            using JsonDocument document = JsonDocument.Parse(responseText);

            string answer = document.RootElement
                .GetProperty("message")
                .GetProperty("content")
                .GetString() ?? "No response from AI.";

            _messages.Add(new Dictionary<string, string>
            {
                ["role"] = "assistant",
                ["content"] = answer
            });

            return answer;
        }

        public void ClearHistory()
        {
            _messages.Clear();
        }
    }
}
