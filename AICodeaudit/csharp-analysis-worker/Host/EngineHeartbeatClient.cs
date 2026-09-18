using System.Text;
using System.Text.Json;

namespace AICodeaudit.CsharpAnalysisWorker.Host;

public sealed class EngineHeartbeatClient
{
    private readonly HttpClient _http;
    private readonly string _serverUrl;
    private readonly string _token;
    private readonly int _port;
    private readonly string _bootId = Guid.NewGuid().ToString();
    private readonly string _hostname = Environment.MachineName;
    private int _fails;

    public EngineHeartbeatClient(HttpClient http, string serverUrl, string token, int port)
    {
        _http = http;
        _serverUrl = (serverUrl ?? "").Trim();
        _token = token ?? "";
        _port = port;
    }

    public static EngineHeartbeatClient FromEnv(HttpClient http)
    {
        var url = Environment.GetEnvironmentVariable("ENGINE_HEARTBEAT_SERVER_URL") ?? "";
        var token = Environment.GetEnvironmentVariable("ENGINE_HEARTBEAT_TOKEN") ?? "";
        var urls = Environment.GetEnvironmentVariable("CSHARP_WORKER_URL")
                   ?? Environment.GetEnvironmentVariable("ASPNETCORE_URLS")
                   ?? "http://0.0.0.0:18088";
        var port = 18088;
        var colon = urls.LastIndexOf(':');
        if (colon >= 0 && int.TryParse(urls[(colon + 1)..].TrimEnd('/'), out var parsed))
        {
            port = parsed;
        }
        return new EngineHeartbeatClient(http, url, token, port);
    }

    public bool HasServerUrl => _serverUrl.Length > 0;

    public Dictionary<string, object?> BuildPayload(bool shuttingDown)
    {
        return new Dictionary<string, object?>
        {
            ["engineCode"] = "CSHARP_SAST",
            ["instanceKey"] = _hostname + ":" + _port,
            ["bootId"] = _bootId,
            ["hostname"] = _hostname,
            ["port"] = _port,
            ["engineVersion"] = "csharp-analysis-worker",
            ["contractVersion"] = "worker-v1",
            ["advertisedUrl"] = "http://" + _hostname + ":" + _port,
            ["maxConcurrency"] = 1,
            ["activeRuns"] = 0,
            ["queueDepth"] = 0,
            ["shuttingDown"] = shuttingDown
        };
    }

    public async Task<bool> SendOnce(bool shuttingDown, CancellationToken cancellationToken = default)
    {
        if (!HasServerUrl)
        {
            return false;
        }
        try
        {
            var url = _serverUrl.TrimEnd('/') + "/internal/engine-heartbeat";
            using var req = new HttpRequestMessage(HttpMethod.Post, url);
            req.Content = new StringContent(JsonSerializer.Serialize(BuildPayload(shuttingDown)), Encoding.UTF8, "application/json");
            if (_token.Length > 0)
            {
                req.Headers.TryAddWithoutValidation("X-Heartbeat-Token", _token);
            }
            using var resp = await _http.SendAsync(req, cancellationToken).ConfigureAwait(false);
            if ((int)resp.StatusCode is >= 200 and < 300)
            {
                _fails = 0;
                return true;
            }
            RecordFail("HTTP " + (int)resp.StatusCode);
            return false;
        }
        catch (Exception ex)
        {
            RecordFail(ex.Message);
            return false;
        }
    }

    /// <summary>
    /// Next loop delay: jittered interval on success; ×2 per failure, capped at 60s.
    /// </summary>
    public TimeSpan NextDelay(int intervalSeconds)
    {
        var baseSeconds = Math.Max(5, intervalSeconds);
        if (_fails > 0)
        {
            var shift = Math.Min(_fails, 3);
            var backoff = baseSeconds * (1 << shift);
            return TimeSpan.FromSeconds(Math.Min(60, backoff));
        }
        var jitter = 0.8 + Random.Shared.NextDouble() * 0.4;
        return TimeSpan.FromSeconds(baseSeconds * jitter);
    }

    private void RecordFail(string message)
    {
        _fails++;
        if (_fails == 1 || _fails % 10 == 0)
        {
            Console.Error.WriteLine($"engine heartbeat failed ({_fails}) {message}");
        }
    }
}

public sealed class EngineHeartbeatService : IHostedService
{
    private readonly EngineHeartbeatClient _client;
    private CancellationTokenSource? _cts;
    private Task? _loop;

    public EngineHeartbeatService(IHostApplicationLifetime lifetime)
    {
        _client = EngineHeartbeatClient.FromEnv(new HttpClient { Timeout = TimeSpan.FromSeconds(5) });
        lifetime.ApplicationStopping.Register(() =>
        {
            try
            {
                _client.SendOnce(true).GetAwaiter().GetResult();
            }
            catch
            {
                // swallow — heartbeat must not block shutdown
            }
        });
    }

    public Task StartAsync(CancellationToken cancellationToken)
    {
        if (!_client.HasServerUrl)
        {
            Console.Error.WriteLine("ENGINE_HEARTBEAT_SERVER_URL empty; heartbeat client not started");
            return Task.CompletedTask;
        }
        _cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        _loop = Loop(_cts.Token);
        return Task.CompletedTask;
    }

    public async Task StopAsync(CancellationToken cancellationToken)
    {
        _cts?.Cancel();
        if (_loop != null)
        {
            try { await _loop.ConfigureAwait(false); } catch { /* ignore */ }
        }
    }

    private async Task Loop(CancellationToken token)
    {
        var interval = 15;
        if (int.TryParse(Environment.GetEnvironmentVariable("ENGINE_HEARTBEAT_INTERVAL_SECONDS"), out var parsed) && parsed > 0)
        {
            interval = parsed;
        }
        while (!token.IsCancellationRequested)
        {
            await _client.SendOnce(false, token).ConfigureAwait(false);
            var delay = _client.NextDelay(interval);
            try
            {
                await Task.Delay(delay, token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                return;
            }
        }
    }
}
