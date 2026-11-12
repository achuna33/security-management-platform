using System.Text;
using System.Text.Json;

namespace AICodeaudit.CsharpAnalysisWorker.Host;

public sealed class EngineHeartbeatClient
{
    private readonly HttpClient _http;
    private readonly string _serverUrl;
    private readonly string _token;
    private readonly string _instanceSecret;
    private readonly int _port;
    private readonly string _bootId = Guid.NewGuid().ToString();
    private readonly string _hostname = Environment.MachineName;
    private int _fails;
    // 累计口径（存活监控盲区修复）：连续计数成功即清零，散发性失败在日志里永远
    // 显示 (1)；累计数与最近成功时间随 payload.meta 上报，服务端可见通道抖动。
    private int _totalFails;
    private long _lastOkEpochMs;

    public EngineHeartbeatClient(HttpClient http, string serverUrl, string token, int port)
        : this(http, serverUrl, token, "", port)
    {
    }

    public EngineHeartbeatClient(HttpClient http, string serverUrl, string token, string instanceSecret, int port)
    {
        _http = http;
        _serverUrl = (serverUrl ?? "").Trim();
        _token = token ?? "";
        _instanceSecret = (instanceSecret ?? "").Trim();
        _port = port;
    }

    public static EngineHeartbeatClient FromEnv(HttpClient http)
    {
        var url = Environment.GetEnvironmentVariable("ENGINE_HEARTBEAT_SERVER_URL") ?? "";
        var token = Environment.GetEnvironmentVariable("ENGINE_HEARTBEAT_TOKEN") ?? "";
        // 安装命令接入的实例密钥（ADR-8）：服务端绑定后必须随心跳携带
        var secret = Environment.GetEnvironmentVariable("ENGINE_HEARTBEAT_INSTANCE_SECRET") ?? "";
        var urls = Environment.GetEnvironmentVariable("CSHARP_WORKER_URL")
                   ?? Environment.GetEnvironmentVariable("ASPNETCORE_URLS")
                   ?? "http://0.0.0.0:18088";
        var port = 18088;
        var colon = urls.LastIndexOf(':');
        if (colon >= 0 && int.TryParse(urls[(colon + 1)..].TrimEnd('/'), out var parsed))
        {
            port = parsed;
        }
        return new EngineHeartbeatClient(http, url, token, secret, port);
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
            ["shuttingDown"] = shuttingDown,
            ["meta"] = new Dictionary<string, object?>
            {
                ["hbFailsStreak"] = _fails,
                ["hbFailsTotal"] = _totalFails,
                ["hbLastOkEpochMs"] = _lastOkEpochMs
            }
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
            if (_instanceSecret.Length > 0)
            {
                req.Headers.TryAddWithoutValidation("X-Heartbeat-Instance-Secret", _instanceSecret);
            }
            using var resp = await _http.SendAsync(req, cancellationToken).ConfigureAwait(false);
            if ((int)resp.StatusCode is >= 200 and < 300)
            {
                _fails = 0;
                _lastOkEpochMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
                return true;
            }
            RecordFail("HTTP " + (int)resp.StatusCode);
            return false;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            // 关停取消不是通道故障，不计入失败统计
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
        _totalFails++;
        if (_fails == 1 || _fails % 10 == 0)
        {
            var lastOk = _lastOkEpochMs == 0
                ? "never"
                : (DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() - _lastOkEpochMs) / 1000 + "s ago";
            Console.Error.WriteLine($"engine heartbeat failed (streak={_fails} total={_totalFails} lastOk={lastOk}) {message}");
        }
    }
}

public sealed class EngineHeartbeatService : IHostedService
{
    private readonly EngineHeartbeatClient _client;
    private CancellationTokenSource? _cts;
    private Task? _loop;

    public EngineHeartbeatService()
    {
        _client = EngineHeartbeatClient.FromEnv(new HttpClient { Timeout = TimeSpan.FromSeconds(5) });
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
        // 先等循环退出（含 in-flight 的 normal 心跳落地），再发末次心跳：
        // 若 shutdown 心跳先于 in-flight normal 心跳到达，服务端会把它翻回 ONLINE
        // （RESUMED），进程退出后被误判 HEARTBEAT_TIMEOUT 红牌并触发 critical 告警。
        if (_loop != null)
        {
            try { await _loop.ConfigureAwait(false); } catch { /* ignore */ }
        }
        try
        {
            await _client.SendOnce(true, CancellationToken.None).ConfigureAwait(false);
        }
        catch
        {
            // swallow — heartbeat must not block shutdown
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
