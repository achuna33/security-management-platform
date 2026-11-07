using System.Net;
using System.Text;
using System.Text.Json;
using AICodeaudit.CsharpAnalysisWorker.Host;
using Xunit;

namespace AICodeaudit.CsharpAnalysisWorker.Tests;

public class EngineHeartbeatClientTests
{
    [Fact]
    public async Task SendOnce_posts_token_and_required_fields()
    {
        string? token = null;
        string? body = null;
        using var listener = new HttpListener();
        var port = FreePort();
        listener.Prefixes.Add($"http://127.0.0.1:{port}/");
        listener.Start();
        var accept = Task.Run(async () =>
        {
            var ctx = await listener.GetContextAsync();
            token = ctx.Request.Headers["X-Heartbeat-Token"];
            using var reader = new StreamReader(ctx.Request.InputStream, Encoding.UTF8);
            body = await reader.ReadToEndAsync();
            var ok = Encoding.UTF8.GetBytes("{\"accepted\":true,\"serverTime\":1,\"intervalSeconds\":15}");
            ctx.Response.StatusCode = 200;
            ctx.Response.ContentType = "application/json";
            await ctx.Response.OutputStream.WriteAsync(ok);
            ctx.Response.Close();
        });

        var client = new EngineHeartbeatClient(new HttpClient { Timeout = TimeSpan.FromSeconds(5) },
            $"http://127.0.0.1:{port}", "hb-secret", 18088);
        Assert.True(await client.SendOnce(false));
        await accept;
        Assert.Equal("hb-secret", token);
        using var json = JsonDocument.Parse(body!);
        Assert.Equal("CSHARP_SAST", json.RootElement.GetProperty("engineCode").GetString());
        Assert.False(string.IsNullOrWhiteSpace(json.RootElement.GetProperty("instanceKey").GetString()));
        Assert.False(string.IsNullOrWhiteSpace(json.RootElement.GetProperty("bootId").GetString()));
        Assert.False(string.IsNullOrWhiteSpace(json.RootElement.GetProperty("hostname").GetString()));
        Assert.Equal(18088, json.RootElement.GetProperty("port").GetInt32());
        listener.Stop();
    }

    [Fact]
    public async Task Payload_meta_carries_heartbeat_health_stats()
    {
        // 心跳通道健康统计（存活监控盲区修复）：失败累计/streak/最近成功随 meta 上报
        using var listener = new HttpListener();
        var port = FreePort();
        listener.Prefixes.Add($"http://127.0.0.1:{port}/");
        listener.Start();
        var mode = 0; // 0=503, 1=200
        string? body = null;
        var gate = new SemaphoreSlim(0);
        var accept = Task.Run(async () =>
        {
            while (listener.IsListening)
            {
                try
                {
                    var ctx = await listener.GetContextAsync();
                    using var reader = new StreamReader(ctx.Request.InputStream, Encoding.UTF8);
                    body = await reader.ReadToEndAsync();
                    ctx.Response.StatusCode = mode == 1 ? 200 : 503;
                    ctx.Response.Close();
                    gate.Release();
                }
                catch (Exception)
                {
                    return;
                }
            }
        });
        try
        {
            var client = new EngineHeartbeatClient(new HttpClient { Timeout = TimeSpan.FromSeconds(5) },
                $"http://127.0.0.1:{port}", "tok", 18088);
            // meta 反映构造请求时的状态：第 1 次请求前无失败；第 2 次请求携带 streak=1
            Assert.False(await client.SendOnce(false));
            await gate.WaitAsync(TimeSpan.FromSeconds(2));
            using (var json = JsonDocument.Parse(body!))
            {
                var meta = json.RootElement.GetProperty("meta");
                Assert.Equal(0, meta.GetProperty("hbFailsStreak").GetInt32());
                Assert.Equal(0, meta.GetProperty("hbFailsTotal").GetInt32());
            }
            Assert.False(await client.SendOnce(false));
            await gate.WaitAsync(TimeSpan.FromSeconds(2));
            using (var json = JsonDocument.Parse(body!))
            {
                var meta = json.RootElement.GetProperty("meta");
                Assert.Equal(1, meta.GetProperty("hbFailsStreak").GetInt32());
                Assert.Equal(1, meta.GetProperty("hbFailsTotal").GetInt32());
                Assert.Equal(0, meta.GetProperty("hbLastOkEpochMs").GetInt64());
            }

            mode = 1;
            // 成功后的下一次心跳：streak 清零、total 保留累计、lastOk 已记录
            Assert.True(await client.SendOnce(false));
            await gate.WaitAsync(TimeSpan.FromSeconds(2));
            Assert.True(await client.SendOnce(false));
            await gate.WaitAsync(TimeSpan.FromSeconds(2));
            using (var json = JsonDocument.Parse(body!))
            {
                var meta = json.RootElement.GetProperty("meta");
                Assert.Equal(0, meta.GetProperty("hbFailsStreak").GetInt32());
                Assert.Equal(2, meta.GetProperty("hbFailsTotal").GetInt32());
                Assert.True(meta.GetProperty("hbLastOkEpochMs").GetInt64() > 0);
            }
        }
        finally
        {
            listener.Stop();
            try { await accept; } catch { /* listener stopped */ }
        }
    }

    [Fact]
    public async Task Empty_url_does_not_post()
    {
        var client = new EngineHeartbeatClient(new HttpClient(), "", "tok", 18088);
        Assert.False(await client.SendOnce(false));
    }

    [Fact]
    public async Task Stub_5xx_does_not_throw()
    {
        using var listener = new HttpListener();
        var port = FreePort();
        listener.Prefixes.Add($"http://127.0.0.1:{port}/");
        listener.Start();
        var accept = Task.Run(async () =>
        {
            while (listener.IsListening)
            {
                try
                {
                    var ctx = await listener.GetContextAsync();
                    ctx.Response.StatusCode = 500;
                    ctx.Response.Close();
                }
                catch (HttpListenerException)
                {
                    return;
                }
                catch (ObjectDisposedException)
                {
                    return;
                }
            }
        });
        var client = new EngineHeartbeatClient(new HttpClient { Timeout = TimeSpan.FromSeconds(5) },
            $"http://127.0.0.1:{port}", "tok", 18088);
        try
        {
            Assert.False(await client.SendOnce(false));
            Assert.Equal(TimeSpan.FromSeconds(30), client.NextDelay(15));
            Assert.False(await client.SendOnce(false));
            Assert.Equal(TimeSpan.FromSeconds(60), client.NextDelay(15));
            Assert.False(await client.SendOnce(false));
            Assert.Equal(TimeSpan.FromSeconds(60), client.NextDelay(15));
        }
        finally
        {
            listener.Stop();
            try { await accept; } catch { /* listener stopped */ }
        }
    }

    [Fact]
    public void NextDelay_after_success_stays_within_jitter_band()
    {
        var client = new EngineHeartbeatClient(new HttpClient(), "", "tok", 18088);
        var delay = client.NextDelay(15);
        Assert.InRange(delay.TotalSeconds, 15 * 0.8, 15 * 1.2);
    }

    private static int FreePort()
    {
        var listener = new System.Net.Sockets.TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop();
        return port;
    }

    // 回归：优雅停机时，末次 shutdown 心跳必须是最后一条到达服务端的心跳。
    // 若 in-flight 的 normal 心跳后到，服务端会把实例翻回 ONLINE（RESUMED），
    // 进程退出后被误判 HEARTBEAT_TIMEOUT 红牌并触发 critical 告警。
    [Fact]
    public async Task StopAsync_waits_for_in_flight_heartbeat_before_final_shutdown()
    {
        var port = FreePort();
        var received = new List<bool>();
        var gate = new object();
        using var listener = new HttpListener();
        listener.Prefixes.Add($"http://127.0.0.1:{port}/");
        listener.Start();
        var acceptLoop = Task.Run(async () =>
        {
            for (var i = 0; i < 2; i++)
            {
                var ctx = await listener.GetContextAsync();
                using var reader = new StreamReader(ctx.Request.InputStream, Encoding.UTF8);
                var body = await reader.ReadToEndAsync();
                using var json = JsonDocument.Parse(body);
                var shuttingDown = json.RootElement.GetProperty("shuttingDown").GetBoolean();
                if (!shuttingDown)
                {
                    await Task.Delay(300); // 模拟 in-flight normal 心跳网络延迟
                }
                lock (gate)
                {
                    received.Add(shuttingDown);
                }
                var ok = Encoding.UTF8.GetBytes("{\"accepted\":true}");
                ctx.Response.StatusCode = 200;
                ctx.Response.ContentType = "application/json";
                await ctx.Response.OutputStream.WriteAsync(ok);
                ctx.Response.Close();
            }
        });

        var prevUrl = Environment.GetEnvironmentVariable("ENGINE_HEARTBEAT_SERVER_URL");
        Environment.SetEnvironmentVariable("ENGINE_HEARTBEAT_SERVER_URL", $"http://127.0.0.1:{port}");
        try
        {
            var service = new EngineHeartbeatService();
            await service.StartAsync(CancellationToken.None);
            await Task.Delay(50); // 让首条 normal 心跳处于 in-flight
            await service.StopAsync(CancellationToken.None);
        }
        finally
        {
            Environment.SetEnvironmentVariable("ENGINE_HEARTBEAT_SERVER_URL", prevUrl);
        }
        await acceptLoop;

        Assert.True(received.Count >= 2);
        Assert.True(received[^1], $"final heartbeat must be shuttingDown=true, sequence=[{string.Join(",", received)}]");
    }
}
