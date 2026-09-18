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
}
