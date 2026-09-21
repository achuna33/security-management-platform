using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using AICodeaudit.CsharpAnalysisWorker.Taint;

namespace AICodeaudit.CsharpAnalysisWorker.Host;

public sealed class RunStore
{
    private static readonly Regex RunIdPattern = new("^[A-Za-z0-9._-]+$", RegexOptions.Compiled);
    private readonly ConcurrentDictionary<string, RunRecord> _runs = new();
    private readonly ConcurrentDictionary<string, RunLogRing> _logs = new();
    private readonly TimeSpan _ttl = TimeSpan.FromHours(1);

    public static bool IsValidRunId(string runId) =>
        !string.IsNullOrWhiteSpace(runId) && RunIdPattern.IsMatch(runId);

    public void PurgeExpired()
    {
        var cutoff = DateTimeOffset.UtcNow - _ttl;
        foreach (var pair in _runs)
        {
            if (pair.Value.CreatedAt < cutoff)
            {
                _runs.TryRemove(pair.Key, out _);
                _logs.TryRemove(pair.Key, out _);
            }
        }
    }

    public void Create(string runId, object meta)
    {
        _runs[runId] = new RunRecord
        {
            State = "RUNNING",
            Engine = "CSHARP_SAST",
            CreatedAt = DateTimeOffset.UtcNow,
            Meta = meta
        };
    }

    /// <summary>worker 侧运行日志（环形缓冲：行数+字节双上限，丢头保尾）。</summary>
    public void AppendLog(string runId, string line)
    {
        var ring = _logs.GetOrAdd(runId, _ => new RunLogRing());
        ring.Append("[" + DateTimeOffset.UtcNow.ToString("HH:mm:ss.fff") + "] " + line);
    }

    public (IReadOnlyList<string> Lines, bool Truncated) GetLogTail(string runId, int maxLines)
    {
        if (!_logs.TryGetValue(runId, out var ring))
        {
            return (Array.Empty<string>(), false);
        }
        return ring.Tail(maxLines);
    }

    public void Complete(string runId, Dictionary<string, object?> facts)
    {
        if (_runs.TryGetValue(runId, out var run))
        {
            run.State = "COMPLETED";
            run.Facts = facts;
            run.Message = null;
        }
    }

    public void Fail(string runId, string message)
    {
        if (_runs.TryGetValue(runId, out var run))
        {
            run.State = "FAILED";
            run.Message = message;
        }
    }

    public void Cancel(string runId)
    {
        if (_runs.TryGetValue(runId, out var run) && run.State == "RUNNING")
        {
            run.State = "CANCELLED";
            run.Message = "cancelled";
        }
    }

    public RunRecord? Read(string runId) =>
        _runs.TryGetValue(runId, out var run) ? run : null;
}

/// <summary>每 run 有界日志环（默认 2000 行 / 256KB，超限丢头部保尾部）。</summary>
public sealed class RunLogRing
{
    private readonly object _gate = new();
    private readonly Queue<string> _lines = new();
    private long _bytes;
    private bool _truncated;

    public const int MaxLines = 2000;
    public const int MaxBytes = 256 * 1024;

    public void Append(string line)
    {
        lock (_gate)
        {
            _lines.Enqueue(line);
            _bytes += Encoding.UTF8.GetByteCount(line);
            while ((_lines.Count > MaxLines || _bytes > MaxBytes) && _lines.Count > 1)
            {
                var dropped = _lines.Dequeue();
                _bytes -= Encoding.UTF8.GetByteCount(dropped);
                _truncated = true;
            }
        }
    }

    public (IReadOnlyList<string> Lines, bool Truncated) Tail(int maxLines)
    {
        lock (_gate)
        {
            var take = Math.Min(Math.Max(maxLines, 1), _lines.Count);
            return (_lines.Skip(_lines.Count - take).ToList(), _truncated);
        }
    }
}

/// <summary>
/// worker 端点鉴权（通道契约 B3：新增端点 fail-closed）。
/// CSHARP_WORKER_TOKEN 未配置时一律 401；配置后常量时间比对请求头
/// （默认 X-Worker-Token，可用 CSHARP_WORKER_AUTH_HEADER 覆盖）。
/// 存量端点鉴权收口另行批次（不改变现有行为）。
/// </summary>
public static class WorkerAuth
{
    public const string DefaultHeader = "X-Worker-Token";

    /** 已配置的 token（未配置返回 null）。 */
    public static string? ConfiguredToken() =>
        Environment.GetEnvironmentVariable("CSHARP_WORKER_TOKEN");

    public static bool IsAuthorized(HttpRequest request)
    {
        var token = ConfiguredToken();
        if (string.IsNullOrEmpty(token))
        {
            return false;
        }
        var headerName = Environment.GetEnvironmentVariable("CSHARP_WORKER_AUTH_HEADER");
        if (string.IsNullOrEmpty(headerName))
        {
            headerName = DefaultHeader;
        }
        var provided = request.Headers[headerName].FirstOrDefault() ?? string.Empty;
        return CryptographicOperations.FixedTimeEquals(
            Encoding.UTF8.GetBytes(provided),
            Encoding.UTF8.GetBytes(token));
    }
}

public sealed class RunRecord
{
    public string State { get; set; } = "RUNNING";
    public string Engine { get; set; } = "CSHARP_SAST";
    public string? Message { get; set; }
    public Dictionary<string, object?>? Facts { get; set; }
    public object? Meta { get; set; }
    public DateTimeOffset CreatedAt { get; set; }
}

public static class WorkerError
{
    public const string ValidationFailed = "VALIDATION_FAILED";
    public const string NotFound = "NOT_FOUND";
    public const string MethodNotAllowed = "METHOD_NOT_ALLOWED";
    public const string InternalError = "INTERNAL_ERROR";
    public const string WorkerResultNotReady = "WORKER_RESULT_NOT_READY";

    public static object Body(string errorCode, string message, bool retryable = false) => new
    {
        success = false,
        errorCode,
        message,
        retryable
    };
}

public static class WorkerEndpoints
{
    public static void Map(WebApplication app, RunStore store, Pipeline.AnalysisPipeline pipeline)
    {
        app.MapGet("/worker/v1/capabilities", () => Results.Json(new
        {
            contractVersion = "worker-v1",
            engine = "CSHARP_SAST",
            language = "csharp",
            auditDialect = new
            {
                language = "csharp",
                engine = "CSHARP_SAST",
                engineVersion = "csharp-analysis-worker/0.1.0",
                signatureDialect = "csharp-logical-v1",
                supplementFence = "csharp",
                logicalIdPrefix = "csharp:"
            },
            runtime = new
            {
                os = System.Runtime.InteropServices.RuntimeInformation.OSDescription,
                arch = System.Runtime.InteropServices.RuntimeInformation.OSArchitecture.ToString(),
                framework = System.Runtime.InteropServices.RuntimeInformation.FrameworkDescription
            },
            capabilities = new[]
            {
                new { id = "analysis.runs", method = "POST", path = "/worker/v1/analysis-runs", sync = false }
            }
        }));

        app.MapGet("/healthz", () => Results.Json(new { status = "ok", engine = "CSHARP_SAST" }));
        app.MapGet("/worker/v1/health", () => Results.Json(new { status = "ok", engine = "CSHARP_SAST" }));

        app.MapPost("/worker/v1/analysis-runs", async (HttpRequest request) =>
        {
            Dictionary<string, JsonElement>? body;
            try
            {
                body = await JsonSerializer.DeserializeAsync<Dictionary<string, JsonElement>>(request.Body);
            }
            catch
            {
                return Results.Json(WorkerError.Body(WorkerError.ValidationFailed, "请求体必须为 JSON 对象"),
                    statusCode: 400);
            }

            if (body is null)
            {
                return Results.Json(WorkerError.Body(WorkerError.ValidationFailed, "请求体必须为 JSON 对象"),
                    statusCode: 400);
            }

            var artifactPath = ReadString(body, "artifactPath") ?? ReadString(body, "projectPath") ?? "";
            if (string.IsNullOrWhiteSpace(artifactPath))
            {
                return Results.Json(WorkerError.Body(WorkerError.ValidationFailed,
                    "artifactPath 必填（worker-v1 analysis-request 契约）"), statusCode: 400);
            }

            string? frameworkHint = "auto";
            if (body.TryGetValue("analyzerOptions", out var options) &&
                options.ValueKind == JsonValueKind.Object &&
                options.TryGetProperty("framework", out var fw) &&
                fw.ValueKind == JsonValueKind.String)
            {
                frameworkHint = fw.GetString() ?? "auto";
            }

            var scanMode = "auto";
            if (body.TryGetValue("analyzerOptions", out var opts2) &&
                opts2.ValueKind == JsonValueKind.Object &&
                opts2.TryGetProperty("scanMode", out var sm) &&
                sm.ValueKind == JsonValueKind.String)
            {
                scanMode = sm.GetString() ?? "auto";
            }

            var runId = ReadString(body, "analysisRunId");
            if (string.IsNullOrWhiteSpace(runId))
            {
                runId = "csharp-" + Convert.ToHexString(Guid.NewGuid().ToByteArray()[..6]).ToLowerInvariant();
            }

            if (!RunStore.IsValidRunId(runId))
            {
                return Results.Json(WorkerError.Body(WorkerError.ValidationFailed,
                    "非法 analysisRunId：仅允许 [A-Za-z0-9._-]"), statusCode: 400);
            }

            store.PurgeExpired();
            store.Create(runId, new { artifactPath, engine = ReadString(body, "engine") });
            store.AppendLog(runId, $"运行已受理 制品={artifactPath} 框架={frameworkHint} 扫描模式={scanMode}");
            try
            {
                var maxDepth = CompilationTaintEngine.DefaultMaxDepth;
                if (body.TryGetValue("maxCallDepth", out var depthEl)
                    && depthEl.ValueKind == JsonValueKind.Number
                    && depthEl.TryGetInt32(out var parsedDepth))
                {
                    maxDepth = parsedDepth;
                }
                var decompile = false;
                if (body.TryGetValue("analyzerOptions", out var deopt)
                    && deopt.ValueKind == JsonValueKind.Object
                    && deopt.TryGetProperty("decompile", out var deEl)
                    && deEl.ValueKind == JsonValueKind.True)
                {
                    decompile = true;
                }
                store.AppendLog(runId, "开始分析");
                var facts = pipeline.Run(artifactPath, frameworkHint ?? "auto", scanMode,
                    ReadStringList(body, "changedFiles"),
                    ReadStringList(body, "ruleCodes"),
                    maxDepth,
                    decompile);
                store.Complete(runId, facts);
                store.AppendLog(runId, $"分析完成 facts键数={(facts != null ? facts.Count : 0)}");
            }
            catch (Exception ex)
            {
                store.Fail(runId, ex.Message);
                store.AppendLog(runId, $"分析失败：{ex.GetType().Name}: {ex.Message}");
            }

            var run = store.Read(runId)!;
            return Results.Json(new
            {
                analysisRunId = runId,
                engine = "CSHARP_SAST",
                state = run.State,
                requestedEngine = ReadString(body, "engine"),
                effectiveEngine = "CSHARP_SAST",
                degradedReason = run.State == "FAILED" ? run.Message : null
            });
        });

        app.MapGet("/worker/v1/analysis-runs/{id}", (string id) =>
        {
            if (!RunStore.IsValidRunId(id))
            {
                return Results.Json(WorkerError.Body(WorkerError.ValidationFailed,
                    "非法 analysisRunId：仅允许 [A-Za-z0-9._-]"), statusCode: 400);
            }

            var run = store.Read(id);
            if (run is null)
            {
                return Results.Json(WorkerError.Body(WorkerError.NotFound, "analysisRun 不存在: " + id),
                    statusCode: 404);
            }

            return Results.Json(new
            {
                analysisRunId = id,
                engine = run.Engine,
                state = run.State,
                progressPercent = run.State == "COMPLETED" ? 100 : run.State == "RUNNING" ? 50 : 0,
                stage = run.State,
                message = run.Message
            });
        });

        app.MapGet("/worker/v1/analysis-runs/{id}/result", (string id) =>
        {
            var run = store.Read(id);
            if (run is null)
            {
                return Results.Json(WorkerError.Body(WorkerError.NotFound, "analysisRun 不存在: " + id),
                    statusCode: 404);
            }

            if (run.State != "COMPLETED" || run.Facts is null)
            {
                return Results.Json(WorkerError.Body(WorkerError.WorkerResultNotReady,
                    "结果未就绪 state=" + run.State + (run.Message != null ? " message=" + run.Message : ""),
                    run.State != "FAILED"), statusCode: 409);
            }

            return Results.Json(new
            {
                analysisRunId = id,
                engine = run.Engine,
                state = "COMPLETED",
                facts = run.Facts
            });
        });

        app.MapPost("/worker/v1/analysis-runs/{id}/cancel", (string id) =>
        {
            var run = store.Read(id);
            if (run is null)
            {
                return Results.Json(WorkerError.Body(WorkerError.NotFound, "analysisRun 不存在: " + id),
                    statusCode: 404);
            }

            store.Cancel(id);
            store.AppendLog(id, "收到取消请求");
            run = store.Read(id)!;
            return Results.Json(new
            {
                analysisRunId = id,
                engine = run.Engine,
                state = run.State
            });
        });

        // worker 日志通道（通道契约 ADR-5）：返回该 run 的环形缓冲尾部。
        // fail-closed：CSHARP_WORKER_TOKEN 未配置或头不匹配一律 401（常量时间比较）。
        app.MapGet("/worker/v1/analysis-runs/{id}/logs", (string id, int? tail, HttpRequest request) =>
        {
            if (!WorkerAuth.IsAuthorized(request))
            {
                return Results.Json(WorkerError.Body("UNAUTHORIZED",
                    "worker token 未配置或不匹配（CSHARP_WORKER_TOKEN / X-Worker-Token）"),
                    statusCode: 401);
            }
            if (!RunStore.IsValidRunId(id))
            {
                return Results.Json(WorkerError.Body(WorkerError.ValidationFailed,
                    "非法 analysisRunId：仅允许 [A-Za-z0-9._-]"), statusCode: 400);
            }
            var run = store.Read(id);
            if (run is null)
            {
                return Results.Json(WorkerError.Body(WorkerError.NotFound, "analysisRun 不存在: " + id),
                    statusCode: 404);
            }
            var maxLines = Math.Clamp(tail ?? 500, 1, 5000);
            var (lines, truncated) = store.GetLogTail(id, maxLines);
            var header = $"# 引擎=CSHARP_SAST 来源=worker 状态={run.State} 已截断={truncated} 行数={lines.Count}";
            return Results.Text(header + "\n" + string.Join("\n", lines) + "\n", "text/plain; charset=utf-8");
        });
    }

    private static string? ReadString(Dictionary<string, JsonElement> body, string key)
    {
        if (!body.TryGetValue(key, out var el) || el.ValueKind != JsonValueKind.String)
        {
            return null;
        }

        return el.GetString();
    }

    private static List<string>? ReadStringList(Dictionary<string, JsonElement> body, string key)
    {
        if (!body.TryGetValue(key, out var el) || el.ValueKind != JsonValueKind.Array)
        {
            return null;
        }
        var result = new List<string>();
        foreach (var item in el.EnumerateArray())
        {
            if (item.ValueKind == JsonValueKind.String)
            {
                var value = item.GetString();
                if (!string.IsNullOrWhiteSpace(value))
                {
                    result.Add(value);
                }
            }
        }
        return result;
    }
}
