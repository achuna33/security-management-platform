using System.Collections.Concurrent;
using System.Text.Json;
using System.Text.RegularExpressions;
using AICodeaudit.CsharpAnalysisWorker.Taint;

namespace AICodeaudit.CsharpAnalysisWorker.Host;

public sealed class RunStore
{
    private static readonly Regex RunIdPattern = new("^[A-Za-z0-9._-]+$", RegexOptions.Compiled);
    private readonly ConcurrentDictionary<string, RunRecord> _runs = new();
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
                var facts = pipeline.Run(artifactPath, frameworkHint ?? "auto", scanMode,
                    ReadStringList(body, "changedFiles"),
                    ReadStringList(body, "ruleCodes"),
                    maxDepth,
                    decompile);
                store.Complete(runId, facts);
            }
            catch (Exception ex)
            {
                store.Fail(runId, ex.Message);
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
            run = store.Read(id)!;
            return Results.Json(new
            {
                analysisRunId = id,
                engine = run.Engine,
                state = run.State
            });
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
