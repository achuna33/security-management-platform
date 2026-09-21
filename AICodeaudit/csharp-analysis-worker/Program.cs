using AICodeaudit.CsharpAnalysisWorker.Host;
using AICodeaudit.CsharpAnalysisWorker.Pipeline;

if (args.Length > 0 && (args[0] == "analyze" || args[0] == "--project" || args.Contains("--project")))
{
    // CLI: dotnet CsharpAnalysisWorker.dll analyze --project <dir> --output <file> [--framework auto] [--scan-mode auto]
    string? project = null;
    string? output = null;
    var framework = "auto";
    var scanMode = "auto";
    List<string>? ruleCodes = null;
    for (var i = 0; i < args.Length; i++)
    {
        if (args[i] is "--project" or "-p" && i + 1 < args.Length) project = args[++i];
        else if (args[i] is "--output" or "-o" && i + 1 < args.Length) output = args[++i];
        else if (args[i] == "--framework" && i + 1 < args.Length) framework = args[++i];
        else if (args[i] == "--scan-mode" && i + 1 < args.Length) scanMode = args[++i];
        else if (args[i] is "--rule-codes" or "--ruleCodes" && i + 1 < args.Length)
        {
            ruleCodes = args[++i].Split(new[] { ',', ';' }, StringSplitOptions.RemoveEmptyEntries)
                .Select(s => s.Trim()).Where(s => s.Length > 0).ToList();
        }
        else if (args[i] == "analyze") { /* noop */ }
    }

    if (string.IsNullOrWhiteSpace(project) || string.IsNullOrWhiteSpace(output))
    {
        Console.Error.WriteLine("Usage: CsharpAnalysisWorker analyze --project <dir> --output <file> [--framework auto] [--scan-mode auto]");
        return 2;
    }

    try
    {
        new AnalysisPipeline().RunToFile(project, output, framework, scanMode, ruleCodes);
        return 0;
    }
    catch (Exception ex)
    {
        Console.Error.WriteLine(ex.Message);
        return 1;
    }
}

var builder = WebApplication.CreateBuilder(args);
builder.WebHost.UseUrls(Environment.GetEnvironmentVariable("CSHARP_WORKER_URL") ?? "http://0.0.0.0:18088");
builder.Services.AddHostedService<EngineHeartbeatService>();
var app = builder.Build();
var store = new RunStore();
var pipeline = new AnalysisPipeline();
// 鉴权收口（enforce-when-configured）：CSHARP_WORKER_TOKEN 配置后 /worker/v1/** 全端点
// 强制校验（常量时间）；未配置保持放行（开发兼容）并打印告警。/logs 端点自身恒为 fail-closed。
if (string.IsNullOrEmpty(WorkerAuth.ConfiguredToken()))
{
    Console.Error.WriteLine("[CSHARP_WORKER] CSHARP_WORKER_TOKEN 未配置：/worker/v1/** 端点无鉴权（仅建议内网/开发环境）；/logs 端点将拒绝服务");
}
app.Use(async (context, next) =>
{
    if (context.Request.Path.StartsWithSegments("/worker/v1")
        && !string.IsNullOrEmpty(WorkerAuth.ConfiguredToken())
        && !WorkerAuth.IsAuthorized(context.Request))
    {
        context.Response.StatusCode = StatusCodes.Status401Unauthorized;
        context.Response.ContentType = "application/json";
        await context.Response.WriteAsync("{\"success\":false,\"errorCode\":\"UNAUTHORIZED\",\"message\":\"worker token 未配置或不匹配\"}");
        return;
    }
    await next();
});
WorkerEndpoints.Map(app, store, pipeline);
app.Run();

return 0;
