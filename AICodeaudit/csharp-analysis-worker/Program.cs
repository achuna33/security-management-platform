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
WorkerEndpoints.Map(app, store, pipeline);
app.Run();

return 0;
