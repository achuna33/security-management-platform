namespace AICodeaudit.CsharpAnalysisWorker.Facts;

public sealed class FactsDocument
{
    public string SchemaVersion { get; } = "csharp-facts-v1";
    public Dictionary<string, object?> Project { get; }
    public List<Dictionary<string, object?>> Symbols { get; } = new();
    public List<Dictionary<string, object?>> Routes { get; } = new();
    public List<Dictionary<string, object?>> Calls { get; } = new();
    public List<Dictionary<string, object?>> Pages { get; } = new();
    public List<Dictionary<string, object?>> Assemblies { get; } = new();
    public List<Dictionary<string, object?>> AspIncludes { get; } = new();
    public List<Dictionary<string, object?>> Findings { get; } = new();
    public List<Dictionary<string, object?>> AspFindings { get; } = new();
    public List<Dictionary<string, object?>> ParseErrors { get; } = new();
    public List<string> AffectedFiles { get; } = new();

    public FactsDocument(Dictionary<string, object?> project)
    {
        Project = project;
    }

    public void AddSymbol(Dictionary<string, object?> symbol) => Symbols.Add(symbol);
    public void AddRoute(Dictionary<string, object?> route) => Routes.Add(route);
    public void AddCall(Dictionary<string, object?> call) => Calls.Add(call);
    public void AddPage(Dictionary<string, object?> page) => Pages.Add(page);
    public void AddAssembly(Dictionary<string, object?> assembly) => Assemblies.Add(assembly);
    public void AddAspInclude(Dictionary<string, object?> include) => AspIncludes.Add(include);
    public void AddFinding(Dictionary<string, object?> finding) => Findings.Add(finding);
    public void AddAspFinding(Dictionary<string, object?> finding) => AspFindings.Add(finding);
    public void AddParseError(string file, string message, int line = 0) =>
        ParseErrors.Add(new Dictionary<string, object?>
        {
            ["file"] = file,
            ["line"] = line,
            ["message"] = message
        });

    public Dictionary<string, object?> ToDictionary() => new()
    {
        ["schemaVersion"] = SchemaVersion,
        ["project"] = Project,
        ["symbols"] = Symbols,
        ["routes"] = Routes,
        ["calls"] = Calls,
        ["pages"] = Pages,
        ["assemblies"] = Assemblies,
        ["aspIncludes"] = AspIncludes,
        ["findings"] = Findings,
        ["aspFindings"] = AspFindings,
        ["parseErrors"] = ParseErrors,
        ["affectedFiles"] = AffectedFiles
    };
}

public sealed class FindingBuilder
{
    public static Dictionary<string, object?> Create(
        string ruleCode,
        string type,
        string severity,
        string verdict,
        double confidence,
        string file,
        int line,
        string message,
        string artifactKind,
        string? logicalId = null,
        string? methodName = null,
        string? fix = null,
        IEnumerable<string>? sanitizers = null,
        IEnumerable<Dictionary<string, object?>>? trace = null) =>
        new()
        {
            ["ruleCode"] = ruleCode,
            ["type"] = type,
            ["severity"] = severity,
            ["verdict"] = verdict,
            ["confidence"] = confidence,
            ["file"] = file,
            ["line"] = line,
            ["message"] = message,
            ["artifactKind"] = artifactKind,
            ["logicalId"] = logicalId,
            ["methodName"] = methodName,
            ["fix"] = fix,
            ["sanitizers"] = sanitizers?.ToList() ?? new List<string>(),
            ["trace"] = trace?.ToList() ?? new List<Dictionary<string, object?>>(),
            ["scoreBreakdown"] = StaticBreakdown(verdict, confidence, InferSourceKind(message, file)),
            ["sourceKind"] = InferSourceKind(message, file)
        };

    static string InferSourceKind(string message, string file)
    {
        var blob = ((message ?? "") + " " + (file ?? "")).ToLowerInvariant();
        if (blob.Contains("httpcontext") || blob.Contains("request.")
            || blob.Contains("querystring") || blob.Contains("aspnet"))
        {
            return "WEB_REQUEST";
        }
        return "UNKNOWN";
    }

    static Dictionary<string, object?> StaticBreakdown(string verdict, double confidence, string sourceKind)
    {
        var proven = string.Equals(verdict, "PROVEN", StringComparison.OrdinalIgnoreCase);
        return new Dictionary<string, object?>
        {
            ["score"] = confidence,
            ["propagationRatio"] = proven ? 1.0 : 0.0,
            ["gapCreditRatio"] = 0.0,
            ["sinkConfirmed"] = proven,
            ["totalChains"] = 1,
            ["completedChains"] = proven ? 1 : 0,
            ["sinkConfirmedChains"] = proven ? 1 : 0,
            ["formula"] = "staticVerdict",
            ["sourceKind"] = sourceKind
        };
    }

    public static Dictionary<string, object?> TraceStep(
        string kind, string file, int line, string? expr = null, string? logicalId = null) =>
        new()
        {
            ["kind"] = kind,
            ["file"] = file,
            ["line"] = line,
            ["expr"] = expr,
            ["logicalId"] = logicalId
        };
}
