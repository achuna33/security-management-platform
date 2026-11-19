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
    public Dictionary<string, object?>? BusinessRelationFacts { get; set; }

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

    public Dictionary<string, object?> ToDictionary()
    {
        var result = new Dictionary<string, object?>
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
        if (BusinessRelationFacts != null) result["businessRelationFacts"] = BusinessRelationFacts;
        return result;
    }
}

public sealed class FindingBuilder
{
    // TODO-203 契约第二批：basePercent 刻度（contracts/source-taxonomy-v1 唯一权威定义，
    // SourceTaxonomyContractTests 断言一致——任一漂移即测试失败）。C# 支持档位：
    // WEB_REQUEST / UNKNOWN（workerSupport 矩阵；无 ASSUMED 档）。
    public static readonly IReadOnlyDictionary<string, int> SourceKindBasePercent =
        new Dictionary<string, int>
        {
            ["WEB_REQUEST"] = 50,
            ["UNKNOWN"] = 20,
        };

    public static int BasePercentFor(string? sourceKind) =>
        sourceKind != null && SourceKindBasePercent.TryGetValue(sourceKind, out var basePercent)
            ? basePercent
            : 20;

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
        IEnumerable<Dictionary<string, object?>>? trace = null,
        string? sourceBlob = null,
        string? sourceKindHint = null)
    {
        // TODO-203：编译期引擎按参数种子档位传 hint（真实源识别，优先于文本推断）；
        // 事后文本推断仅 IL 行级等无 hint 路径保留
        var sourceKind = sourceKindHint ?? InferSourceKind(message, file);
        var sourceCategory = sourceKind == "WEB_REQUEST"
            ? InferSourceCategory(sourceBlob ?? message, file)
            : null;
        var finding = new Dictionary<string, object?>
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
            ["scoreBreakdown"] = StaticBreakdown(verdict, confidence, sourceKind, sourceCategory),
            ["sourceKind"] = sourceKind
        };
        if (sourceCategory != null)
        {
            // TODO-138：Web 输入源细档（header/cookie 与参数/请求体同为攻击者可控面）
            finding["sourceCategory"] = sourceCategory;
        }
        return finding;
    }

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

    /// <summary>TODO-138：Web 源细档（与 Java TaintSource.SourceType 对齐）；无法判定返回 null。</summary>
    static string? InferSourceCategory(string sourceBlob, string file)
    {
        var blob = ((sourceBlob ?? "") + " " + (file ?? "")).ToLowerInvariant();
        if (blob.Contains("headers") || blob.Contains("getheader") || blob.Contains("fromheader]"))
        {
            return "HTTP_HEADER";
        }
        if (blob.Contains("cookies"))
        {
            return "COOKIE";
        }
        if (blob.Contains("frombody") || blob.Contains(".form") || blob.Contains("inputstream")
            || blob.Contains(".body"))
        {
            return "HTTP_BODY";
        }
        if (blob.Contains("fromroute") || blob.Contains("routedata"))
        {
            return "PATH_VARIABLE";
        }
        if (blob.Contains("postedfile") || blob.Contains(".files") || blob.Contains("fromformfile"))
        {
            return "FILE_UPLOAD";
        }
        if (blob.Contains("servervariables"))
        {
            return "SERVER_META";
        }
        if (blob.Contains("query") || blob.Contains("params") || blob.Contains("fromquery"))
        {
            return "HTTP_PARAMETER";
        }
        return null;
    }

    static Dictionary<string, object?> StaticBreakdown(string verdict, double confidence,
        string sourceKind, string? sourceCategory)
    {
        var proven = string.Equals(verdict, "PROVEN", StringComparison.OrdinalIgnoreCase);
        var breakdown = new Dictionary<string, object?>
        {
            ["score"] = confidence,
            ["basePercent"] = BasePercentFor(sourceKind), // TODO-203：契约刻度进 scoreBreakdown
            ["propagationRatio"] = proven ? 1.0 : 0.0,
            ["gapCreditRatio"] = 0.0,
            ["sinkConfirmed"] = proven,
            ["totalChains"] = 1,
            ["completedChains"] = proven ? 1 : 0,
            ["sinkConfirmedChains"] = proven ? 1 : 0,
            ["formula"] = "staticVerdict",
            ["sourceKind"] = sourceKind
        };
        if (sourceCategory != null)
        {
            breakdown["sourceCategory"] = sourceCategory;
        }
        return breakdown;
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
