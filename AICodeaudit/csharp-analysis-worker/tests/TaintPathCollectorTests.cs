using AICodeaudit.CsharpAnalysisWorker.Pipeline;
using Xunit;
using System.Linq;

namespace AICodeaudit.CsharpAnalysisWorker.Tests;

/// <summary>
/// 多语言链证据方案 PR-3（C1）：CompilationTaintEngine 的 trace 全序列
/// （source → 各跨帧 propagation → sink，含 paramTypes/className/signature）。
/// </summary>
public class TaintPathCollectorTests
{
    [Fact]
    public void CrossFileTaintEmitsSourcePropagationSinkSequence()
    {
        var root = Fixture("chain-evidence");
        var facts = new AnalysisPipeline().Run(root, scanModeHint: "SOURCE");
        var findings = Findings(facts);

        var crossFile = findings.FirstOrDefault(map =>
        {
            var file = map.GetValueOrDefault("file")?.ToString() ?? "";
            return file.Contains("Service.cs", StringComparison.Ordinal)
                && string.Equals(map.GetValueOrDefault("verdict")?.ToString(), "PROVEN", StringComparison.Ordinal);
        });
        Assert.NotNull(crossFile);

        var trace = Trace(crossFile!);
        // 全序列：source（入口帧参数种子）→ propagation（跨帧调用点）→ sink
        Assert.True(trace.Count >= 3, $"trace 步数不足: {trace.Count}");
        Assert.Equal("source", trace[0].GetValueOrDefault("kind"));
        Assert.Equal("sink", trace[trace.Count - 1].GetValueOrDefault("kind"));
        Assert.Contains(trace, step => string.Equals(
            step.GetValueOrDefault("kind")?.ToString(), "propagation", StringComparison.Ordinal));

        // 帧序列：入口（Controller.Run）→ sink 帧（UserService.Find）——logicalId 前后衔接
        var logicalIds = trace.Select(step => step.GetValueOrDefault("logicalId")?.ToString() ?? "")
            .Where(id => id.Length > 0)
            .Distinct()
            .ToList();
        Assert.Equal(2, logicalIds.Count);
        Assert.Contains(logicalIds, id => id.Contains("SearchController.Run", StringComparison.Ordinal));
        Assert.Contains(logicalIds, id => id.Contains("UserService.Find", StringComparison.Ordinal));
        // 源步在入口帧、sink 步在服务帧（源先于汇）
        Assert.Contains("SearchController.Run", trace[0].GetValueOrDefault("logicalId")?.ToString(), StringComparison.Ordinal);
        Assert.Contains("UserService.Find", trace[trace.Count - 1].GetValueOrDefault("logicalId")?.ToString(), StringComparison.Ordinal);

        // 身份数据：sink 帧步携带 paramTypes 与 className（file#method(params) / S3 身份桥预留）
        var sinkStep = trace[trace.Count - 1];
        Assert.NotNull(sinkStep.GetValueOrDefault("paramTypes"));
        Assert.Equal("UserService", sinkStep.GetValueOrDefault("className"));
    }

    [Fact]
    public void SameFrameTaintEmitsSourceThenSinkInOneFrame()
    {
        var root = Fixture("chain-evidence");
        var facts = new AnalysisPipeline().Run(root, scanModeHint: "SOURCE");
        var findings = Findings(facts);

        // 可解析类型 fixture（Helpers.cs 替身）：IOperation 真实路径（error-type 下
        // IOperation 退化为 Invalid，由 SyntaxProvenFlow 兜底、不产全序列 trace）
        var sameFrame = findings.FirstOrDefault(map =>
        {
            var file = map.GetValueOrDefault("file")?.ToString() ?? "";
            return file.Contains("SameFrame", StringComparison.Ordinal)
                && string.Equals(map.GetValueOrDefault("verdict")?.ToString(), "PROVEN", StringComparison.Ordinal);
        });
        Assert.NotNull(sameFrame);

        var trace = Trace(sameFrame!);
        // 同帧：source（Query 属性源标记）→ sink，单 logicalId（不发明帧内跳）
        Assert.True(trace.Count >= 2, $"同帧 trace 步数不足: {trace.Count}");
        Assert.Equal("source", trace[0].GetValueOrDefault("kind"));
        Assert.Equal("sink", trace[trace.Count - 1].GetValueOrDefault("kind"));
        var logicalIds = trace.Select(step => step.GetValueOrDefault("logicalId")?.ToString() ?? "")
            .Where(id => id.Length > 0)
            .Distinct()
            .ToList();
        Assert.Single(logicalIds);
    }

    [Fact]
    public void ErrorTypeSinksStillEmitFullTraceViaInvalidFallback()
    {
        // m2-taint 是真实形态 fixture：无 ASP.NET/SqlClient 引用程序集，
        // new SqlCommand(sql) 退化为 IInvalidOperation——此前 PROVEN 全靠
        // SyntaxProvenFlow 单步兜底。VisitInvalid 降级后引擎路径同样产全序列。
        var root = Fixture("m2-taint");
        var facts = new AnalysisPipeline().Run(root, scanModeHint: "SOURCE");
        var findings = Findings(facts);

        var concat = findings.Where(map =>
        {
            var file = map.GetValueOrDefault("file")?.ToString() ?? "";
            return file.Contains("ConcatSql", StringComparison.OrdinalIgnoreCase)
                && string.Equals(map.GetValueOrDefault("verdict")?.ToString(), "PROVEN", StringComparison.Ordinal);
        }).ToList();
        Assert.NotEmpty(concat);
        // 去重后留存的应是引擎产出（含全序列 trace），不再是单步兜底
        Assert.Contains(concat, map =>
        {
            var trace = Trace(map);
            return trace.Count >= 2
                && string.Equals(trace[0].GetValueOrDefault("kind")?.ToString(), "source", StringComparison.Ordinal)
                && string.Equals(trace[trace.Count - 1].GetValueOrDefault("kind")?.ToString(), "sink", StringComparison.Ordinal);
        });
    }

    private static string Fixture(string name)
    {
        var here = AppContext.BaseDirectory;
        var path = Path.GetFullPath(Path.Combine(here, "..", "..", "..", "fixtures", name));
        if (!Directory.Exists(path))
        {
            path = Path.GetFullPath(Path.Combine(here, "fixtures", name));
        }
        return path;
    }

    private static List<Dictionary<string, object?>> Findings(Dictionary<string, object?> facts)
    {
        if (facts.GetValueOrDefault("findings") is List<Dictionary<string, object?>> typed)
        {
            return typed;
        }
        return new List<Dictionary<string, object?>>();
    }

    private static List<Dictionary<string, object?>> Trace(Dictionary<string, object?> finding)
    {
        if (finding.GetValueOrDefault("trace") is List<Dictionary<string, object?>> typed)
        {
            return typed;
        }
        return new List<Dictionary<string, object?>>();
    }
}
