using AICodeaudit.CsharpAnalysisWorker.Pipeline;
using Xunit;
using System.Linq;

namespace AICodeaudit.CsharpAnalysisWorker.Tests;

public class SourcePathCompilationTaintTests
{
    [Fact]
    public void SourceScanUsesCompilationTaintAndFindsConcatSql()
    {
        var root = Fixture("m2-taint");
        var facts = new AnalysisPipeline().Run(root, scanModeHint: "SOURCE");
        var findings = Findings(facts);
        Assert.NotEmpty(findings);
        var concat = findings.Where(map =>
        {
            var file = map.GetValueOrDefault("file")?.ToString() ?? "";
            return file.Contains("ConcatSql", StringComparison.OrdinalIgnoreCase);
        }).ToList();
        Assert.NotEmpty(concat);
        Assert.Contains(concat, map =>
        {
            var verdict = map.GetValueOrDefault("verdict")?.ToString() ?? "";
            var confidence = AsDouble(map.GetValueOrDefault("confidence"));
            return string.Equals(verdict, "PROVEN", StringComparison.Ordinal)
                   && Math.Abs(confidence - 1.0) < 0.0001;
        });
        Assert.Equal(concat.Count, concat.Select(FindingKey).Distinct(StringComparer.Ordinal).Count());
    }

    [Fact]
    public void ParameterizedSqlIsNotProvenOnSourcePath()
    {
        var root = Fixture("m2-taint");
        var facts = new AnalysisPipeline().Run(root, scanModeHint: "SOURCE");
        var findings = Findings(facts);
        Assert.DoesNotContain(findings, map =>
        {
            var file = map.GetValueOrDefault("file")?.ToString() ?? "";
            var verdict = map.GetValueOrDefault("verdict")?.ToString() ?? "";
            return file.Contains("ParameterizedSql", StringComparison.OrdinalIgnoreCase)
                   && string.Equals(verdict, "PROVEN", StringComparison.Ordinal);
        });
    }

    [Fact]
    public void LineLevelNoiseWithoutFlowIsNotReportedOnSourcePath()
    {
        var dir = Path.Combine(Path.GetTempPath(), "csharp-s3-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            File.WriteAllText(Path.Combine(dir, "Noise.cs"), """
                using System.Data.SqlClient;
                public class Noise {
                    public void Mention() {
                        var unused = "Request.Query";
                    }
                    public void Sink() {
                        new SqlCommand("SELECT 1").ExecuteNonQuery();
                    }
                }
                """);
            var facts = new AnalysisPipeline().Run(dir, scanModeHint: "SOURCE");
            var findings = Findings(facts);
            Assert.DoesNotContain(findings, map =>
            {
                var verdict = map.GetValueOrDefault("verdict")?.ToString() ?? "";
                return string.Equals(verdict, "CANDIDATE", StringComparison.Ordinal);
            });
        }
        finally
        {
            try { Directory.Delete(dir, true); } catch { /* ignore */ }
        }
    }

    [Fact]
    public void PlainIndexerAccessIsNotAWebRequestSource()
    {
        var dir = Path.Combine(Path.GetTempPath(), "csharp-src-idx-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            // Item 是所有索引器的属性名（dict["k"] / 自定义类索引器都叫 Item），
            // 整名当源会把任意索引器访问误判为 Web 输入（各语言 Web 输入源判定调研 §10-1）；
            // Request.Query["x"] 的召回由 SourceScanUsesCompilationTaintAndFindsConcatSql 回归守。
            File.WriteAllText(Path.Combine(dir, "IndexerNoise.cs"), """
                using System.Collections.Generic;
                using System.Data.SqlClient;

                public class Opts
                {
                    public string this[string key] => key;
                }

                public class IndexerNoise
                {
                    private readonly Dictionary<string, string> _cache = new Dictionary<string, string>();

                    public void Run()
                    {
                        var a = _cache["cmd"];
                        var b = new Opts()["cmd"];
                        var sql = "SELECT * FROM t WHERE n = '" + a + b + "'";
                        new SqlCommand(sql).ExecuteNonQuery();
                    }
                }
                """);
            var facts = new AnalysisPipeline().Run(dir, scanModeHint: "SOURCE");
            var findings = Findings(facts);
            Assert.DoesNotContain(findings, map =>
            {
                var verdict = map.GetValueOrDefault("verdict")?.ToString() ?? "";
                return string.Equals(verdict, "PROVEN", StringComparison.Ordinal)
                       || string.Equals(verdict, "CANDIDATE", StringComparison.Ordinal);
            });
        }
        finally
        {
            try { Directory.Delete(dir, true); } catch { /* ignore */ }
        }
    }

    [Fact]
    public void ConventionalControllerActionParamsAreSeeded()
    {
        var dir = Path.Combine(Path.GetTempPath(), "csharp-src-conv-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            // 调研 §10-2：MVC/API 控制器公共 action 的无特性简单类型形参按约定模型绑定
            //（Index(string q) 此前不种子，整条链漏判）；IFormFile 上传形参同步覆盖。
            File.WriteAllText(Path.Combine(dir, "ConventionalController.cs"), """
                using System.Data.SqlClient;
                using Microsoft.AspNetCore.Mvc;

                public class ReportController : Controller
                {
                    public IActionResult List(string q)
                    {
                        var sql = "SELECT * FROM report WHERE n = '" + q + "'";
                        new SqlCommand(sql).ExecuteNonQuery();
                        return Ok();
                    }

                    public void Upload(IFormFile file)
                    {
                        var sql2 = "INSERT INTO files VALUES ('" + file.FileName + "')";
                        new SqlCommand(sql2).ExecuteNonQuery();
                    }
                }
                """);
            var facts = new AnalysisPipeline().Run(dir, scanModeHint: "SOURCE");
            var findings = Findings(facts).Where(map =>
            {
                var verdict = map.GetValueOrDefault("verdict")?.ToString() ?? "";
                return string.Equals(verdict, "PROVEN", StringComparison.Ordinal);
            }).ToList();
            Assert.Equal(2, findings.Count);
        }
        finally
        {
            try { Directory.Delete(dir, true); } catch { /* ignore */ }
        }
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

    private static string FindingKey(Dictionary<string, object?> finding)
    {
        return string.Join("|",
            finding.GetValueOrDefault("ruleCode"),
            finding.GetValueOrDefault("file"),
            finding.GetValueOrDefault("line"),
            finding.GetValueOrDefault("verdict"));
    }

    private static double AsDouble(object? value)
    {
        return value is double d ? d
            : value is IConvertible c ? c.ToDouble(null)
            : -1;
    }
}
