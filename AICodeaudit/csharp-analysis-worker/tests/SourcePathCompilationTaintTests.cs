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
