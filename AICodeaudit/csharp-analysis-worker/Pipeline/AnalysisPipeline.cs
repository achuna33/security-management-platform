using AICodeaudit.CsharpAnalysisWorker.Aspx;
using AICodeaudit.CsharpAnalysisWorker.ClassicAsp;
using AICodeaudit.CsharpAnalysisWorker.Facts;
using AICodeaudit.CsharpAnalysisWorker.Il;
using AICodeaudit.CsharpAnalysisWorker.Inventory;
using AICodeaudit.CsharpAnalysisWorker.Roslyn;
using AICodeaudit.CsharpAnalysisWorker.Taint;
using System.Text.Json;

namespace AICodeaudit.CsharpAnalysisWorker.Pipeline;

public sealed class AnalysisPipeline
{
    public const int DefaultMaxFiles = 20000;

    public Dictionary<string, object?> Run(
        string projectPath,
        string frameworkHint = "auto",
        string scanModeHint = "auto",
        IReadOnlyList<string>? changedFiles = null,
        IReadOnlyList<string>? ruleCodes = null,
        int maxCallDepth = CompilationTaintEngine.DefaultMaxDepth,
        bool decompile = false)
    {
        var inventory = ProjectInventory.Scan(projectPath, frameworkHint, scanModeHint);
        var facts = new FactsDocument(inventory.ToProjectFact());
        if (changedFiles != null)
        {
            foreach (var file in changedFiles)
            {
                if (!string.IsNullOrWhiteSpace(file))
                {
                    facts.AffectedFiles.Add(file.Replace('\\', '/'));
                }
            }
        }
        var allow = RuleCodeFilter.AllowSet(ruleCodes);
        var spec = RuleCodeFilter.FilterSpec(SpecLoader.Load(), allow);

        var mode = inventory.ScanMode;
        var runSource = mode is "SOURCE" or "HYBRID" or "LEGACY_WEB";
        var runIl = mode is "BINARY" or "HYBRID" or "LEGACY_WEB" || inventory.DllFiles.Count > 0;
        var runAspx = mode is "LEGACY_WEB" || inventory.AspxFiles.Count > 0;
        var runAsp = mode is "LEGACY_WEB" || inventory.AspFiles.Count > 0;

        if (runSource && inventory.CsharpFiles.Count > 0)
        {
            new RoslynAnalyzer().Analyze(inventory, facts);
            // Source path: compiler taint only. Line-level TaintEngine is IL decompile compat.
            new CompilationTaintEngine(spec).Analyze(inventory, facts, maxCallDepth);
        }

        if (runIl)
        {
            new DnlibAnalyzer(spec, decompile).Analyze(inventory, facts);
        }

        if (runAspx)
        {
            new AspxAnalyzer().Analyze(inventory, facts);
        }

        if (runAsp)
        {
            new ClassicAspAnalyzer(spec).Analyze(inventory, facts);
        }

        DedupFindings(facts);
        RuleCodeFilter.FilterFindings(facts, allow);
        return facts.ToDictionary();
    }

    public void RunToFile(string projectPath, string outputPath, string frameworkHint = "auto",
        string scanModeHint = "auto", IReadOnlyList<string>? ruleCodes = null)
    {
        var facts = Run(projectPath, frameworkHint, scanModeHint, null, ruleCodes);
        var json = JsonSerializer.Serialize(facts, new JsonSerializerOptions
        {
            WriteIndented = true,
            DefaultIgnoreCondition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull
        });
        File.WriteAllText(outputPath, json);
    }

    private static void DedupFindings(FactsDocument facts)
    {
        var best = new Dictionary<string, Dictionary<string, object?>>(StringComparer.Ordinal);
        foreach (var finding in facts.Findings)
        {
            var key = string.Join("|",
                finding.GetValueOrDefault("ruleCode"),
                finding.GetValueOrDefault("file"),
                finding.GetValueOrDefault("line"));
            if (!best.TryGetValue(key, out var existing) || Rank(finding) > Rank(existing))
            {
                best[key] = finding;
            }
        }
        facts.Findings.Clear();
        facts.Findings.AddRange(best.Values);
    }

    private static int Rank(Dictionary<string, object?> finding)
    {
        var v = finding.GetValueOrDefault("verdict")?.ToString();
        return v switch
        {
            "PROVEN" => 40,
            "SANITIZED" => 30,
            "CANDIDATE" => 20,
            "INCONCLUSIVE" => 10,
            _ => 0
        };
    }
}
