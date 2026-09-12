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
        string scanModeHint = "auto")
    {
        var inventory = ProjectInventory.Scan(projectPath, frameworkHint, scanModeHint);
        var facts = new FactsDocument(inventory.ToProjectFact());
        var spec = SpecLoader.Load();

        var mode = inventory.ScanMode;
        var runSource = mode is "SOURCE" or "HYBRID" or "LEGACY_WEB";
        var runIl = mode is "BINARY" or "HYBRID" or "LEGACY_WEB" || inventory.DllFiles.Count > 0;
        var runAspx = mode is "LEGACY_WEB" || inventory.AspxFiles.Count > 0;
        var runAsp = mode is "LEGACY_WEB" || inventory.AspFiles.Count > 0;

        if (runSource && inventory.CsharpFiles.Count > 0)
        {
            new RoslynAnalyzer().Analyze(inventory, facts);
            new TaintEngine(spec).Analyze(inventory, facts);
        }

        if (runIl)
        {
            new DnlibAnalyzer(spec).Analyze(inventory, facts);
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
        return facts.ToDictionary();
    }

    public void RunToFile(string projectPath, string outputPath, string frameworkHint = "auto", string scanModeHint = "auto")
    {
        var facts = Run(projectPath, frameworkHint, scanModeHint);
        var json = JsonSerializer.Serialize(facts, new JsonSerializerOptions
        {
            WriteIndented = true,
            DefaultIgnoreCondition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull
        });
        File.WriteAllText(outputPath, json);
    }

    private static void DedupFindings(FactsDocument facts)
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var unique = new List<Dictionary<string, object?>>();
        foreach (var finding in facts.Findings)
        {
            var key = string.Join("|",
                finding.GetValueOrDefault("ruleCode"),
                finding.GetValueOrDefault("file"),
                finding.GetValueOrDefault("line"),
                finding.GetValueOrDefault("message"));
            if (seen.Add(key))
            {
                unique.Add(finding);
            }
        }
        facts.Findings.Clear();
        facts.Findings.AddRange(unique);
    }
}
