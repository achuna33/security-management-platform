using AICodeaudit.CsharpAnalysisWorker.Facts;
using AICodeaudit.CsharpAnalysisWorker.Taint;

namespace AICodeaudit.CsharpAnalysisWorker.Pipeline;

public static class RuleCodeFilter
{
    public static HashSet<string>? AllowSet(IReadOnlyList<string>? ruleCodes)
    {
        if (ruleCodes == null || ruleCodes.Count == 0)
        {
            return null;
        }
        var allow = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var code in ruleCodes)
        {
            if (!string.IsNullOrWhiteSpace(code))
            {
                allow.Add(code.Trim());
            }
        }
        return allow.Count == 0 ? null : allow;
    }

    public static AnalysisSpec FilterSpec(AnalysisSpec spec, HashSet<string>? allow)
    {
        if (allow == null || spec.Sinks.Count == 0)
        {
            return spec;
        }
        spec.Sinks = spec.Sinks.Where(s => allow.Contains(s.RuleCode)).ToList();
        return spec;
    }

    public static void FilterFindings(FactsDocument facts, HashSet<string>? allow)
    {
        if (allow == null)
        {
            return;
        }
        facts.Findings.RemoveAll(row => !Allowed(row, allow));
        facts.AspFindings.RemoveAll(row => !Allowed(row, allow));
    }

    private static bool Allowed(Dictionary<string, object?> row, HashSet<string> allow)
    {
        var code = row.GetValueOrDefault("ruleCode")?.ToString();
        return !string.IsNullOrWhiteSpace(code) && allow.Contains(code);
    }
}
