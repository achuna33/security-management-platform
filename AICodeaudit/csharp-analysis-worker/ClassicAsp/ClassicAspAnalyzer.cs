using AICodeaudit.CsharpAnalysisWorker.Facts;
using AICodeaudit.CsharpAnalysisWorker.Inventory;
using AICodeaudit.CsharpAnalysisWorker.Taint;
using System.Text.RegularExpressions;

namespace AICodeaudit.CsharpAnalysisWorker.ClassicAsp;

/// <summary>
/// Classic ASP (.asp) is VBScript + HTML — a sibling IR, not Roslyn/CIL.
/// </summary>
public sealed class ClassicAspAnalyzer
{
    private static readonly Regex Include = new(
        @"<!--\s*#include\s+(?<kind>file|virtual)\s*=\s*[""'](?<path>[^""']+)[""']\s*-->",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex RequestRead = new(
        @"Request(?:\.(?:QueryString|Form|Cookies|ServerVariables))?\s*(?:\(|\.)",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex ResponseWrite = new(
        @"Response\.Write\s*\(",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex SqlExec = new(
        @"(?:\.Execute\s*\(|ADODB\.(?:Connection|Recordset)|(?:SELECT|INSERT|UPDATE|DELETE)\s+)",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private readonly AnalysisSpec _spec;

    public ClassicAspAnalyzer(AnalysisSpec? spec = null)
    {
        _spec = spec ?? SpecLoader.Load();
    }

    public void Analyze(ProjectInventory inventory, FactsDocument facts)
    {
        foreach (var file in inventory.AspFiles)
        {
            var relative = inventory.Rel(file);
            string text;
            try
            {
                text = File.ReadAllText(file);
            }
            catch (Exception ex)
            {
                facts.AddParseError(relative, "Failed to read ASP: " + ex.Message);
                continue;
            }

            facts.AddRoute(new Dictionary<string, object?>
            {
                ["framework"] = "classic-asp",
                ["httpMethod"] = "ANY",
                ["uri"] = "/" + relative.TrimStart('/'),
                ["action"] = null,
                ["file"] = relative,
                ["line"] = 1
            });

            foreach (Match m in Include.Matches(text))
            {
                var target = m.Groups["path"].Value.Replace('\\', '/');
                facts.AddAspInclude(new Dictionary<string, object?>
                {
                    ["from"] = relative,
                    ["to"] = target,
                    ["line"] = LineOf(text, m.Index)
                });
            }

            var lines = text.Replace("\r\n", "\n").Split('\n');
            var taintedLines = new List<(int Line, string Expr)>();
            var encoded = false;
            for (var i = 0; i < lines.Length; i++)
            {
                var line = lines[i];
                var lineNo = i + 1;
                if (line.TrimStart().StartsWith("'") || line.Contains("<!--"))
                {
                    continue;
                }
                if (line.Contains("Server.HTMLEncode", StringComparison.OrdinalIgnoreCase)
                    || line.Contains("Server.URLEncode", StringComparison.OrdinalIgnoreCase))
                {
                    encoded = true;
                }
                if (RequestRead.IsMatch(line))
                {
                    taintedLines.Add((lineNo, "Request"));
                }

                if (ResponseWrite.IsMatch(line) && (taintedLines.Count > 0 || RequestRead.IsMatch(line)))
                {
                    if (encoded || line.Contains("HTMLEncode", StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }
                    var src = taintedLines.LastOrDefault();
                    facts.AddAspFinding(FindingBuilder.Create(
                        "asp-xss", "XSS", "medium", "CANDIDATE", ConfidenceScale.Candidate,
                        relative, lineNo,
                        "Classic ASP Response.Write may reflect Request data",
                        "asp",
                        logicalId: $"asp:{relative}#line{lineNo}",
                        fix: "Server.HTMLEncode before Response.Write.",
                        trace: BuildTrace(relative, src, lineNo, "Response.Write")));
                }

                if (SqlExec.IsMatch(line) && (taintedLines.Count > 0 || line.Contains("&") || line.Contains("+")))
                {
                    var src = taintedLines.LastOrDefault();
                    facts.AddAspFinding(FindingBuilder.Create(
                        "asp-sql-injection", "SQL_INJECTION", "high", "CANDIDATE", 0.55,
                        relative, lineNo,
                        "Classic ASP SQL / ADODB sink may use untrusted input",
                        "asp",
                        logicalId: $"asp:{relative}#line{lineNo}",
                        fix: "Use parameterized Command objects; never concatenate Request into SQL.",
                        trace: BuildTrace(relative, src, lineNo, "SQL/ADODB")));
                }
            }
        }

        // Merge aspFindings into findings for unified orch import (schema keeps both).
        foreach (var finding in facts.AspFindings.ToList())
        {
            facts.AddFinding(finding);
        }
    }

    private static List<Dictionary<string, object?>> BuildTrace(
        string file, (int Line, string Expr) src, int sinkLine, string sinkExpr)
    {
        var trace = new List<Dictionary<string, object?>>();
        if (src.Line > 0)
        {
            trace.Add(FindingBuilder.TraceStep("source", file, src.Line, src.Expr));
        }
        trace.Add(FindingBuilder.TraceStep("sink", file, sinkLine, sinkExpr));
        return trace;
    }

    private static int LineOf(string text, int index) => text[..Math.Max(0, index)].Count(c => c == '\n') + 1;
}
