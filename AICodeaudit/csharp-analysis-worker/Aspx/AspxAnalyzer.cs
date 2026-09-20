using AICodeaudit.CsharpAnalysisWorker.Facts;
using AICodeaudit.CsharpAnalysisWorker.Inventory;
using AICodeaudit.CsharpAnalysisWorker.Taint;
using System.Text.RegularExpressions;

namespace AICodeaudit.CsharpAnalysisWorker.Aspx;

public sealed class AspxAnalyzer
{
    private static readonly Regex Directive = new(
        @"<%@\s*(?<kind>Page|Control|Master|Register)(?<attrs>[^%]*)%>",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex Attr = new(
        @"(?<k>\w+)\s*=\s*[""'](?<v>[^""']*)[""']",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex CodeBlock = new(
        @"<%(?!=|#)(?<code>.*?)%>",
        RegexOptions.Singleline | RegexOptions.Compiled);

    private static readonly Regex ExprBlock = new(
        @"<%=\s*(?<expr>.*?)\s*%>",
        RegexOptions.Singleline | RegexOptions.Compiled);

    public void Analyze(ProjectInventory inventory, FactsDocument facts)
    {
        foreach (var file in inventory.AspxFiles)
        {
            var relative = inventory.Rel(file);
            string text;
            try
            {
                text = File.ReadAllText(file);
            }
            catch (Exception ex)
            {
                facts.AddParseError(relative, "Failed to read ASPX: " + ex.Message);
                continue;
            }

            string? inherits = null;
            string? codeBehind = null;
            string? master = null;
            var controls = new List<string>();

            foreach (Match m in Directive.Matches(text))
            {
                var attrs = ParseAttrs(m.Groups["attrs"].Value);
                var kind = m.Groups["kind"].Value;
                if (kind.Equals("Page", StringComparison.OrdinalIgnoreCase)
                    || kind.Equals("Master", StringComparison.OrdinalIgnoreCase)
                    || kind.Equals("Control", StringComparison.OrdinalIgnoreCase))
                {
                    inherits ??= GetAttr(attrs, "Inherits");
                    codeBehind ??= GetAttr(attrs, "CodeBehind") ?? GetAttr(attrs, "CodeFile") ?? GetAttr(attrs, "Src");
                    master ??= GetAttr(attrs, "MasterPageFile");
                }
                if (kind.Equals("Register", StringComparison.OrdinalIgnoreCase))
                {
                    var src = GetAttr(attrs, "Src");
                    if (!string.IsNullOrWhiteSpace(src))
                    {
                        controls.Add(src.Replace('\\', '/'));
                    }
                }
            }

            string? codeBehindRel = null;
            if (!string.IsNullOrWhiteSpace(codeBehind))
            {
                var resolved = ResolveCaseInsensitive(inventory.Root, Path.GetDirectoryName(file)!, codeBehind);
                if (resolved != null)
                {
                    codeBehindRel = inventory.Rel(resolved);
                }
                else
                {
                    codeBehindRel = codeBehind.Replace('\\', '/');
                }
            }

            facts.AddPage(new Dictionary<string, object?>
            {
                ["file"] = relative,
                ["inherits"] = inherits,
                ["codeBehind"] = codeBehindRel,
                ["masterPage"] = master,
                ["controls"] = controls
            });

            facts.AddRoute(new Dictionary<string, object?>
            {
                ["framework"] = "webforms",
                ["httpMethod"] = "ANY",
                ["uri"] = "/" + relative.TrimStart('/'),
                ["action"] = inherits,
                ["file"] = relative,
                ["line"] = 1
            });

            // <%: %> is encoded; skip. <%= Request %> without HtmlEncode is CANDIDATE.
            var encodedBlocks = new Regex(@"<%:\s*(?<expr>.*?)\s*%>", RegexOptions.Singleline);
            foreach (Match m in ExprBlock.Matches(text))
            {
                var expr = m.Groups["expr"].Value.Trim();
                if (encodedBlocks.IsMatch("<%: " + expr + " %>"))
                {
                    continue;
                }
                if (IsEncoded(expr))
                {
                    continue;
                }
                if (expr.Contains("Request", StringComparison.OrdinalIgnoreCase)
                    || expr.Contains("Eval", StringComparison.OrdinalIgnoreCase))
                {
                    var line = LineOf(text, m.Index);
                    facts.AddFinding(FindingBuilder.Create(
                        "csharp-xss", "XSS", "medium", "CANDIDATE", ConfidenceScale.Candidate,
                        relative, line,
                        $"ASPX expression may reflect untrusted data: {Truncate(expr, 80)}",
                        "aspx",
                        fix: "Encode output (HttpUtility.HtmlEncode) or use <%: %> / AntiXss.",
                        sanitizers: Array.Empty<string>(),
                        trace: new[]
                        {
                            FindingBuilder.TraceStep("sink", relative, line, expr)
                        }));
                }
            }

            foreach (Match m in CodeBlock.Matches(text))
            {
                var code = m.Groups["code"].Value;
                var line = LineOf(text, m.Index);
                if (code.Contains("Response.Write", StringComparison.OrdinalIgnoreCase)
                    && code.Contains("Request", StringComparison.OrdinalIgnoreCase)
                    && !IsEncoded(code))
                {
                    facts.AddFinding(FindingBuilder.Create(
                        "csharp-xss", "XSS", "medium", "CANDIDATE", ConfidenceScale.Candidate,
                        relative, line,
                        "ASPX inline Response.Write with Request data",
                        "aspx",
                        fix: "HtmlEncode before Response.Write.",
                        trace: new[]
                        {
                            FindingBuilder.TraceStep("source", relative, line, "Request"),
                            FindingBuilder.TraceStep("sink", relative, line, "Response.Write")
                        }));
                }
                if ((code.Contains("SqlCommand", StringComparison.OrdinalIgnoreCase)
                     || code.Contains("ExecuteNonQuery", StringComparison.OrdinalIgnoreCase))
                    && (code.Contains("Request", StringComparison.OrdinalIgnoreCase) || code.Contains("+")))
                {
                    facts.AddFinding(FindingBuilder.Create(
                        "csharp-sql-injection", "SQL_INJECTION", "high", "CANDIDATE", ConfidenceScale.Candidate,
                        relative, line,
                        "ASPX inline SQL sink may concatenate Request data",
                        "aspx",
                        fix: "Use SqlParameter; never concatenate Request into SQL.",
                        trace: new[]
                        {
                            FindingBuilder.TraceStep("sink", relative, line, "SqlCommand")
                        }));
                }
            }
        }
    }

    private static Dictionary<string, string> ParseAttrs(string raw)
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (Match m in Attr.Matches(raw))
        {
            map[m.Groups["k"].Value] = m.Groups["v"].Value;
        }
        return map;
    }

    private static string? GetAttr(Dictionary<string, string> attrs, string key) =>
        attrs.TryGetValue(key, out var v) ? v : null;

    private static string? ResolveCaseInsensitive(string root, string baseDir, string relativePath)
    {
        var combined = Path.GetFullPath(Path.Combine(baseDir, relativePath.Replace('/', Path.DirectorySeparatorChar)));
        if (File.Exists(combined))
        {
            return combined;
        }

        // Linux case-insensitive fallback within the same directory
        var dir = Path.GetDirectoryName(combined);
        var name = Path.GetFileName(combined);
        if (dir == null || !Directory.Exists(dir))
        {
            return null;
        }

        var match = Directory.EnumerateFiles(dir)
            .FirstOrDefault(f => string.Equals(Path.GetFileName(f), name, StringComparison.OrdinalIgnoreCase));
        return match;
    }

    private static int LineOf(string text, int index) => text[..Math.Max(0, index)].Count(c => c == '\n') + 1;

    private static string Truncate(string s, int n) => s.Length <= n ? s : s[..n] + "...";

    private static bool IsEncoded(string expr) =>
        expr.Contains("HtmlEncode", StringComparison.OrdinalIgnoreCase)
        || expr.Contains("HttpUtility.HtmlEncode", StringComparison.OrdinalIgnoreCase)
        || expr.Contains("AntiXss", StringComparison.OrdinalIgnoreCase)
        || expr.Contains("<%:");
}
