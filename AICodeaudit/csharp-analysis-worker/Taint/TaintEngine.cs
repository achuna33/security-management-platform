using AICodeaudit.CsharpAnalysisWorker.Facts;
using AICodeaudit.CsharpAnalysisWorker.Inventory;
using YamlDotNet.Serialization;
using YamlDotNet.Serialization.NamingConventions;

namespace AICodeaudit.CsharpAnalysisWorker.Taint;

public sealed class AnalysisSpec
{
    public List<SpecEntry> Sources { get; set; } = new();
    public List<SinkEntry> Sinks { get; set; } = new();
    public List<SanitizerEntry> Sanitizers { get; set; } = new();
    public List<SpecEntry> FrameworkEntries { get; set; } = new();
}

public class SpecEntry
{
    public string Id { get; set; } = "";
    public List<string> Patterns { get; set; } = new();
    public List<string>? Frameworks { get; set; }
}

public sealed class SinkEntry : SpecEntry
{
    public string RuleCode { get; set; } = "";
    public string Type { get; set; } = "";
    public string Severity { get; set; } = "medium";
    public List<string>? ArtifactKinds { get; set; }
}

public sealed class SanitizerEntry : SpecEntry
{
    public List<string> Clears { get; set; } = new();
}

public static class SpecLoader
{
    public static AnalysisSpec Load(string? specsDir = null)
    {
        var dir = specsDir ?? Path.Combine(AppContext.BaseDirectory, "Specs");
        var path = Path.Combine(dir, "sources-sinks-sanitizers.yml");
        if (!File.Exists(path))
        {
            // fallback to content root / repo Specs
            var alt = Path.Combine(Directory.GetCurrentDirectory(), "Specs", "sources-sinks-sanitizers.yml");
            path = File.Exists(alt) ? alt : path;
        }

        if (!File.Exists(path))
        {
            return new AnalysisSpec();
        }

        var yaml = File.ReadAllText(path);
        var deserializer = new DeserializerBuilder()
            .WithNamingConvention(CamelCaseNamingConvention.Instance)
            .IgnoreUnmatchedProperties()
            .Build();
        return deserializer.Deserialize<AnalysisSpec>(yaml) ?? new AnalysisSpec();
    }
}

/// <summary>
/// Line-level YAML taint for IL decompile text only. Caps at CANDIDATE.
/// Source .cs analysis uses <see cref="CompilationTaintEngine"/>.
/// </summary>
public sealed class TaintEngine
{
    private readonly AnalysisSpec _spec;

    public TaintEngine(AnalysisSpec? spec = null)
    {
        _spec = spec ?? SpecLoader.Load();
    }

    public void Analyze(ProjectInventory inventory, FactsDocument facts)
    {
        foreach (var file in inventory.CsharpFiles)
        {
            var relative = inventory.Rel(file);
            string code;
            try
            {
                code = File.ReadAllText(file);
            }
            catch
            {
                continue;
            }

            AnalyzeFile(relative, code, facts);
        }
    }

    public void AnalyzeText(string relative, string code, FactsDocument facts) =>
        AnalyzeFile(relative, code, facts);

    internal void AnalyzeFile(string relative, string code, FactsDocument facts)
    {
        var lines = code.Replace("\r\n", "\n").Split('\n');
        var tainted = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var guarded = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var sourceHits = new List<(int Line, string Expr)>();
        var sanitizersSeen = new List<string>();

        for (var i = 0; i < lines.Length; i++)
        {
            var line = lines[i];
            var lineNo = i + 1;

            foreach (var source in _spec.Sources.Where(s => s.Frameworks == null
                         || s.Frameworks.Count == 0
                         || s.Frameworks.Any(f => f is "aspnet-core" or "aspnet-mvc" or "webforms")))
            {
                foreach (var pattern in source.Patterns)
                {
                    if (line.Contains(pattern, StringComparison.Ordinal))
                    {
                        sourceHits.Add((lineNo, pattern));
                        foreach (var ident in ExtractAssignedIdentifiers(line))
                        {
                            tainted.Add(ident);
                        }
                        // request params themselves are tainted keys
                        tainted.Add(pattern);
                    }
                }
            }

            foreach (var san in _spec.Sanitizers)
            {
                foreach (var pattern in san.Patterns)
                {
                    if (line.Contains(pattern, StringComparison.Ordinal))
                    {
                        sanitizersSeen.Add(pattern);
                        // clearing all tainted when sanitizer applied on RHS assignment target
                        foreach (var ident in ExtractAssignedIdentifiers(line))
                        {
                            tainted.Remove(ident);
                        }
                    }
                }
            }

            // TODO-188③ 拒绝式守卫净化：污点标识符先经「含路径分隔符片段即拒绝」的早退
            // 守卫（if (v.Contains("..") || v.Contains('/')) { ... return; }）——其后 sink
            // 不再计污点。保守双闸：检查常量/字符量须含 ../、/、\ 片段（分支过滤常量不
            // 净化），且守卫行起 4 行内出现 return/throw（拒绝语义而非观察）。与 Java
            // SingleMethodTaintAnalyzer.rejectGuarded 同型（TODO-186③）。
            // 行级引擎参数源不进 ident 集（sink 走 sourceHits 全局兜底），故除清污点外
            // 另记 guarded 集，sink 行引用守卫变量且无其他污点命中时按净化跳过。
            foreach (var ident in tainted.ToList())
            {
                if (RejectingPathGuardOn(line, ident) && RejectsShortlyAfter(lines, i))
                {
                    tainted.Remove(ident);
                    guarded.Add(ident);
                }
            }
            foreach (var guardMatch in System.Text.RegularExpressions.Regex.Matches(line,
                         "\\b([A-Za-z_][A-Za-z0-9_]*)\\.(?:Contains|StartsWith)\\(\\s*(\"([^\"]*)\"|'([^']*)')\\s*\\)",
                         System.Text.RegularExpressions.RegexOptions.IgnoreCase))
            {
                var m = (System.Text.RegularExpressions.Match)guardMatch;
                var ident = m.Groups[1].Value;
                var literal = m.Groups[2].Value.Trim('"', '\'');
                if ((literal.Contains("..") || literal.Contains('/') || literal.Contains('\\'))
                    && RejectsShortlyAfter(lines, i))
                {
                    guarded.Add(ident);
                    tainted.Remove(ident);
                }
            }

            foreach (var sink in _spec.Sinks.Where(s =>
                         s.ArtifactKinds == null || s.ArtifactKinds.Contains("cs") || s.ArtifactKinds.Contains("il")))
            {
                foreach (var pattern in sink.Patterns)
                {
                    if (!line.Contains(pattern, StringComparison.Ordinal))
                    {
                        continue;
                    }

                    // TODO-188③：守卫净化的 sink 拦截——行引用守卫变量且无「非守卫」污点
                    // 命中时按净化跳过（其他污点变量同行仍照常判定，不吞真实命中）
                    var guardedHit = guarded.Count > 0
                                     && guarded.Any(g => line.Contains(g, StringComparison.OrdinalIgnoreCase));
                    if (guardedHit && !tainted.Any(t => line.Contains(t, StringComparison.OrdinalIgnoreCase)))
                    {
                        continue;
                    }

                    var usesTaint = tainted.Count > 0 && (
                        tainted.Any(t => line.Contains(t, StringComparison.OrdinalIgnoreCase))
                        || sourceHits.Count > 0 && LooksConcatenated(line));

                    if (!usesTaint && sourceHits.Count == 0)
                    {
                        continue;
                    }

                    var effectiveSanitizers = sanitizersSeen
                        .Where(s => _spec.Sanitizers.Any(x =>
                            x.Patterns.Contains(s) && x.Clears.Contains(sink.Type)))
                        .Distinct()
                        .ToList();

                    string verdict;
                    double confidence;
                    if (effectiveSanitizers.Count > 0)
                    {
                        verdict = "SANITIZED";
                        confidence = ConfidenceScale.Negative;
                    }
                    else if (usesTaint && sourceHits.Count > 0)
                    {
                        // M0: line-level YAML is not IFDS. Cap at CANDIDATE until Compilation/IOperation.
                        verdict = "CANDIDATE";
                        confidence = ConfidenceScale.Candidate;
                    }
                    else if (sourceHits.Count > 0)
                    {
                        verdict = "CANDIDATE";
                        confidence = ConfidenceScale.Candidate;
                    }
                    else
                    {
                        continue;
                    }

                    var src = sourceHits.LastOrDefault();
                    var logicalId = facts.Symbols
                        .Where(s => string.Equals(s.GetValueOrDefault("file")?.ToString(), relative)
                                    && string.Equals(s.GetValueOrDefault("kind")?.ToString(), "method")
                                    && AsInt(s.GetValueOrDefault("startLine")) <= lineNo
                                    && AsInt(s.GetValueOrDefault("endLine")) >= lineNo)
                        .Select(s => s.GetValueOrDefault("logicalId")?.ToString())
                        .FirstOrDefault();

                    var trace = new List<Dictionary<string, object?>>();
                    if (src.Line > 0)
                    {
                        trace.Add(FindingBuilder.TraceStep("source", relative, src.Line, src.Expr, logicalId));
                    }
                    trace.Add(FindingBuilder.TraceStep("sink", relative, lineNo, pattern, logicalId));

                    facts.AddFinding(FindingBuilder.Create(
                        sink.RuleCode, sink.Type, sink.Severity, verdict, confidence,
                        relative, lineNo,
                        $"Taint flow to sink '{pattern}'" + (src.Line > 0 ? $" from '{src.Expr}'" : ""),
                        "cs",
                        logicalId,
                        logicalId?.Split('#').LastOrDefault(),
                        "Use parameterized APIs / encode output / validate paths.",
                        effectiveSanitizers,
                        trace,
                        src.Expr));
                }
            }
        }
    }

    private static bool LooksConcatenated(string line) =>
        line.Contains('+') || line.Contains("$\"") || line.Contains("string.Format", StringComparison.OrdinalIgnoreCase);

    private static IEnumerable<string> ExtractAssignedIdentifiers(string line)
    {
        var eq = line.IndexOf('=');
        if (eq <= 0)
        {
            yield break;
        }
        var left = line[..eq].Trim();
        // strip type annotations: "var x" / "string x"
        var parts = left.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length == 0)
        {
            yield break;
        }
        var name = parts[^1].Trim().TrimStart('@');
        if (name.Length > 0 && (char.IsLetter(name[0]) || name[0] == '_'))
        {
            yield return name;
        }
    }

    private static int AsInt(object? value) =>
        value is int i ? i : value is long l ? (int)l : int.TryParse(value?.ToString(), out var n) ? n : 0;

    /// <summary>TODO-188③：行内对 ident 的「路径分隔符常量」Contains/StartsWith 检查（拒绝式守卫的检查面）。</summary>
    private static bool RejectingPathGuardOn(string line, string ident)
    {
        var guard = System.Text.RegularExpressions.Regex.Match(line,
            "\\b" + System.Text.RegularExpressions.Regex.Escape(ident)
            + "\\.(?:Contains|StartsWith)\\(\\s*(\"([^\"]*)\"|'([^']*)')\\s*\\)",
            System.Text.RegularExpressions.RegexOptions.IgnoreCase);
        if (!guard.Success)
        {
            return false;
        }
        var literal = guard.Groups[2].Value + guard.Groups[3].Value;
        return literal.Contains("..") || literal.Contains('/') || literal.Contains('\\');
    }

    /// <summary>TODO-188③：守卫行起 4 行内出现 return/throw（拒绝语义；无早退的观察性检查不净化）。</summary>
    private static bool RejectsShortlyAfter(string[] lines, int guardIndex)
    {
        for (var j = guardIndex; j < Math.Min(lines.Length, guardIndex + 5); j++)
        {
            var trimmed = lines[j].TrimStart();
            if (trimmed.StartsWith("return", StringComparison.OrdinalIgnoreCase)
                || trimmed.StartsWith("throw", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }
        return false;
    }
}
