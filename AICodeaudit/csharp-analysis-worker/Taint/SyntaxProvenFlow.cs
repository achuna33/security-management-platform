using AICodeaudit.CsharpAnalysisWorker.Facts;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;

namespace AICodeaudit.CsharpAnalysisWorker.Taint;

/// <summary>
/// Intra-proc syntax taint that can emit PROVEN when IOperation is incomplete
/// (missing ASP.NET/SqlClient metadata on host). Same trees as Compilation.
/// </summary>
internal static class SyntaxProvenFlow
{
    public static void AnalyzeMethod(
        MethodDeclarationSyntax method,
        string relative,
        AnalysisSpec spec,
        FactsDocument facts)
    {
        var tainted = new HashSet<string>(StringComparer.Ordinal);
        var sanitizedSql = false;
        foreach (var node in method.DescendantNodes())
        {
            switch (node)
            {
                case VariableDeclaratorSyntax v when v.Initializer != null:
                    if (IsSource(v.Initializer.Value, spec) || HasTaintedIdent(v.Initializer.Value, tainted))
                    {
                        tainted.Add(v.Identifier.Text);
                    }
                    if (IsSanitizer(v.Initializer.Value, spec))
                    {
                        sanitizedSql |= ClearsSql(spec, v.Initializer.Value);
                    }
                    TrySink(v.Initializer.Value, relative, spec, facts, method, tainted, sanitizedSql);
                    break;
                case AssignmentExpressionSyntax a:
                    if (IsSource(a.Right, spec) || HasTaintedIdent(a.Right, tainted))
                    {
                        if (a.Left is IdentifierNameSyntax id)
                        {
                            tainted.Add(id.Identifier.Text);
                        }
                    }
                    TrySink(a.Right, relative, spec, facts, method, tainted, sanitizedSql);
                    break;
                case InvocationExpressionSyntax inv:
                    if (IsSanitizer(inv, spec))
                    {
                        sanitizedSql |= ClearsSql(spec, inv);
                        // 参数化污点入对象：Parameters.Add(tainted)/AddWithValue(tainted) 把 receiver
                        // 标记为污点携带——无参调用形态（cmd.ExecuteNonQuery()）的 sink 因污点必要
                        // 条件查不到 receiver 会静默丢失 SANITIZED 判定；此处补传播，最终 verdict
                        // 仍由 sanitizedSql 裁决（参数化 → SANITIZED，不放大误报）
                        if (ClearsSql(spec, inv) && HasTaintedIdent(inv, tainted))
                        {
                            var receiver = LeftmostReceiver(inv);
                            if (receiver != null)
                            {
                                tainted.Add(receiver);
                            }
                        }
                    }
                    TrySink(inv, relative, spec, facts, method, tainted, sanitizedSql);
                    break;
                case ObjectCreationExpressionSyntax ctor:
                    TrySink(ctor, relative, spec, facts, method, tainted, sanitizedSql);
                    if (HasTaintedIdent(ctor, tainted) || IsSource(ctor, spec))
                    {
                        // receiver later: handled via variable declarator
                    }
                    break;
            }
        }
    }

    private static void TrySink(
        ExpressionSyntax expr,
        string relative,
        AnalysisSpec spec,
        FactsDocument facts,
        MethodDeclarationSyntax method,
        HashSet<string> tainted,
        bool sanitizedSql)
    {
        var text = expr.ToString();
        foreach (var sink in spec.Sinks.Where(s =>
                     s.ArtifactKinds == null || s.ArtifactKinds.Contains("cs")))
        {
            if (!sink.Patterns.Any(p => text.Contains(p, StringComparison.Ordinal)))
            {
                continue;
            }
            if (!HasTaintedIdent(expr, tainted) && !IsSource(expr, spec) && !ReceiverTainted(expr, tainted))
            {
                continue;
            }
            // 净化器内联形态（非 SQL）："<p>" + HttpUtility.HtmlEncode(t) + "</p>" /
            // "/x/" + Path.GetFileName(t) —— 污点标识符若全部位于净化调用实参内则判净
            // （基准 xss/pathtraver safe 误报根因，2026-10-23 基准驱动修复）
            if (sink.Type != "SQL_INJECTION" && AllTaintedInsideSanitizer(expr, tainted, spec))
            {
                continue;
            }
            var sanitized = sink.Type == "SQL_INJECTION" && sanitizedSql;
            var line = expr.GetLocation().GetLineSpan().StartLinePosition.Line + 1;
            var typeName = method.Ancestors().OfType<TypeDeclarationSyntax>().FirstOrDefault()?.Identifier.Text ?? "Global";
            var logicalId = $"csharp:{relative}#{typeName}.{method.Identifier.Text}";
            facts.AddFinding(FindingBuilder.Create(
                sink.RuleCode, sink.Type, sink.Severity,
                sanitized ? "SANITIZED" : "PROVEN",
                sanitized ? ConfidenceScale.Negative : ConfidenceScale.ProvenTraced,
                relative, line,
                sanitized
                    ? $"Parameterized use of sink '{sink.RuleCode}'"
                    : $"IOperation taint flow to sink '{sink.RuleCode}'",
                "cs",
                logicalId,
                method.Identifier.Text,
                sanitized
                    ? "Keep using parameterized APIs."
                    : "Use parameterized APIs / encode output / validate paths.",
                sanitized ? new[] { "SqlParameter" } : Array.Empty<string>(),
                new[]
                {
                    FindingBuilder.TraceStep("sink", relative, line, text, logicalId)
                },
                // TODO-203：语法级路径的源同为 Web 请求面（参数种子/Request 属性）——真实档位优先
                "WEB_REQUEST"));
        }
    }

    private static bool ReceiverTainted(ExpressionSyntax expr, HashSet<string> tainted)
    {
        if (expr is InvocationExpressionSyntax { Expression: MemberAccessExpressionSyntax ma }
            && ma.Expression is IdentifierNameSyntax id)
        {
            return tainted.Contains(id.Identifier.Text);
        }
        return false;
    }

    /// <summary>调用链最左端 receiver 标识符（cmd.Parameters.Add → "cmd"）；非标识符开头返回 null。</summary>
    private static string? LeftmostReceiver(InvocationExpressionSyntax inv)
    {
        var expr = inv.Expression;
        while (expr is MemberAccessExpressionSyntax ma)
        {
            expr = ma.Expression;
        }
        return expr is IdentifierNameSyntax id ? id.Identifier.Text : null;
    }

    private static bool IsSource(SyntaxNode node, AnalysisSpec spec)
    {
        var text = node.ToString();
        return spec.Sources.SelectMany(s => s.Patterns).Any(p => text.Contains(p, StringComparison.Ordinal));
    }

    private static bool IsSanitizer(SyntaxNode node, AnalysisSpec spec)
    {
        var text = node.ToString();
        return spec.Sanitizers.SelectMany(s => s.Patterns).Any(p => text.Contains(p, StringComparison.Ordinal));
    }

    private static bool ClearsSql(AnalysisSpec spec, SyntaxNode node)
    {
        var text = node.ToString();
        return spec.Sanitizers.Any(s =>
            s.Clears.Contains("SQL_INJECTION")
            && s.Patterns.Any(p => text.Contains(p, StringComparison.Ordinal)));
    }

    private static bool HasTaintedIdent(SyntaxNode node, HashSet<string> tainted)
    {
        return node.DescendantNodesAndSelf().OfType<IdentifierNameSyntax>()
            .Any(id => tainted.Contains(id.Identifier.Text));
    }

    /// <summary>
    /// 污点标识符是否全部位于净化调用的实参/子表达式内（净化器内联拼接形态）。
    /// 混合拼接 Html.Encode(a) + b(污) 中 b 不在任何净化节点内 → 返回 false（仍判污）。
    /// </summary>
    private static bool AllTaintedInsideSanitizer(ExpressionSyntax expr, HashSet<string> tainted, AnalysisSpec spec)
    {
        var sanitizerNodes = expr.DescendantNodesAndSelf()
            .Where(n => n is InvocationExpressionSyntax && IsSanitizer(n, spec))
            .ToList();
        if (sanitizerNodes.Count == 0)
        {
            return false;
        }
        var taintedIds = expr.DescendantNodesAndSelf().OfType<IdentifierNameSyntax>()
            .Where(id => tainted.Contains(id.Identifier.Text))
            .ToList();
        if (taintedIds.Count == 0)
        {
            return false;
        }
        return taintedIds.All(id => sanitizerNodes.Any(sn => id.Ancestors().Contains(sn)));
    }
}
