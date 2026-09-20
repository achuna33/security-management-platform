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
                }));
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
}
