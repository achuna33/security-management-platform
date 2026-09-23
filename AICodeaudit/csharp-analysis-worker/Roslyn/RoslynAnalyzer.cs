using AICodeaudit.CsharpAnalysisWorker.Facts;
using AICodeaudit.CsharpAnalysisWorker.Inventory;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using Microsoft.CodeAnalysis.Operations;
using System.Text.RegularExpressions;

namespace AICodeaudit.CsharpAnalysisWorker.Roslyn;

public sealed class RoslynAnalyzer
{
    private static readonly Regex HttpAttr = new(@"Http(Get|Post|Put|Delete|Patch)", RegexOptions.Compiled);

    public void Analyze(ProjectInventory inventory, FactsDocument facts)
    {
        var parsed = new List<(SyntaxTree Tree, string Relative, CompilationUnitSyntax Root)>();
        foreach (var file in inventory.CsharpFiles)
        {
            var relative = inventory.Rel(file);
            string code;
            try
            {
                code = File.ReadAllText(file);
            }
            catch (Exception ex)
            {
                facts.AddParseError(relative, "Failed to read file: " + ex.Message);
                continue;
            }

            SyntaxTree tree;
            try
            {
                tree = CSharpSyntaxTree.ParseText(code, path: relative);
            }
            catch (Exception ex)
            {
                facts.AddParseError(relative, ex.Message);
                continue;
            }

            var root = tree.GetCompilationUnitRoot();
            foreach (var diagnostic in tree.GetDiagnostics().Where(d => d.Severity == DiagnosticSeverity.Error).Take(20))
            {
                var line = diagnostic.Location.GetLineSpan().StartLinePosition.Line + 1;
                facts.AddParseError(relative, diagnostic.GetMessage(), line);
            }

            ExtractTypes(root, relative, facts);
            ExtractRoutes(root, relative, facts);
            ExtractCalls(root, relative, facts);
            ExtractShallowSinkHits(root, relative, code, facts);
            parsed.Add((tree, relative, root));
        }
        BindCalleesWithCompilation(parsed, facts);
        ResolveCallees(facts);
    }

    private static void ExtractTypes(CompilationUnitSyntax root, string relative, FactsDocument facts)
    {
        foreach (var type in root.DescendantNodes().OfType<TypeDeclarationSyntax>())
        {
            var ns = type.Ancestors().OfType<BaseNamespaceDeclarationSyntax>().FirstOrDefault()?.Name.ToString() ?? "";
            var fqcn = string.IsNullOrEmpty(ns) ? type.Identifier.Text : ns + "." + type.Identifier.Text;
            var typeSpan = type.GetLocation().GetLineSpan();
            facts.AddSymbol(new Dictionary<string, object?>
            {
                ["kind"] = "class",
                ["name"] = type.Identifier.Text,
                ["fqcn"] = fqcn,
                ["namespace"] = ns,
                ["file"] = relative,
                ["startLine"] = typeSpan.StartLinePosition.Line + 1,
                ["endLine"] = typeSpan.EndLinePosition.Line + 1
            });

            foreach (var method in type.Members.OfType<MethodDeclarationSyntax>())
            {
                var methodSpan = method.GetLocation().GetLineSpan();
                var logicalId = $"csharp:{relative}#{fqcn}.{method.Identifier.Text}";
                facts.AddSymbol(new Dictionary<string, object?>
                {
                    ["kind"] = "method",
                    ["name"] = method.Identifier.Text,
                    ["fqcn"] = fqcn + "." + method.Identifier.Text,
                    ["namespace"] = ns,
                    ["className"] = fqcn,
                    ["file"] = relative,
                    ["startLine"] = methodSpan.StartLinePosition.Line + 1,
                    ["endLine"] = methodSpan.EndLinePosition.Line + 1,
                    ["logicalId"] = logicalId
                });
            }
        }
    }

    private static void ExtractRoutes(CompilationUnitSyntax root, string relative, FactsDocument facts)
    {
        foreach (var method in root.DescendantNodes().OfType<MethodDeclarationSyntax>())
        {
            foreach (var attr in method.AttributeLists.SelectMany(a => a.Attributes))
            {
                var name = attr.Name.ToString();
                if (!HttpAttr.IsMatch(name) && !name.Contains("Route", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                var http = "ANY";
                var m = HttpAttr.Match(name);
                if (m.Success)
                {
                    http = m.Groups[1].Value.ToUpperInvariant();
                }

                string? uri = null;
                if (attr.ArgumentList?.Arguments.FirstOrDefault() is { } first
                    && first.Expression is LiteralExpressionSyntax lit)
                {
                    uri = lit.Token.ValueText;
                }

                var line = attr.GetLocation().GetLineSpan().StartLinePosition.Line + 1;
                var owner = method.Ancestors().OfType<TypeDeclarationSyntax>().FirstOrDefault()?.Identifier.Text;
                facts.AddRoute(new Dictionary<string, object?>
                {
                    ["framework"] = "aspnet-core",
                    ["httpMethod"] = http,
                    ["uri"] = uri,
                    ["action"] = owner == null ? method.Identifier.Text : owner + "." + method.Identifier.Text,
                    ["file"] = relative,
                    ["line"] = line
                });
            }
        }

        foreach (var invocation in root.DescendantNodes().OfType<InvocationExpressionSyntax>())
        {
            var text = invocation.Expression.ToString();
            if (!text.Contains("MapGet", StringComparison.Ordinal)
                && !text.Contains("MapPost", StringComparison.Ordinal)
                && !text.Contains("MapPut", StringComparison.Ordinal)
                && !text.Contains("MapDelete", StringComparison.Ordinal))
            {
                continue;
            }

            var http = text.Contains("MapPost") ? "POST"
                : text.Contains("MapPut") ? "PUT"
                : text.Contains("MapDelete") ? "DELETE"
                : "GET";
            string? uri = null;
            if (invocation.ArgumentList.Arguments.FirstOrDefault()?.Expression is LiteralExpressionSyntax lit)
            {
                uri = lit.Token.ValueText;
            }

            facts.AddRoute(new Dictionary<string, object?>
            {
                ["framework"] = "aspnet-core",
                ["httpMethod"] = http,
                ["uri"] = uri,
                ["action"] = text,
                ["file"] = relative,
                ["line"] = invocation.GetLocation().GetLineSpan().StartLinePosition.Line + 1
            });
        }
    }

    private static void ExtractCalls(CompilationUnitSyntax root, string relative, FactsDocument facts)
    {
        foreach (var method in root.DescendantNodes().OfType<MethodDeclarationSyntax>())
        {
            var owner = method.Ancestors().OfType<TypeDeclarationSyntax>().FirstOrDefault();
            if (owner is null)
            {
                continue;
            }

            var ns = owner.Ancestors().OfType<BaseNamespaceDeclarationSyntax>().FirstOrDefault()?.Name.ToString() ?? "";
            var fqcn = string.IsNullOrEmpty(ns) ? owner.Identifier.Text : ns + "." + owner.Identifier.Text;
            var callerLogicalId = $"csharp:{relative}#{fqcn}.{method.Identifier.Text}";

            foreach (var invocation in method.DescendantNodes().OfType<InvocationExpressionSyntax>())
            {
                var calleeName = invocation.Expression switch
                {
                    MemberAccessExpressionSyntax ma => ma.Name.Identifier.Text,
                    IdentifierNameSyntax id => id.Identifier.Text,
                    _ => invocation.Expression.ToString()
                };
                var line = invocation.GetLocation().GetLineSpan().StartLinePosition.Line + 1;
                facts.AddCall(new Dictionary<string, object?>
                {
                    ["from"] = method.Identifier.Text,
                    ["to"] = calleeName,
                    ["kind"] = "instance",
                    ["file"] = relative,
                    ["line"] = line,
                    ["argCount"] = invocation.ArgumentList.Arguments.Count,
                    ["confidence"] = "MEDIUM",
                    ["callerLogicalId"] = callerLogicalId,
                    ["calleeLogicalId"] = null
                });
            }
        }
    }

    private static void BindCalleesWithCompilation(
        List<(SyntaxTree Tree, string Relative, CompilationUnitSyntax Root)> parsed,
        FactsDocument facts)
    {
        if (parsed.Count == 0)
        {
            return;
        }

        var compilation = CSharpCompilation.Create(
            "csharp-call-bind",
            parsed.Select(p => p.Tree),
            LoadMetadataReferences(),
            new CSharpCompilationOptions(OutputKind.DynamicallyLinkedLibrary, concurrentBuild: false));

        foreach (var (tree, relative, root) in parsed)
        {
            var model = compilation.GetSemanticModel(tree, ignoreAccessibility: true);
            foreach (var method in root.DescendantNodes().OfType<MethodDeclarationSyntax>())
            {
                foreach (var invocation in method.DescendantNodes().OfType<InvocationExpressionSyntax>())
                {
                    var symbol = model.GetSymbolInfo(invocation).Symbol as IMethodSymbol
                                 ?? (model.GetOperation(invocation) as IInvocationOperation)?.TargetMethod;
                    var logicalId = LogicalIdFor(symbol);
                    if (logicalId == null)
                    {
                        continue;
                    }

                    var line = invocation.GetLocation().GetLineSpan().StartLinePosition.Line + 1;
                    var calleeName = CalleeName(invocation);
                    foreach (var call in facts.Calls)
                    {
                        if (!string.Equals(call.GetValueOrDefault("file")?.ToString(), relative, StringComparison.Ordinal))
                        {
                            continue;
                        }
                        if (!Equals(Convert.ToInt32(call.GetValueOrDefault("line") ?? 0), line))
                        {
                            continue;
                        }
                        if (!string.Equals(call.GetValueOrDefault("to")?.ToString(), calleeName, StringComparison.Ordinal))
                        {
                            continue;
                        }
                        if (!string.IsNullOrWhiteSpace(call.GetValueOrDefault("calleeLogicalId")?.ToString()))
                        {
                            continue;
                        }
                        call["calleeLogicalId"] = logicalId;
                        call["confidence"] = "HIGH";
                        break;
                    }
                }
            }
        }
    }

    private static string CalleeName(InvocationExpressionSyntax invocation)
    {
        return invocation.Expression switch
        {
            MemberAccessExpressionSyntax ma => ma.Name.Identifier.Text,
            IdentifierNameSyntax id => id.Identifier.Text,
            _ => invocation.Expression.ToString()
        };
    }

    private static string? LogicalIdFor(IMethodSymbol? symbol)
    {
        if (symbol == null || symbol.DeclaringSyntaxReferences.Length == 0)
        {
            return null;
        }
        var syntax = symbol.DeclaringSyntaxReferences[0];
        var file = syntax.SyntaxTree.FilePath.Replace('\\', '/');
        if (string.IsNullOrWhiteSpace(file))
        {
            return null;
        }
        var type = symbol.ContainingType;
        if (type == null)
        {
            return null;
        }
        var ns = type.ContainingNamespace == null || type.ContainingNamespace.IsGlobalNamespace
            ? ""
            : type.ContainingNamespace.ToDisplayString();
        var typeName = type.Name;
        if (type.ContainingType != null)
        {
            typeName = type.ToDisplayString(SymbolDisplayFormat.MinimallyQualifiedFormat).Replace('+', '.');
        }
        var fqcn = string.IsNullOrEmpty(ns) ? typeName : ns + "." + typeName;
        return $"csharp:{file}#{fqcn}.{symbol.Name}";
    }

    private static List<MetadataReference> LoadMetadataReferences()
    {
        var list = new List<MetadataReference>();
        var tpa = AppContext.GetData("TRUSTED_PLATFORM_ASSEMBLIES") as string;
        if (string.IsNullOrEmpty(tpa))
        {
            return list;
        }
        foreach (var path in tpa.Split(Path.PathSeparator))
        {
            if (!File.Exists(path) || !path.EndsWith(".dll", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }
            try
            {
                list.Add(MetadataReference.CreateFromFile(path));
            }
            catch
            {
                // skip bad ref
            }
        }
        return list;
    }

    internal static void ResolveCallees(FactsDocument facts)
    {
        var byName = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
        foreach (var symbol in facts.Symbols)
        {
            var kind = symbol.GetValueOrDefault("kind")?.ToString();
            var logicalId = symbol.GetValueOrDefault("logicalId")?.ToString();
            var name = symbol.GetValueOrDefault("name")?.ToString();
            if (string.IsNullOrWhiteSpace(logicalId) || string.IsNullOrWhiteSpace(name))
            {
                continue;
            }
            if (kind is not ("method" or "function" or "il-method"))
            {
                continue;
            }
            if (!byName.TryGetValue(name, out var names))
            {
                names = new List<string>();
                byName[name] = names;
            }
            names.Add(logicalId);
        }

        foreach (var call in facts.Calls)
        {
            var existing = call.GetValueOrDefault("calleeLogicalId")?.ToString();
            if (!string.IsNullOrWhiteSpace(existing))
            {
                continue;
            }
            var to = call.GetValueOrDefault("to")?.ToString();
            if (string.IsNullOrWhiteSpace(to))
            {
                continue;
            }
            var file = call.GetValueOrDefault("file")?.ToString() ?? "";
            if (byName.TryGetValue(to, out var hits) && hits.Count == 1)
            {
                call["calleeLogicalId"] = hits[0];
                call["confidence"] = "HIGH";
                continue;
            }
            if (hits != null && hits.Count > 1)
            {
                var sameFile = hits.Where(id => id.Contains(":" + file + "#", StringComparison.Ordinal)
                    || id.Contains(":" + file.Replace('\\', '/') + "#", StringComparison.Ordinal)).ToList();
                if (sameFile.Count == 1)
                {
                    call["calleeLogicalId"] = sameFile[0];
                    call["confidence"] = "MEDIUM";
                }
            }
        }
    }

    private static void ExtractShallowSinkHits(
        CompilationUnitSyntax root, string relative, string code, FactsDocument facts)
    {
        // Shallow CA300x-style hits; deep taint is L2.
        var sinks = new (string Pattern, string Rule, string Type, string Severity)[]
        {
            ("BinaryFormatter", "csharp-insecure-deserialization", "INSECURE_DESERIALIZATION", "critical"),
            ("FromSqlRaw", "csharp-sql-injection", "SQL_INJECTION", "high"),
            ("ExecuteSqlRaw", "csharp-sql-injection", "SQL_INJECTION", "high"),
            ("Html.Raw", "csharp-xss", "XSS", "medium"),
            ("Process.Start", "csharp-command-injection", "COMMAND_INJECTION", "critical")
        };

        foreach (var (pattern, rule, type, severity) in sinks)
        {
            var idx = 0;
            while ((idx = code.IndexOf(pattern, idx, StringComparison.Ordinal)) >= 0)
            {
                var line = code[..idx].Count(c => c == '\n') + 1;
                var method = NearestMethod(root, line);
                var logicalId = method == null ? null : $"csharp:{relative}#{method}";
                facts.AddFinding(FindingBuilder.Create(
                    rule, type, severity, "CANDIDATE", 0.55,
                    relative, line,
                    $"Shallow sink pattern '{pattern}' detected",
                    "cs",
                    logicalId,
                    method,
                    "Review data flow into this sink; prefer parameterized / encoded APIs.",
                    trace: new[]
                    {
                        FindingBuilder.TraceStep("sink", relative, line, pattern, logicalId)
                    }));
                idx += pattern.Length;
            }
        }
    }

    private static string? NearestMethod(CompilationUnitSyntax root, int line)
    {
        foreach (var method in root.DescendantNodes().OfType<MethodDeclarationSyntax>())
        {
            var span = method.GetLocation().GetLineSpan();
            var start = span.StartLinePosition.Line + 1;
            var end = span.EndLinePosition.Line + 1;
            if (line >= start && line <= end)
            {
                var owner = method.Ancestors().OfType<TypeDeclarationSyntax>().FirstOrDefault()?.Identifier.Text;
                return owner == null ? method.Identifier.Text : owner + "." + method.Identifier.Text;
            }
        }
        return null;
    }
}
