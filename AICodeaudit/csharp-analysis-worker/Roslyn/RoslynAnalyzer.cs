using AICodeaudit.CsharpAnalysisWorker.Facts;
using AICodeaudit.CsharpAnalysisWorker.Inventory;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using Microsoft.CodeAnalysis.Operations;
using System.Text.RegularExpressions;
using System.Text;
using System.Security.Cryptography;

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

            ExtractTypes(root, relative, code, facts);
            ExtractRoutes(root, relative, facts);
            ExtractCalls(root, relative, facts);
            ExtractShallowSinkHits(root, relative, code, facts);
            parsed.Add((tree, relative, root));
        }
        BindCalleesWithCompilation(parsed, facts);
        ResolveCallees(facts);
        new AspNetEfAuthorizationExtractor().Analyze(inventory, facts, parsed);
    }

    private static void ExtractTypes(CompilationUnitSyntax root, string relative, string source, FactsDocument facts)
    {
        var sourceSha256 = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(source))).ToLowerInvariant();
        var parsedCleanly = !root.GetDiagnostics().Any(diagnostic => diagnostic.Severity == DiagnosticSeverity.Error);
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
                    ["logicalId"] = logicalId,
                    ["sourceBoundary"] = parsedCleanly ? new Dictionary<string, object?>
                    {
                        ["contractVersion"] = 2, ["file"] = relative,
                        ["methodName"] = method.Identifier.Text, ["qualifiedName"] = fqcn + "." + method.Identifier.Text,
                        ["sourceSha256"] = sourceSha256,
                        ["byteStart"] = Encoding.UTF8.GetByteCount(source.AsSpan(0, method.SpanStart)),
                        ["byteEndExclusive"] = Encoding.UTF8.GetByteCount(source.AsSpan(0, method.Span.End)),
                        ["parser"] = "roslyn", ["parserVersion"] = typeof(CSharpSyntaxTree).Assembly.GetName().Version?.ToString(),
                        ["parseStatus"] = "PARSED",
                        ["bodyState"] = method.Body != null || method.ExpressionBody != null ? "BODY_PRESENT" : "SIGNATURE_ONLY"
                    } : null
                });
            }
        }
    }

    private static void ExtractRoutes(CompilationUnitSyntax root, string relative, FactsDocument facts)
    {
        foreach (var method in root.DescendantNodes().OfType<MethodDeclarationSyntax>())
        {
            var type = method.Ancestors().OfType<TypeDeclarationSyntax>().FirstOrDefault();
            var owner = type?.Identifier.Text;
            var controllerName = ControllerNameOf(owner);
            var classRoutePrefix = ClassRoutePrefix(type, controllerName);

            var attributeRoutes = new List<Dictionary<string, object?>>();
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

                // P1 路由模型（多语言链证据）：类级 [Route] 前缀拼接 + [controller] token 解析
                //（[Route("api/[controller]")]+[HttpGet("search")] → api/User/search）
                if (uri != null && classRoutePrefix != null)
                {
                    uri = CombineRoute(classRoutePrefix, uri);
                }
                else if (uri == null && classRoutePrefix != null && !name.Contains("Route", StringComparison.OrdinalIgnoreCase))
                {
                    uri = classRoutePrefix;
                }

                var line = attr.GetLocation().GetLineSpan().StartLinePosition.Line + 1;
                attributeRoutes.Add(new Dictionary<string, object?>
                    {
                        ["framework"] = "aspnet-core",
                        ["httpMethod"] = http,
                        ["uri"] = uri,
                        ["action"] = owner == null ? method.Identifier.Text : owner + "." + method.Identifier.Text,
                        ["file"] = relative,
                        ["line"] = line
                    });
            }

            if (attributeRoutes.Count > 0)
            {
                foreach (var route in attributeRoutes)
                {
                    facts.AddRoute(route);
                }
                continue;
            }

            // P1 路由模型：MVC 约定路由——Controller 后缀类型的公共 action（无任何
            // Route/Http 特性、类无 [Route]）按默认模板 {controller}/{action} 产出，
            // httpMethod=ANY（方法名前缀可细化：GET 查询其余任意，此处保守不猜）。
            if (controllerName != null && classRoutePrefix == null && IsPublicAction(method))
            {
                facts.AddRoute(new Dictionary<string, object?>
                {
                    ["framework"] = "aspnet-core-conventional",
                    ["httpMethod"] = "ANY",
                    ["uri"] = "/" + controllerName + "/" + method.Identifier.Text,
                    ["action"] = (owner == null ? method.Identifier.Text : owner + "." + method.Identifier.Text),
                    ["file"] = relative,
                    ["line"] = method.GetLocation().GetLineSpan().StartLinePosition.Line + 1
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

    /** 控制器短名：FooController → Foo（约定路由/`[controller]` token 解析用）。 */
    private static string? ControllerNameOf(string? typeName)
    {
        if (string.IsNullOrEmpty(typeName))
        {
            return null;
        }
        return typeName.EndsWith("Controller", StringComparison.Ordinal)
            ? typeName.Substring(0, typeName.Length - "Controller".Length)
            : null;
    }

    /** 类级 [Route] 前缀：解析字面量模板并替换 [controller]/[action] token。 */
    private static string? ClassRoutePrefix(TypeDeclarationSyntax? type, string? controllerName)
    {
        if (type == null)
        {
            return null;
        }
        foreach (var attr in type.AttributeLists.SelectMany(a => a.Attributes))
        {
            if (!attr.Name.ToString().Contains("Route", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }
            if (attr.ArgumentList?.Arguments.FirstOrDefault()?.Expression is LiteralExpressionSyntax lit)
            {
                return ResolveRouteTemplate(lit.Token.ValueText, controllerName);
            }
        }
        return null;
    }

    /** 模板 token 解析：[controller] → 控制器短名（缺短名时保守返回原文）。 */
    private static string? ResolveRouteTemplate(string? template, string? controllerName)
    {
        if (string.IsNullOrEmpty(template))
        {
            return null;
        }
        if (template.Contains("[controller]", StringComparison.OrdinalIgnoreCase) && controllerName != null)
        {
            return template.Replace("[controller]", controllerName, StringComparison.OrdinalIgnoreCase);
        }
        return template;
    }

    /** 路由段拼接：去重斜杠，保留模板参数段（{id} 等）原样。 */
    private static string CombineRoute(string prefix, string suffix)
    {
        var left = prefix.TrimEnd('/');
        var right = suffix.TrimStart('/');
        if (right.Length == 0)
        {
            return left;
        }
        return left + "/" + right;
    }

    /** 约定路由的 action 资格：public 实例方法且非构造器/Dispose 生命周期。 */
    private static bool IsPublicAction(MethodDeclarationSyntax method)
    {
        if (method.Modifiers.Any(m => m.Text is "private" or "protected" or "internal" or "static"))
        {
            return false;
        }
        return method.Identifier.Text is not ("Dispose" or "ConfigureServices" or "ToString" or "Equals" or "GetHashCode");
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
                // 实参污点门（基准驱动，2026-10-23）：浅层命中原为无条件 CANDIDATE——
                // argv 安全形态（psi.ArgumentList.Add(t); Process.Start(psi)）也被打。
                // 门语义：命中位置所在的任一调用/构造表达式，其实参携带污点标识符才保留
                //（deser 形态 new BinaryFormatter().Deserialize(t) 的外层调用实参带污点，不受影响）
                var enclosingMethod = NearestMethodSyntax(root, line);
                if (enclosingMethod != null && !AnyEnclosingCallHasTaintedArg(root, idx, enclosingMethod))
                {
                    idx += pattern.Length;
                    continue;
                }
                var method = MethodDisplayName(enclosingMethod, relative);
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

    /// <summary>浅层命中的实参污点门配套：行号 → 方法语法节点。</summary>
    private static MethodDeclarationSyntax? NearestMethodSyntax(CompilationUnitSyntax root, int line)
    {
        return root.DescendantNodes().OfType<MethodDeclarationSyntax>().FirstOrDefault(m =>
        {
            var span = m.GetLocation().GetLineSpan();
            return line >= span.StartLinePosition.Line + 1 && line <= span.EndLinePosition.Line + 1;
        });
    }

    private static string? MethodDisplayName(MethodDeclarationSyntax? method, string relative)
    {
        return method?.Identifier.Text;
    }

    /// <summary>
    /// 命中位置（绝对字符偏移）所在的所有调用/构造表达式中，是否存在实参携带污点标识符。
    /// 污点集为方法内轻量文本推导（源模式命中/污点赋值传播——与 SyntaxProvenFlow 同口径的简化版）。
    /// </summary>
    private static bool AnyEnclosingCallHasTaintedArg(CompilationUnitSyntax root, int idx,
        MethodDeclarationSyntax method)
    {
        var tainted = MethodTaintedIdents(method);
        var callables = method.DescendantNodes()
            .Where(n => n is InvocationExpressionSyntax or ObjectCreationExpressionSyntax
                && n.Span.Contains(idx))
            .Select(n => n switch
            {
                InvocationExpressionSyntax inv => (SyntaxNode)inv.ArgumentList,
                ObjectCreationExpressionSyntax ctor => (SyntaxNode)ctor.ArgumentList,
                _ => null!
            })
            .Where(a => a != null!);
        foreach (var argList in callables)
        {
            if (argList.DescendantNodesAndSelf().OfType<IdentifierNameSyntax>()
                .Any(id => tainted.Contains(id.Identifier.Text)))
            {
                return true;
            }
        }
        return false;
    }

    private static HashSet<string> MethodTaintedIdents(MethodDeclarationSyntax method)
    {
        var spec = Taint.SpecLoader.Load();
        var tainted = new HashSet<string>(StringComparer.Ordinal);
        foreach (var node in method.DescendantNodes())
        {
            switch (node)
            {
                case VariableDeclaratorSyntax v when v.Initializer != null:
                    if (ExprHasTaint(v.Initializer.Value, tainted, spec))
                    {
                        tainted.Add(v.Identifier.Text);
                    }
                    else
                    {
                        tainted.Remove(v.Identifier.Text); // 强更新：干净重新赋值出污点集
                    }
                    break;
                case AssignmentExpressionSyntax a when a.Left is IdentifierNameSyntax aid:
                    if (ExprHasTaint(a.Right, tainted, spec))
                    {
                        tainted.Add(aid.Identifier.Text);
                    }
                    else
                    {
                        tainted.Remove(aid.Identifier.Text);
                    }
                    break;
            }
        }
        return tainted;
    }

    private static bool ExprHasTaint(SyntaxNode expr, HashSet<string> tainted, Taint.AnalysisSpec spec)
    {
        if (expr.DescendantNodesAndSelf().OfType<IdentifierNameSyntax>()
            .Any(i => tainted.Contains(i.Identifier.Text)))
        {
            return true;
        }
        var text = expr.ToString();
        return spec.Sources.SelectMany(s => s.Patterns)
            .Any(p => text.Contains(p, StringComparison.Ordinal));
    }

}
