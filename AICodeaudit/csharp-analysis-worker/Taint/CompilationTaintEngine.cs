using AICodeaudit.CsharpAnalysisWorker.Facts;
using AICodeaudit.CsharpAnalysisWorker.Inventory;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using Microsoft.CodeAnalysis.Operations;

namespace AICodeaudit.CsharpAnalysisWorker.Taint;

/// <summary>
/// M2: CSharpCompilation + IOperation intra-proc taint with optional summaries
/// up to <see cref="DefaultMaxDepth"/> hops. PROVEN only from this path.
/// </summary>
public sealed class CompilationTaintEngine
{
    public const int DefaultMaxDepth = 8;
    public const int MaxTrees = 1500;

    private readonly AnalysisSpec _spec;
    private CSharpCompilation? _compilation;

    public CompilationTaintEngine(AnalysisSpec? spec = null)
    {
        _spec = spec ?? SpecLoader.Load();
    }

    public void Analyze(ProjectInventory inventory, FactsDocument facts, int maxDepth = DefaultMaxDepth)
    {
        var files = inventory.CsharpFiles.Take(MaxTrees).ToList();
        if (files.Count == 0)
        {
            return;
        }

        var trees = new List<SyntaxTree>();
        foreach (var file in files)
        {
            try
            {
                var text = File.ReadAllText(file);
                trees.Add(CSharpSyntaxTree.ParseText(text, path: inventory.Rel(file)));
            }
            catch
            {
                // skip unreadable
            }
        }
        if (trees.Count == 0)
        {
            return;
        }

        _compilation = CSharpCompilation.Create(
            "csharp-taint-analysis",
            trees,
            LoadMetadataReferences(),
            new CSharpCompilationOptions(OutputKind.DynamicallyLinkedLibrary, concurrentBuild: false));

        var depth = Math.Max(1, Math.Min(maxDepth, 12));
        var analyzed = new HashSet<IMethodSymbol>(SymbolEqualityComparer.Default);
        foreach (var tree in trees)
        {
            var model = _compilation.GetSemanticModel(tree, ignoreAccessibility: true);
            var root = tree.GetCompilationUnitRoot();
            foreach (var method in root.DescendantNodes().OfType<MethodDeclarationSyntax>())
            {
                var symbol = model.GetDeclaredSymbol(method);
                var relative = Rel(tree.FilePath);
                AnalyzeMethod(method, symbol, model, facts, relative, depth, analyzed, null);
                SyntaxProvenFlow.AnalyzeMethod(method, relative, _spec, facts);
            }
        }
    }

    private void AnalyzeMethod(
        MethodDeclarationSyntax method,
        IMethodSymbol? symbol,
        SemanticModel model,
        FactsDocument facts,
        string relative,
        int remainingDepth,
        HashSet<IMethodSymbol> analyzed,
        HashSet<ISymbol>? incoming)
    {
        if (symbol != null && !analyzed.Add(symbol))
        {
            return;
        }

        IOperation? operation = null;
        if (method.Body != null)
        {
            operation = model.GetOperation(method.Body);
        }
        if (operation is null && method.ExpressionBody != null)
        {
            operation = model.GetOperation(method.ExpressionBody);
        }
        if (operation is null)
        {
            operation = model.GetOperation(method);
        }
        if (operation is null)
        {
            return;
        }

        var tainted = incoming ?? new HashSet<ISymbol>(SymbolEqualityComparer.Default);
        SeedSourceParameters(symbol, tainted);
        new TaintWalker(_spec, facts, model, relative, remainingDepth, analyzed, tainted, this)
            .Visit(operation);
    }

    internal void AnalyzeCallee(
        IMethodSymbol callee,
        FactsDocument facts,
        int remainingDepth,
        HashSet<IMethodSymbol> analyzed,
        HashSet<ISymbol> incoming)
    {
        if (_compilation is null || remainingDepth <= 0 || callee.DeclaringSyntaxReferences.Length == 0)
        {
            return;
        }
        var syntax = callee.DeclaringSyntaxReferences[0].GetSyntax() as MethodDeclarationSyntax;
        if (syntax is null)
        {
            return;
        }
        var model = _compilation.GetSemanticModel(syntax.SyntaxTree, ignoreAccessibility: true);
        AnalyzeMethod(syntax, callee, model, facts, Rel(syntax.SyntaxTree.FilePath), remainingDepth - 1, analyzed, incoming);
    }

    private static string Rel(string path) => path.Replace('\\', '/');

    private static void SeedSourceParameters(IMethodSymbol? symbol, HashSet<ISymbol> tainted)
    {
        if (symbol is null)
        {
            return;
        }
        foreach (var param in symbol.Parameters)
        {
            var typeName = param.Type.ToDisplayString();
            if (typeName.Contains("HttpRequest", StringComparison.Ordinal)
                || typeName.Contains("HttpContext", StringComparison.Ordinal))
            {
                tainted.Add(param);
                continue;
            }
            foreach (var attr in param.GetAttributes())
            {
                var n = attr.AttributeClass?.Name ?? "";
                if (n.Contains("FromQuery") || n.Contains("FromBody") || n.Contains("FromRoute")
                    || n.Contains("FromHeader") || n.Contains("FromForm"))
                {
                    tainted.Add(param);
                    break;
                }
            }
        }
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

    private sealed class TaintWalker : OperationWalker
    {
        private readonly AnalysisSpec _spec;
        private readonly FactsDocument _facts;
        private readonly SemanticModel _model;
        private readonly string _relative;
        private readonly int _remainingDepth;
        private readonly HashSet<IMethodSymbol> _analyzed;
        private readonly HashSet<ISymbol> _tainted;
        private readonly CompilationTaintEngine _owner;
        private readonly HashSet<ISymbol> _sanitized = new(SymbolEqualityComparer.Default);

        public TaintWalker(
            AnalysisSpec spec,
            FactsDocument facts,
            SemanticModel model,
            string relative,
            int remainingDepth,
            HashSet<IMethodSymbol> analyzed,
            HashSet<ISymbol> tainted,
            CompilationTaintEngine owner)
        {
            _spec = spec;
            _facts = facts;
            _model = model;
            _relative = relative;
            _remainingDepth = remainingDepth;
            _analyzed = analyzed;
            _tainted = tainted;
            _owner = owner;
        }

        public override void VisitSimpleAssignment(ISimpleAssignmentOperation operation)
        {
            Visit(operation.Value);
            if (IsTainted(operation.Value))
            {
                TaintTarget(operation.Target);
            }
            if (IsSanitizerSyntax(operation.Value.Syntax))
            {
                ClearTarget(operation.Target);
            }
        }

        public override void VisitVariableDeclarator(IVariableDeclaratorOperation operation)
        {
            if (operation.Initializer != null)
            {
                Visit(operation.Initializer);
                if (IsTainted(operation.Initializer.Value) && operation.Symbol != null)
                {
                    _tainted.Add(operation.Symbol);
                }
            }
        }

        public override void VisitInvocation(IInvocationOperation operation)
        {
            Visit(operation.Instance);
            foreach (var arg in operation.Arguments)
            {
                Visit(arg);
            }

            if (IsSanitizer(operation))
            {
                foreach (var arg in operation.Arguments)
                {
                    ClearValue(arg.Value);
                }
            }

            var sink = MatchSink(operation.Syntax, operation.TargetMethod?.ContainingType?.Name,
                operation.TargetMethod?.Name);
            var argTainted = operation.Arguments.Any(a => IsTainted(a.Value));
            var instanceTainted = IsTainted(operation.Instance);
            if (sink != null && (argTainted || instanceTainted))
            {
                var sanitized = sink.Type == "SQL_INJECTION" && MethodHasSqlParameter(operation.Syntax);
                Emit(sink, operation.Syntax, operation.TargetMethod?.Name, sanitized);
            }

            if (_remainingDepth > 1 && operation.TargetMethod != null
                && operation.TargetMethod.DeclaringSyntaxReferences.Length > 0)
            {
                var incoming = new HashSet<ISymbol>(SymbolEqualityComparer.Default);
                var callee = operation.TargetMethod.OriginalDefinition;
                for (var i = 0; i < operation.Arguments.Length && i < callee.Parameters.Length; i++)
                {
                    if (IsTainted(operation.Arguments[i].Value))
                    {
                        incoming.Add(callee.Parameters[i]);
                    }
                }
                if (incoming.Count > 0)
                {
                    _owner.AnalyzeCallee(callee, _facts, _remainingDepth, _analyzed, incoming);
                }
            }
        }

        public override void VisitObjectCreation(IObjectCreationOperation operation)
        {
            foreach (var arg in operation.Arguments)
            {
                Visit(arg);
            }
            var typeName = operation.Type?.Name ?? operation.Constructor?.ContainingType?.Name;
            var sink = MatchSink(operation.Syntax, typeName, operation.Constructor?.Name);
            if (sink != null && operation.Arguments.Any(a => IsTainted(a.Value)))
            {
                var sanitized = sink.Type == "SQL_INJECTION" && MethodHasSqlParameter(operation.Syntax);
                Emit(sink, operation.Syntax, typeName, sanitized);
            }
        }

        public override void VisitPropertyReference(IPropertyReferenceOperation operation)
        {
            Visit(operation.Instance);
            if (IsSource(operation) && operation.Property != null)
            {
                _tainted.Add(operation.Property);
            }
        }

        private void Emit(SinkEntry sink, SyntaxNode syntax, string? sinkName, bool sanitized)
        {
            var line = syntax.GetLocation().GetLineSpan().StartLinePosition.Line + 1;
            var logicalId = LogicalId(syntax);
            var verdict = sanitized ? "SANITIZED" : "PROVEN";
            var confidence = sanitized ? ConfidenceScale.Negative : ConfidenceScale.ProvenTraced;
            var sanitizers = sanitized
                ? new List<string> { "SqlParameter" }
                : new List<string>();
            _facts.AddFinding(FindingBuilder.Create(
                sink.RuleCode, sink.Type, sink.Severity, verdict, confidence,
                _relative, line,
                sanitized
                    ? $"Parameterized use of sink '{sink.RuleCode}'"
                    : $"IOperation taint flow to sink '{sink.RuleCode}'",
                "cs",
                logicalId,
                logicalId?.Split('#').LastOrDefault(),
                sanitized
                    ? "Keep using parameterized APIs."
                    : "Use parameterized APIs / encode output / validate paths.",
                sanitizers,
                new[]
                {
                    FindingBuilder.TraceStep("sink", _relative, line, sinkName, logicalId)
                },
                // TODO-138：sink 语句文本通常内联源表达式（如 Request.Headers[..]），供细档推断
                syntax.ToString()));
        }

        private string? LogicalId(SyntaxNode syntax)
        {
            var method = syntax.Ancestors().OfType<MethodDeclarationSyntax>().FirstOrDefault();
            if (method is null)
            {
                return null;
            }
            var type = method.Ancestors().OfType<TypeDeclarationSyntax>().FirstOrDefault();
            var typeName = type?.Identifier.Text ?? "Global";
            return $"csharp:{_relative}#{typeName}.{method.Identifier.Text}";
        }

        private bool IsTainted(IOperation? op)
        {
            if (op is null)
            {
                return false;
            }
            if (IsSource(op))
            {
                return true;
            }
            switch (op)
            {
                case ILocalReferenceOperation local:
                    return local.Local != null && _tainted.Contains(local.Local) && !_sanitized.Contains(local.Local);
                case IParameterReferenceOperation param:
                    return param.Parameter != null && _tainted.Contains(param.Parameter);
                case IFieldReferenceOperation field:
                    return field.Field != null && _tainted.Contains(field.Field);
                case IPropertyReferenceOperation prop:
                    return IsSource(prop) || (prop.Property != null && _tainted.Contains(prop.Property));
                case IConversionOperation conv:
                    return IsTainted(conv.Operand);
                case IParenthesizedOperation paren:
                    return IsTainted(paren.Operand);
                case IBinaryOperation bin:
                    return IsTainted(bin.LeftOperand) || IsTainted(bin.RightOperand);
                case IInterpolatedStringOperation interp:
                    return interp.Parts.Any(IsTainted);
                case IInterpolationOperation interpolation:
                    return IsTainted(interpolation.Expression);
                case IArgumentOperation arg:
                    return IsTainted(arg.Value);
                case IInvocationOperation inv when inv.TargetMethod?.Name is "Concat" or "Format" or "Join":
                    return inv.Arguments.Any(a => IsTainted(a.Value));
                default:
                    return op.Children.Any(IsTainted);
            }
        }

        private void TaintTarget(IOperation target)
        {
            var symbol = TargetSymbol(target);
            if (symbol != null)
            {
                _tainted.Add(symbol);
                _sanitized.Remove(symbol);
            }
        }

        private void ClearTarget(IOperation target)
        {
            var symbol = TargetSymbol(target);
            if (symbol != null)
            {
                _tainted.Remove(symbol);
                _sanitized.Add(symbol);
            }
        }

        private void ClearValue(IOperation value)
        {
            var symbol = TargetSymbol(value);
            if (symbol != null)
            {
                _tainted.Remove(symbol);
                _sanitized.Add(symbol);
            }
        }

        private static ISymbol? TargetSymbol(IOperation op) => op switch
        {
            ILocalReferenceOperation local => local.Local,
            IParameterReferenceOperation param => param.Parameter,
            IFieldReferenceOperation field => field.Field,
            IPropertyReferenceOperation prop => prop.Property,
            _ => null
        };

        private bool IsSource(IOperation op)
        {
            var text = op.Syntax.ToString();
            foreach (var source in _spec.Sources)
            {
                foreach (var pattern in source.Patterns)
                {
                    if (text.Contains(pattern, StringComparison.Ordinal))
                    {
                        return true;
                    }
                }
            }
            if (op is IPropertyReferenceOperation prop)
            {
                var n = prop.Property?.Name ?? "";
                return n is "Query" or "Form" or "Headers" or "Cookies" or "Item" or "QueryString";
            }
            return false;
        }

        private bool IsSanitizer(IInvocationOperation op)
        {
            return IsSanitizerSyntax(op.Syntax) || Matches(_spec.Sanitizers.SelectMany(s => s.Patterns), op);
        }

        private bool IsSanitizerSyntax(SyntaxNode syntax)
        {
            var text = syntax.ToString();
            return _spec.Sanitizers.SelectMany(s => s.Patterns)
                .Any(p => text.Contains(p, StringComparison.Ordinal));
        }

        private SinkEntry? MatchSink(SyntaxNode syntax, string? typeName, string? methodName)
        {
            var text = syntax.ToString();
            var name = methodName ?? "";
            var type = typeName ?? "";
            var display = type.Length == 0 ? name : type + "." + name;
            foreach (var sink in _spec.Sinks.Where(s =>
                         s.ArtifactKinds == null || s.ArtifactKinds.Contains("cs")))
            {
                foreach (var pattern in sink.Patterns)
                {
                    if (name.Contains(pattern, StringComparison.Ordinal)
                        || display.Contains(pattern, StringComparison.Ordinal)
                        || type.Contains(pattern, StringComparison.Ordinal)
                        || text.Contains(pattern, StringComparison.Ordinal))
                    {
                        return sink;
                    }
                }
            }
            return null;
        }

        private bool Matches(IEnumerable<string> patterns, IInvocationOperation op)
        {
            return MatchSink(op.Syntax, op.TargetMethod?.ContainingType?.Name, op.TargetMethod?.Name) != null
                   && patterns.Any();
        }

        private static bool MethodHasSqlParameter(SyntaxNode syntax)
        {
            var method = syntax.Ancestors().OfType<MethodDeclarationSyntax>().FirstOrDefault();
            var text = method?.ToString() ?? syntax.SyntaxTree.GetText().ToString();
            return text.Contains("SqlParameter", StringComparison.Ordinal)
                   || text.Contains("Parameters.Add", StringComparison.Ordinal)
                   || text.Contains("AddWithValue", StringComparison.Ordinal)
                   || text.Contains("FromSqlInterpolated", StringComparison.Ordinal);
        }
    }
}
