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
    /** 2026-11-14 sitecms 车次：SSCMS 全库 1756 个 .cs，旧上限 1500 静默截断 256 文件
     *（DatabaseManager 等落库层被裁掉，跨帧链整体不可达）——提至 3000 容纳单仓单片。 */
    public const int MaxTrees = 3000;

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
        var state = new AnalysisVisitState();
        foreach (var tree in trees)
        {
            var model = _compilation.GetSemanticModel(tree, ignoreAccessibility: true);
            var root = tree.GetCompilationUnitRoot();
            foreach (var method in root.DescendantNodes().OfType<MethodDeclarationSyntax>())
            {
                var symbol = model.GetDeclaredSymbol(method);
                var relative = Rel(tree.FilePath);
                // 每个顶层方法独立一条帧路径根（多入口互不串扰）
                AnalyzeMethod(method, symbol, model, facts, relative, depth, analyzed, state, null, null, null);
                SyntaxProvenFlow.AnalyzeMethod(method, relative, _spec, facts);
            }
        }
    }

    /**
     * 跨函数重入记账（多语言链证据 PR-3/C1 修复）：
     * 旧实现把「根分析去重」与「带污点重入」混用一个 analyzed 集——callee 先被
     * sterile 根分析占用后，带 incoming 污点的重入永远被拒，跨函数 PROVEN 链
     * 整体丢失。现在根分析（incoming==null）仍走 analyzed 一次性去重；
     * 过程间重入按 (symbol, 污点参数集增量) 放行——同一污点参数组合只分析一次，
     * 新增污点参数才重入（环路由参数集收敛 + 深度帽双重兜底）。
     */
    internal sealed class AnalysisVisitState
    {
        private readonly Dictionary<IMethodSymbol, HashSet<ISymbol>> _incomingSeen =
            new(SymbolEqualityComparer.Default);

        public bool TryAcquire(IMethodSymbol? symbol, HashSet<IMethodSymbol> rootAnalyzed,
            HashSet<ISymbol>? incoming)
        {
            if (symbol == null)
            {
                return true;
            }
            if (incoming == null)
            {
                return rootAnalyzed.Add(symbol);
            }
            if (!_incomingSeen.TryGetValue(symbol, out var seen))
            {
                _incomingSeen[symbol] = new HashSet<ISymbol>(incoming, SymbolEqualityComparer.Default);
                return true;
            }
            var anyNew = false;
            foreach (var param in incoming)
            {
                if (seen.Add(param))
                {
                    anyNew = true;
                }
            }
            return anyNew;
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
        AnalysisVisitState state,
        HashSet<ISymbol>? incoming,
        TaintPathCollector? path,
        SyntaxNode? callSite)
    {
        if (!state.TryAcquire(symbol, analyzed, incoming))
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

        var collector = path ?? new TaintPathCollector();
        collector.Push(new TaintPathCollector.Frame
        {
            LogicalId = FrameLogicalId(method, relative),
            File = relative,
            Symbol = symbol,
            CallSite = callSite
        });
        try
        {
        var tainted = incoming ?? new HashSet<ISymbol>(SymbolEqualityComparer.Default);
        var seeds = SeedSourceParameters(symbol, tainted);
        MarkSeededParameters(collector, method, symbol, seeds);
            new TaintWalker(_spec, facts, model, relative, remainingDepth, analyzed, state, tainted, this, collector,
                    CollectRejectingPathGuards(method))
                .Visit(operation);
        }
        finally
        {
            collector.Pop();
        }
    }

    /**
     * TODO-188③：收集方法体内「拒绝式路径守卫」——if (v.Contains("..")/'/'/'\\' …)
     * 且分支内含 return/throw 的守卫（符号名→守卫行）。保守双闸与 Java/C# 行级引擎同型：
     * 常量/字符量须含路径分隔符片段（分支过滤常量不算），且为拒绝语义（早退）。
     */
    private static Dictionary<string, int> CollectRejectingPathGuards(MethodDeclarationSyntax method)
    {
        var guards = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        foreach (var ifStmt in method.DescendantNodes().OfType<IfStatementSyntax>())
        {
            var condition = ifStmt.Condition.ToString();
            foreach (Microsoft.CodeAnalysis.CSharp.Syntax.InvocationExpressionSyntax call
                     in ifStmt.Condition.DescendantNodes().OfType<Microsoft.CodeAnalysis.CSharp.Syntax.InvocationExpressionSyntax>())
            {
                var name = call.Expression switch
                {
                    MemberAccessExpressionSyntax m => m.Name.Identifier.Text,
                    _ => null
                };
                if (name is not ("Contains" or "StartsWith"))
                {
                    continue;
                }
                var receiver = (call.Expression as MemberAccessExpressionSyntax)?.Expression.ToString();
                if (string.IsNullOrEmpty(receiver) || !(char.IsLetter(receiver[0]) || receiver[0] == '_' || receiver[0] == '@'))
                {
                    continue;
                }
                var literal = call.ArgumentList.Arguments
                    .Select(a => a.Expression is LiteralExpressionSyntax l ? l.Token.ValueText : null)
                    .FirstOrDefault(v => v != null);
                if (literal == null || !(literal.Contains("..") || literal.Contains('/') || literal.Contains('\\')))
                {
                    continue;
                }
                var rejects = ifStmt.Statement != null
                              && ifStmt.Statement.DescendantNodesAndSelf()
                                  .Any(n => n is ReturnStatementSyntax or ThrowStatementSyntax);
                if (!rejects)
                {
                    continue;
                }
                var line = ifStmt.SyntaxTree.GetLineSpan(ifStmt.Span).StartLinePosition.Line + 1;
                guards.TryAdd(receiver, line);
                break;
            }
        }
        return guards;
    }

    /** 源参数种子登记为帧内源标记（跨帧链的入口 source 步定位）。 */
    private static void MarkSeededParameters(TaintPathCollector collector,
        MethodDeclarationSyntax method, IMethodSymbol? symbol, HashSet<ISymbol> tainted)
    {
        if (symbol == null || method.ParameterList.Parameters.Count == 0)
        {
            return;
        }
        var frame = collector.Current;
        if (frame == null)
        {
            return;
        }
        foreach (var parameter in method.ParameterList.Parameters)
        {
            var match = symbol.Parameters.FirstOrDefault(p =>
                string.Equals(p.Name, parameter.Identifier.Text, StringComparison.Ordinal));
            if (match != null && tainted.Contains(match))
            {
                collector.MarkSource(frame, parameter);
            }
        }
    }

    internal void AnalyzeCallee(
        IMethodSymbol callee,
        FactsDocument facts,
        int remainingDepth,
        HashSet<IMethodSymbol> analyzed,
        AnalysisVisitState state,
        HashSet<ISymbol> incoming,
        TaintPathCollector path,
        SyntaxNode callSite)
    {
        if (_compilation is null || remainingDepth <= 0)
        {
            return;
        }
        var syntax = callee.DeclaringSyntaxReferences.Length > 0
            ? callee.DeclaringSyntaxReferences[0].GetSyntax() as MethodDeclarationSyntax
            : null;
        var hasBody = syntax is { Body: not null } or { ExpressionBody: not null };
        if (!hasBody)
        {
            // 接口派发（2026-11-14 sitecms 车次）：调用点静态类型为接口（DI 注入的常见形态，
            // 如 _databaseManager.GetCount(tableName) 声明类型 IDatabaseManager），声明处无
            // 方法体——此前直接断链，实现类帧内的真实 sink（ExecuteScalar 拼接）全部漏报。
            // 此处解析编译内实现类逐个入帧；非接口（外部程序集/无声明）维持原静默返回。
            if (callee.ContainingType?.TypeKind == TypeKind.Interface)
            {
                foreach (var impl in ResolveImplementations(callee))
                {
                    // 接口形参与实现类形参是不同符号——incoming 污点集按位序（回退按名）
                    // 重映射到实现类形参后入帧，否则实现帧内的参数引用全部对不上号。
                    AnalyzeCallee(impl, facts, remainingDepth, analyzed, state,
                        MapIncomingParameters(callee, impl, incoming), path, callSite);
                }
            }
            return;
        }
        var model = _compilation.GetSemanticModel(syntax!.SyntaxTree, ignoreAccessibility: true);
        AnalyzeMethod(syntax, callee, model, facts, Rel(syntax.SyntaxTree.FilePath), remainingDepth - 1,
            analyzed, state, incoming, path, callSite);
    }

    /** 单接口方法最多派发的实现数（防御巨型接口的多实现爆炸；常规 DI 单实现）。 */
    private const int MaxImplDispatch = 8;

    /** 接口→实现类形参污点重映射（按位序，回退按名；对不上的丢弃保守漏报优于串号）。 */
    private static HashSet<ISymbol> MapIncomingParameters(IMethodSymbol interfaceMethod,
        IMethodSymbol implMethod, HashSet<ISymbol> incoming)
    {
        var mapped = new HashSet<ISymbol>(SymbolEqualityComparer.Default);
        for (var i = 0; i < interfaceMethod.Parameters.Length && i < implMethod.Parameters.Length; i++)
        {
            if (!incoming.Contains(interfaceMethod.Parameters[i]))
            {
                continue;
            }
            mapped.Add(implMethod.Parameters[i]);
        }
        if (mapped.Count == 0)
        {
            // 位序对不上时按名兜底（显式接口实现/可选参数改名场景）
            foreach (var param in implMethod.Parameters)
            {
                if (interfaceMethod.Parameters.Any(p =>
                        string.Equals(p.Name, param.Name, StringComparison.Ordinal)
                        && incoming.Contains(p)))
                {
                    mapped.Add(param);
                }
            }
        }
        return mapped;
    }

    private List<INamedTypeSymbol>? _allTypes;
    private readonly Dictionary<IMethodSymbol, List<IMethodSymbol>> _implCache =
        new(SymbolEqualityComparer.Default);

    /** 编译内实现类解析（FindImplementationForInterfaceMember；全类型清单惰性枚举一次并缓存）。 */
    private IEnumerable<IMethodSymbol> ResolveImplementations(IMethodSymbol interfaceMethod)
    {
        if (_implCache.TryGetValue(interfaceMethod, out var cached))
        {
            return cached;
        }
        var impls = new List<IMethodSymbol>();
        if (_allTypes == null)
        {
            var types = new List<INamedTypeSymbol>();
            CollectTypes(_compilation!.Assembly.GlobalNamespace, types);
            _allTypes = types;
        }
        foreach (var type in _allTypes)
        {
            if (type.TypeKind != TypeKind.Class || type.IsAbstract)
            {
                continue;
            }
            if (type.FindImplementationForInterfaceMember(interfaceMethod)
                    is IMethodSymbol impl
                && !SymbolEqualityComparer.Default.Equals(impl, interfaceMethod))
            {
                impls.Add(impl);
                if (impls.Count >= MaxImplDispatch)
                {
                    break;
                }
            }
        }
        _implCache[interfaceMethod] = impls;
        return impls;
    }

    private static void CollectTypes(INamespaceSymbol ns, List<INamedTypeSymbol> sink)
    {
        foreach (var type in ns.GetTypeMembers())
        {
            sink.Add(type);
            foreach (var nested in type.GetTypeMembers())
            {
                CollectNested(nested, sink);
            }
        }
        foreach (var child in ns.GetNamespaceMembers())
        {
            CollectTypes(child, sink);
        }
    }

    private static void CollectNested(INamedTypeSymbol type, List<INamedTypeSymbol> sink)
    {
        sink.Add(type);
        foreach (var nested in type.GetTypeMembers())
        {
            CollectNested(nested, sink);
        }
    }

    /** 帧身份与 TaintWalker.LogicalId 同口径：csharp:{relative}#{Type}.{Method}。 */
    private static string FrameLogicalId(MethodDeclarationSyntax method, string relative)
    {
        var type = method.Ancestors().OfType<TypeDeclarationSyntax>().FirstOrDefault();
        var typeName = type?.Identifier.Text ?? "Global";
        return $"csharp:{relative}#{typeName}.{method.Identifier.Text}";
    }

    private static string Rel(string path) => path.Replace('\\', '/');

    /** 种子源参数：入参为 HttpRequest/HttpContext/IFormFile、带 From* 绑定特性，或 Razor Pages
     * handler（OnGet/OnPost/OnPostAsync… 的简单类型形参由模型绑定自 query/route/form），或
     * MVC/API 控制器公共 action（Controller/ControllerBase 派生或 *Controller 命名约定）的
     * 简单类型形参（约定模型绑定，无 [From*] 特性的 Index(string q) 此前整体漏判）；
     * 返回种子集（区别于 incoming）。 */
    private static HashSet<ISymbol> SeedSourceParameters(IMethodSymbol? symbol, HashSet<ISymbol> tainted)
    {
        var seeded = new HashSet<ISymbol>(SymbolEqualityComparer.Default);
        if (symbol is null)
        {
            return seeded;
        }
        var isRazorHandler = IsRazorPageHandler(symbol.Name);
        var isControllerAction = symbol.DeclaredAccessibility == Accessibility.Public
                                 && !symbol.IsStatic
                                 && IsMvcControllerType(symbol.ContainingType);
        foreach (var param in symbol.Parameters)
        {
            var typeName = param.Type.ToDisplayString();
            if (typeName.Contains("HttpRequest", StringComparison.Ordinal)
                || typeName.Contains("HttpContext", StringComparison.Ordinal))
            {
                tainted.Add(param);
                seeded.Add(param);
                continue;
            }
            // IFormFile（含集合/包装）：文件上传形参，此前无任何处理（调研 §10-2）
            if (typeName.Contains("IFormFile", StringComparison.Ordinal))
            {
                tainted.Add(param);
                seeded.Add(param);
                continue;
            }
            var bound = false;
            foreach (var attr in param.GetAttributes())
            {
                var n = attr.AttributeClass?.Name ?? "";
                if (n.Contains("FromQuery") || n.Contains("FromBody") || n.Contains("FromRoute")
                    || n.Contains("FromHeader") || n.Contains("FromForm"))
                {
                    bound = true;
                    break;
                }
            }
            // Razor Pages / MVC 控制器 action：简单类型形参（string/int/…）按模型绑定视作 Web 输入
            if (!bound && (isRazorHandler || isControllerAction) && IsSimpleBindableType(typeName))
            {
                bound = true;
            }
            if (bound)
            {
                tainted.Add(param);
                seeded.Add(param);
            }
        }
        return seeded;
    }

    /** MVC/API 控制器类型判定：基类链含 Controller/ControllerBase，或 *Controller 命名约定
     *（缺 AspNetCore 引用的 error-type 场景下基类不可解析，命名约定兜底，与
     * RoslynAnalyzer 约定路由提取同口径）。 */
    private static bool IsMvcControllerType(INamedTypeSymbol? type)
    {
        while (type != null)
        {
            var n = type.Name ?? "";
            if (n is "Controller" or "ControllerBase"
                || n.EndsWith("Controller", StringComparison.Ordinal))
            {
                return true;
            }
            type = type.BaseType;
        }
        return false;
    }

    private static bool IsRazorPageHandler(string methodName)
    {
        if (!methodName.StartsWith("On", StringComparison.Ordinal) || methodName.Length <= 2)
        {
            return false;
        }
        var verb = methodName.Substring(2);
        foreach (var prefix in new[] { "Get", "Post", "Put", "Delete", "Patch", "Head" })
        {
            if (verb.StartsWith(prefix, StringComparison.Ordinal))
            {
                // OnGet / OnPost / OnPostAsync 等合法 handler 名
                return true;
            }
        }
        return false;
    }

    private static bool IsSimpleBindableType(string typeName)
    {
        return typeName is "string" or "int" or "long" or "bool" or "double" or "float"
            or "decimal" or "DateTime" or "Guid" or "System.DateTime" or "System.Guid"
            || (typeName.EndsWith("?", StringComparison.Ordinal)
                && IsSimpleBindableType(typeName.Substring(0, typeName.Length - 1)));
    }

    private static List<MetadataReference> LoadMetadataReferences()
    {
        var list = new List<MetadataReference>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        void AddFile(string path)
        {
            if (string.IsNullOrEmpty(path) || !path.EndsWith(".dll", StringComparison.OrdinalIgnoreCase)
                || !File.Exists(path) || !seen.Add(Path.GetFullPath(path)))
            {
                return;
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

        var tpa = AppContext.GetData("TRUSTED_PLATFORM_ASSEMBLIES") as string;
        if (!string.IsNullOrEmpty(tpa))
        {
            foreach (var path in tpa.Split(Path.PathSeparator))
            {
                AddFile(path);
            }
        }
        else
        {
            // L4 修复（2026-11 链横评）：framework-dependent 运行时 TPA 为空——此前引用列表
            // 直接返回空，System.String 之内的全部类型都不解析，aspnet-core 项目语义层
            // （IOperation）整体失效（eShop 547 文件 0 findings 的根因）。从 shared framework
            // 目录兜底加载 NETCore.App + AspNetCore.App 全部程序集（aspnet 运行时镜像自带）。
            var runtimeDir = System.Runtime.InteropServices.RuntimeEnvironment.GetRuntimeDirectory();
            var sharedRoot = SharedFrameworkRoot(runtimeDir);
            if (sharedRoot != null)
            {
                foreach (var frameworkDir in Directory.EnumerateDirectories(sharedRoot))
                {
                    foreach (var dll in Directory.EnumerateFiles(frameworkDir, "*.dll"))
                    {
                        AddFile(dll);
                    }
                }
            }
        }
        return list;
    }

    /** runtimeDir 形如 /usr/share/dotnet/shared/Microsoft.NETCore.App/<ver>/ → 回溯到 shared 根。 */
    private static string? SharedFrameworkRoot(string runtimeDir)
    {
        if (string.IsNullOrEmpty(runtimeDir))
        {
            return null;
        }
        try
        {
            var info = new DirectoryInfo(runtimeDir);      // <ver>/
            var framework = info.Parent;                   // Microsoft.NETCore.App/
            var shared = framework?.Parent;                // shared/
            return shared is { Exists: true } ? shared.FullName : null;
        }
        catch
        {
            return null;
        }
    }

    private sealed class TaintWalker : OperationWalker
    {
        private readonly AnalysisSpec _spec;
        private readonly FactsDocument _facts;
        private readonly SemanticModel _model;
        private readonly string _relative;
        private readonly int _remainingDepth;
        private readonly HashSet<IMethodSymbol> _analyzed;
        private readonly AnalysisVisitState _state;
        private readonly HashSet<ISymbol> _tainted;
        private readonly CompilationTaintEngine _owner;
        private readonly TaintPathCollector _path;
        private readonly HashSet<ISymbol> _sanitized = new(SymbolEqualityComparer.Default);
        // TODO-188③：拒绝式路径守卫（符号名→守卫行），见 CollectRejectingPathGuards
        private readonly Dictionary<string, int> _rejectGuards;

        public TaintWalker(
            AnalysisSpec spec,
            FactsDocument facts,
            SemanticModel model,
            string relative,
            int remainingDepth,
            HashSet<IMethodSymbol> analyzed,
            AnalysisVisitState state,
            HashSet<ISymbol> tainted,
            CompilationTaintEngine owner,
            TaintPathCollector path,
            Dictionary<string, int>? rejectGuards = null)
        {
            _spec = spec;
            _facts = facts;
            _model = model;
            _relative = relative;
            _remainingDepth = remainingDepth;
            _analyzed = analyzed;
            _state = state;
            _tainted = tainted;
            _owner = owner;
            _path = path;
            _rejectGuards = rejectGuards ?? new Dictionary<string, int>();
        }

        /** TODO-188③：sink 处守卫净化——全部污点符号均被「先行拒绝式路径守卫」覆盖
         *  且 sink 语法文本引用了守卫符号时按净化跳过（与 Java rejectGuarded 同型）；
         *  存在任何未守卫污点符号则照常判定（不吞真实命中）。 */
        private bool GuardSuppressed(SyntaxNode sinkSyntax)
        {
            if (_rejectGuards.Count == 0 || _tainted.Count == 0)
            {
                return false;
            }
            var line = _model.SyntaxTree.GetLineSpan(sinkSyntax.Span).StartLinePosition.Line + 1;
            foreach (var t in _tainted)
            {
                if (!_rejectGuards.TryGetValue(t.Name, out var guardLine) || guardLine >= line)
                {
                    return false;
                }
                if (!sinkSyntax.ToString().Contains(t.Name, StringComparison.OrdinalIgnoreCase))
                {
                    return false;
                }
            }
            return true;
        }

        public override void VisitSimpleAssignment(ISimpleAssignmentOperation operation)
        {
            Visit(operation.Value);
            if (IsTainted(operation.Value))
            {
                TaintTarget(operation.Target);
                // 属性赋值形态 sink（cmd.CommandText = $"...{taint}..." / searcher.Filter = …）——
                // 2026-11-14：赋值目标短名 + 属性归属类型一并传入 MatchSink（此前仅整段文本
                // contains，裸子串模式误命中同缀成员；类型可用时 "=Token"/类型模式精确命中）
                var targetName = AssignmentTargetName(operation.Target);
                var targetType = operation.Target is IPropertyReferenceOperation propertyRef
                    ? propertyRef.Property?.ContainingType?.Name
                    : null;
                var sink = MatchSink(operation.Syntax, targetType, targetName);
                if (sink != null)
                {
                    var sanitized = (sink.Type == "SQL_INJECTION" && MethodHasSqlParameter(operation.Syntax))
                                    || GuardSuppressed(operation.Syntax);
                    Emit(sink, operation.Syntax, targetName, sanitized,
                        operation.Value);
                }
            }
            if (IsSanitizerSyntax(operation.Value.Syntax))
            {
                ClearTarget(operation.Target);
            }
        }

        /** 赋值目标短名（cmd.CommandText → CommandText），仅作 sink 步展示名。 */
        private static string? AssignmentTargetName(IOperation? target)
        {
            var text = target?.Syntax.ToString();
            if (string.IsNullOrEmpty(text))
            {
                return null;
            }
            var dot = text.LastIndexOf('.');
            var name = dot >= 0 ? text.Substring(dot + 1) : text;
            return string.IsNullOrWhiteSpace(name) ? null : name.Trim();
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

            if (GuardSuppressed(operation.Syntax))
            {
                return;
            }
            var sink = MatchSink(operation.Syntax, operation.TargetMethod?.ContainingType?.Name,
                operation.TargetMethod?.Name);
            var argTainted = operation.Arguments.Any(a => IsTainted(a.Value));
            var instanceTainted = IsTainted(operation.Instance);
            if (sink != null && (argTainted || instanceTainted))
            {
                var sanitized = sink.Type == "SQL_INJECTION" && MethodHasSqlParameter(operation.Syntax);
                Emit(sink, operation.Syntax, operation.TargetMethod?.Name, sanitized,
                    operation.Arguments.FirstOrDefault(a => IsTainted(a.Value))?.Value);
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
                    _owner.AnalyzeCallee(callee, _facts, _remainingDepth, _analyzed, _state, incoming,
                        _path, operation.Syntax);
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
            if (sink != null && operation.Arguments.Any(a => IsTainted(a.Value)) && !GuardSuppressed(operation.Syntax))
            {
                var sanitized = sink.Type == "SQL_INJECTION" && MethodHasSqlParameter(operation.Syntax);
                Emit(sink, operation.Syntax, typeName, sanitized,
                    operation.Arguments.FirstOrDefault(a => IsTainted(a.Value))?.Value);
            }
        }

        public override void VisitPropertyReference(IPropertyReferenceOperation operation)
        {
            Visit(operation.Instance);
            if (IsSource(operation))
            {
                // error-type（未引 AspNetCore 引用）下 Property 可为 null——文本命中即足以
                // 登记源标记；符号污点仅在符号可解析时登记
                if (operation.Property != null)
                {
                    _tainted.Add(operation.Property);
                }
                // 属性源登记为当前帧源标记（同帧链 source 步定位）
                if (_path.Current != null)
                {
                    _path.MarkSource(_path.Current, operation.Syntax);
                }
            }
        }

        /// <summary>
        /// Invalid 降级（多语言链证据 P1 提级）：真实 C# 项目常无引用程序集——
        /// `new SqlCommand(sql)` / `cmd.ExecuteNonQuery()` 的类型是 error-type，IOperation
        /// 整体退化为 IInvalidOperation，VisitObjectCreation/VisitInvocation 不再触发，
        /// PROVEN 由此前全靠 SyntaxProvenFlow 单步兜底（v2 全序列链失效）。
        /// 此处限定「对象创建/调用表达式」两种语法形态做 sink 匹配（与 SyntaxProvenFlow
        /// 同口径，避免任意表达式误报），污点经 children 判定——error-type 项目的
        /// PROVEN 同样携带 source→sink 全序列 trace。跨函数重入需 TargetMethod，
        /// Invalid 下不可得（P1 引用解析范畴），同帧链完整。
        /// </summary>
        public override void VisitInvalid(IInvalidOperation operation)
        {
            foreach (var child in operation.Children)
            {
                Visit(child);
            }
            if (operation.Syntax is not (ObjectCreationExpressionSyntax or InvocationExpressionSyntax))
            {
                return;
            }
            var sink = MatchSink(operation.Syntax, null, null);
            if (sink == null)
            {
                return;
            }
            IOperation? taintedChild = null;
            foreach (var child in operation.Children)
            {
                if (IsTainted(child))
                {
                    taintedChild = child;
                    break;
                }
            }
            if (taintedChild == null)
            {
                return;
            }
            if (GuardSuppressed(operation.Syntax))
            {
                return;
            }
            var sanitized = sink.Type == "SQL_INJECTION" && MethodHasSqlParameter(operation.Syntax);
            Emit(sink, operation.Syntax, InvalidCalleeName(operation.Syntax), sanitized, taintedChild);
        }

        /** Invalid 形态下的 sink 名：`new Type(...)` 取类型名；`a.B(...)` 取末段方法名。 */
        private static string? InvalidCalleeName(SyntaxNode syntax)
        {
            var text = syntax.ToString();
            if (text.StartsWith("new ", StringComparison.Ordinal))
            {
                var open = text.IndexOf('(');
                var type = open > 4 ? text.Substring(4, open - 4).Trim() : null;
                return string.IsNullOrEmpty(type) ? null : type;
            }
            var paren = text.IndexOf('(');
            var head = paren > 0 ? text.Substring(0, paren) : text;
            var dot = head.LastIndexOf('.');
            var name = dot >= 0 ? head.Substring(dot + 1) : head;
            return string.IsNullOrWhiteSpace(name) ? null : name.Trim();
        }

        private void Emit(SinkEntry sink, SyntaxNode syntax, string? sinkName, bool sanitized,
            IOperation? taintedArg)
        {
            var line = syntax.GetLocation().GetLineSpan().StartLinePosition.Line + 1;
            var logicalId = LogicalId(syntax);
            var verdict = sanitized ? "SANITIZED" : "PROVEN";
            var confidence = sanitized ? ConfidenceScale.Negative : ConfidenceScale.ProvenTraced;
            var sanitizers = sanitized
                ? new List<string> { "SqlParameter" }
                : new List<string>();
            // C1：trace 全序列（source→各跨帧 propagation→sink）；帧内同帧传播由
            // scan-orch 侧折叠，这里只落帧级真实路径（禁止发明帧内跳）
            var sourceSyntax = TaintPathCollector.FindSourceSyntax(taintedArg, _spec);
            var trace = _path.Snapshot(syntax, sinkName, sourceSyntax);
            if (trace.Count == 0 && logicalId != null)
            {
                trace.Add(FindingBuilder.TraceStep("sink", _relative, line, sinkName, logicalId));
            }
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
                trace,
                // TODO-138：sink 语句文本通常内联源表达式（如 Request.Headers[..]），供细档推断
                syntax.ToString(),
                // TODO-203：编译期参数种子/属性源均为 Web 请求面（From* 特性/HttpRequest 形参/
                // Razor 约定/Request 属性白名单）——真实源识别档位优先于文本推断
                "WEB_REQUEST"));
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
                    // 属性链接收者传播（request.Query["x"] 的索引器属性名为 Item，
                    // 源在接收者 Query 上）：源属性、已污属性、污点接收者三者任一即污
                    return IsSource(prop)
                           || (prop.Property != null && _tainted.Contains(prop.Property))
                           || IsTainted(prop.Instance);
                case IConversionOperation conv:
                    return IsTainted(conv.Operand);
                case IParenthesizedOperation paren:
                    return IsTainted(paren.Operand);
                case IBinaryOperation bin:
                    return IsTainted(bin.LeftOperand) || IsTainted(bin.RightOperand);
                // 净化器调用整体判净（含拼接内联形态："<p>" + Html.Encode(t) + "</p>"——
                // 此前走 Children.Any(IsTainted) 把实参污点上透，基准 xss/pathtraver safe
                // 误报根因，2026-10-23 基准驱动修复；混合拼接 HtmlEncode(a)+b(污) 仍判污于右元）
                case IInvocationOperation sanitizerCall when IsSanitizerSyntax(sanitizerCall.Syntax):
                    return false;
                // error-type（缺引用程序集）下净化调用是 IInvalidOperation——同款判净
                // （基准 xss-safe01 的 HttpUtility.HtmlEncode 即此形态）
                case IInvalidOperation invalidSanitizer when invalidSanitizer.Syntax is Microsoft.CodeAnalysis.CSharp.Syntax.InvocationExpressionSyntax
                    && IsSanitizerSyntax(invalidSanitizer.Syntax):
                    return false;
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
                if (n == "Item")
                {
                    // Item 是所有索引器的属性名（dict["k"] / Configuration["k"] / ViewData["x"] 都叫 Item），
                    // 整名当源会把任意索引器访问误判为 Web 输入（各语言 Web 输入源判定调研 §10-1）。
                    // 仅当索引器声明在请求集合/请求对象上（Request["id"] 的 HttpRequest 索引器、
                    // Request.Query["x"] 的 IQueryCollection 索引器）才算源；request.Query["x"]
                    // 的常规链路由接收者传播（IsTainted(prop.Instance)）承载，不依赖这里。
                    var owner = prop.Property?.ContainingType?.Name ?? "";
                    return owner.Contains("Request") || owner.Contains("HttpContext")
                           || owner.Contains("Query") || owner.Contains("Header")
                           || owner.Contains("Cookie") || owner.Contains("Form")
                           || owner.Contains("Route");
                }
                // Items（HttpContext.Items）是请求作用域键值存储，常承载中间件写入的用户输入——
                // 属性名匹配，粒度远窄于"任意索引器"
                return n is "Query" or "Form" or "Headers" or "Cookies" or "Items" or "QueryString";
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
                    // "=Token" 精确名约定（2026-11-14 sitecms 车次）：方法/属性/类型名
                    // 精确等于 Token 才命中，不参与文本 contains——裸子串会命中
                    // FilterXxx/IsCreateFilterGray 等同缀成员制造误报洪水。
                    if (pattern.StartsWith("=", StringComparison.Ordinal))
                    {
                        var token = pattern.Substring(1);
                        if ((name.Length > 0 && string.Equals(name, token, StringComparison.Ordinal))
                            || (type.Length > 0 && string.Equals(type, token, StringComparison.Ordinal)))
                        {
                            return sink;
                        }
                        continue;
                    }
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

        /// <summary>
        /// 2026-11-14 sitecms 车次定位修复：此处原实现误调 MatchSink（sink 匹配器）——
        /// 任何命中 sink 模式的调用都被误判为「净化器」并清空实参污点，随后同函数内的
        /// sink 判定必然 argTainted=false。后果：resolved 类型 + 直接参数/局部变量污点的
        /// 真阳性被系统性吞掉（仅接收者链污点形态免疫，如 request.Xxx 透传）。
        /// 改为与 sink 同口径的符号维度模式匹配（方法名/类型名/全名/文本 contains）。
        /// </summary>
        private static bool Matches(IEnumerable<string> patterns, IInvocationOperation op)
        {
            var name = op.TargetMethod?.Name ?? "";
            var type = op.TargetMethod?.ContainingType?.Name ?? "";
            var display = type.Length == 0 ? name : type + "." + name;
            var text = op.Syntax.ToString();
            return patterns.Any(p =>
                (!string.IsNullOrEmpty(name) && name.Contains(p, StringComparison.Ordinal))
                || (!string.IsNullOrEmpty(display) && display.Contains(p, StringComparison.Ordinal))
                || (!string.IsNullOrEmpty(type) && type.Contains(p, StringComparison.Ordinal))
                || (!string.IsNullOrEmpty(text) && text.Contains(p, StringComparison.Ordinal)));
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
