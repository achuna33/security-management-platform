using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using Microsoft.CodeAnalysis.Operations;

namespace AICodeaudit.CsharpAnalysisWorker.Taint;

/// <summary>
/// 多语言链证据方案 PR-3（C1）：Roslyn IOperation 污点的帧级路径记录器。
/// <p>
/// CompilationTaintEngine 的过程间递归（AnalyzeCallee）天然持有 entry→…→sink 的
/// 帧序列，此前的 Emit 只落一步 sink（源/传播全丢）。本记录器沿递归压栈帧
/// （logicalId/file/method 符号/调用点行），Emit 时快照为 trace 全序列：
/// source（根帧污点参数或 sink 实参内的源表达式）→ propagation（各跨帧调用点）→ sink。
/// 帧内传播（同 logicalId 连续步）由 scan-orch 侧 WorkerChainEnvelopeBuilder 折叠，
/// 此处不做帧内拆分——P0 链是帧级真实路径，禁止发明帧内跳。
/// </p>
internal sealed class TaintPathCollector
{
    internal sealed class Frame
    {
        public required string LogicalId { get; init; }
        public required string File { get; init; }
        public IMethodSymbol? Symbol { get; init; }
        /// 跨帧进入本帧的调用点（根帧为 null）。 */
        public SyntaxNode? CallSite { get; init; }
    }

    private readonly List<Frame> _frames = new();
    private readonly Dictionary<Frame, List<SyntaxNode>> _sourceMarkers = new();

    public IReadOnlyList<Frame> Frames => _frames;

    public void Push(Frame frame)
    {
        _frames.Add(frame);
    }

    public void Pop()
    {
        if (_frames.Count > 0)
        {
            _sourceMarkers.Remove(_frames[_frames.Count - 1]);
            _frames.RemoveAt(_frames.Count - 1);
        }
    }

    public Frame? Current => _frames.Count == 0 ? null : _frames[_frames.Count - 1];

    /** 帧内源标记：参数种子（SeedSourceParameters）与属性源（VisitPropertyReference）。 */
    public void MarkSource(Frame frame, SyntaxNode syntax)
    {
        if (!_sourceMarkers.TryGetValue(frame, out var markers))
        {
            markers = new List<SyntaxNode>();
            _sourceMarkers[frame] = markers;
        }
        markers.Add(syntax);
    }

    /** 就近源回溯：从当前帧向根帧找最近的源标记（同帧优先，跨帧退到入口参数）。 */
    public (Frame Frame, SyntaxNode Syntax)? LastSourceMarker()
    {
        for (var i = _frames.Count - 1; i >= 0; i--)
        {
            var frame = _frames[i];
            if (_sourceMarkers.TryGetValue(frame, out var markers) && markers.Count > 0)
            {
                return (frame, markers[markers.Count - 1]);
            }
        }
        return null;
    }

    /// 帧参数类型短名列表（file#method(params) 身份数据，方案 §4.3：C# 输出 paramTypes）。 */
    public static List<string>? ParamTypes(IMethodSymbol? symbol)
    {
        if (symbol == null || symbol.Parameters.Length == 0)
        {
            return null;
        }
        var types = new List<string>();
        foreach (var parameter in symbol.Parameters)
        {
            types.Add(parameter.Type.ToDisplayString());
        }
        return types;
    }

    /// sink 侧源表达式查找：sink 实参树内首个命中 spec 源模式的 IOperation 语法。 */
    public static SyntaxNode? FindSourceSyntax(IOperation? operation, AnalysisSpec spec)
    {
        if (operation == null)
        {
            return null;
        }
        var text = operation.Syntax.ToString();
        foreach (var source in spec.Sources)
        {
            foreach (var pattern in source.Patterns)
            {
                if (text.Contains(pattern, StringComparison.Ordinal))
                {
                    return operation.Syntax;
                }
            }
        }
        if (operation is IPropertyReferenceOperation prop)
        {
            var n = prop.Property?.Name ?? "";
            if (n is "Query" or "Form" or "Headers" or "Cookies" or "Item" or "QueryString")
            {
                return operation.Syntax;
            }
        }
        foreach (var child in operation.Children)
        {
            var hit = FindSourceSyntax(child, spec);
            if (hit != null)
            {
                return hit;
            }
        }
        return null;
    }

    /**
     * Emit 快照：source（sink 实参内源表达式 > 就近帧源标记）→ 源帧之后的各跨帧
     * propagation（调用点行）→ sink。step 额外携带 paramTypes/className/signature
     * （S3 身份桥预留，一次切换的数据基础）。 */
    public List<Dictionary<string, object?>> Snapshot(
        SyntaxNode sinkSyntax,
        string? sinkName,
        SyntaxNode? sourceSyntax)
    {
        var steps = new List<Dictionary<string, object?>>();
        var current = Current;

        // source 步：sink 实参内的源表达式（直接证据）优先；否则就近源标记回溯
        Frame? sourceFrame = null;
        SyntaxNode? sourceNode = sourceSyntax;
        if (sourceNode != null)
        {
            sourceFrame = current;
        }
        else
        {
            var marker = LastSourceMarker();
            if (marker != null)
            {
                sourceFrame = marker.Value.Frame;
                sourceNode = marker.Value.Syntax;
            }
        }
        if (sourceNode != null && sourceFrame != null)
        {
            steps.Add(Step("source", sourceFrame, sourceNode, sourceNode.ToString()));
        }

        // propagation 步：源帧之后的每个帧边界（调用点即传播证据）；同帧源时零传播步
        var start = 1;
        if (sourceFrame != null)
        {
            var sourceIndex = _frames.IndexOf(sourceFrame);
            if (sourceIndex >= 0)
            {
                start = sourceIndex + 1;
            }
        }
        for (var i = start; i < _frames.Count; i++)
        {
            var frame = _frames[i];
            // 传播步定位：调用点位于调用方帧的文件（污点从 frames[i-1] 进入 frames[i]）
            var callerFile = i > 0 ? _frames[i - 1].File : frame.File;
            steps.Add(Step("propagation", frame, frame.CallSite,
                frame.Symbol?.Name ?? MethodNameOf(frame.LogicalId), null, callerFile));
        }

        // sink 步
        if (current != null)
        {
            steps.Add(Step("sink", current, sinkSyntax, sinkName));
        }
        return steps;
    }

    private static Dictionary<string, object?> Step(
        string kind, Frame frame, SyntaxNode? syntax, string? expr,
        int? lineOverride = null, string? fileOverride = null)
    {
        var line = lineOverride ?? syntax?.GetLocation().GetLineSpan().StartLinePosition.Line + 1;
        var step = new Dictionary<string, object?>
        {
            ["kind"] = kind,
            ["file"] = fileOverride ?? frame.File,
            ["line"] = line ?? 0,
            ["expr"] = expr,
            ["logicalId"] = frame.LogicalId,
            ["methodName"] = MethodNameOf(frame.LogicalId),
            ["paramTypes"] = ParamTypes(frame.Symbol),
            ["role"] = kind == "source" ? "SOURCE" : kind == "sink" ? "SINK" : "PROPAGATION",
        };
        var className = ClassNameOf(frame.LogicalId);
        if (className != null)
        {
            step["className"] = className;
        }
        if (frame.Symbol != null)
        {
            step["signature"] = frame.Symbol.Name + "(" +
                string.Join(", ", frame.Symbol.Parameters.Select(p => p.Type.ToDisplayString())) + ")";
        }
        return step;
    }

    private static string MethodNameOf(string logicalId)
    {
        var hash = logicalId.LastIndexOf('#');
        return hash >= 0 && hash + 1 < logicalId.Length ? logicalId.Substring(hash + 1) : logicalId;
    }

    private static string? ClassNameOf(string logicalId)
    {
        var hash = logicalId.LastIndexOf('#');
        if (hash <= 0 || hash + 1 >= logicalId.Length)
        {
            return null;
        }
        var suffix = logicalId.Substring(hash + 1);
        var dot = suffix.LastIndexOf('.');
        return dot > 0 ? suffix.Substring(0, dot) : null;
    }
}
