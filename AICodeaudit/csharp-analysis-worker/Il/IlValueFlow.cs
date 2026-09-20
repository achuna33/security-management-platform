using AICodeaudit.CsharpAnalysisWorker.Facts;
using AICodeaudit.CsharpAnalysisWorker.Taint;
using dnlib.DotNet;
using dnlib.DotNet.Emit;

namespace AICodeaudit.CsharpAnalysisWorker.Il;

/// <summary>
/// M3: stack-based CIL taint. Strong taint (HttpRequest-like) may PROVEN;
/// ldarg string is Weak → CANDIDATE. Sanitizers clear the stack slot.
/// </summary>
public sealed class IlValueFlow
{
    private enum Kind { Clean, Weak, Strong }

    private readonly AnalysisSpec _spec;

    public IlValueFlow(AnalysisSpec spec)
    {
        _spec = spec;
    }

    public void AnalyzeMethod(
        FactsDocument facts,
        string relative,
        string logicalId,
        MethodDef method,
        int line)
    {
        if (method.Body?.HasInstructions != true)
        {
            return;
        }

        var stack = new List<Kind>();
        var locals = new Kind[method.Body.Variables.Count];
        try
        {
            foreach (var instr in method.Body.Instructions)
            {
                Step(facts, relative, logicalId, method, line, instr, stack, locals);
            }
        }
        catch
        {
            // malformed body — keep call-graph symbols already emitted
        }
    }

    private void Step(
        FactsDocument facts,
        string relative,
        string logicalId,
        MethodDef method,
        int line,
        Instruction instr,
        List<Kind> stack,
        Kind[] locals)
    {
        var code = instr.OpCode.Code;
        switch (code)
        {
            case Code.Ldarg:
            case Code.Ldarg_0:
            case Code.Ldarg_1:
            case Code.Ldarg_2:
            case Code.Ldarg_3:
            case Code.Ldarg_S:
                Push(stack, ArgTaint(method, ArgIndex(instr, method)));
                break;
            case Code.Ldloc:
            case Code.Ldloc_0:
            case Code.Ldloc_1:
            case Code.Ldloc_2:
            case Code.Ldloc_3:
            case Code.Ldloc_S:
                Push(stack, Loc(locals, LocIndex(instr, code)));
                break;
            case Code.Stloc:
            case Code.Stloc_0:
            case Code.Stloc_1:
            case Code.Stloc_2:
            case Code.Stloc_3:
            case Code.Stloc_S:
                SetLoc(locals, LocIndex(instr, code), Pop(stack));
                break;
            case Code.Ldstr:
            case Code.Ldc_I4:
            case Code.Ldc_I4_0:
            case Code.Ldc_I4_1:
            case Code.Ldc_I4_S:
            case Code.Ldc_I8:
            case Code.Ldc_R4:
            case Code.Ldc_R8:
            case Code.Ldnull:
                Push(stack, Kind.Clean);
                break;
            case Code.Dup:
                Push(stack, stack.Count == 0 ? Kind.Clean : stack[^1]);
                break;
            case Code.Pop:
                Pop(stack);
                break;
            case Code.Call:
            case Code.Callvirt:
            case Code.Newobj:
                HandleCall(facts, relative, logicalId, method, line, instr, stack, code);
                break;
            case Code.Add:
            case Code.Box:
            case Code.Conv_I:
            case Code.Conv_I4:
            case Code.Conv_Ovf_I:
                Push(stack, Pop(stack));
                break;
            default:
                break;
        }
    }

    private void HandleCall(
        FactsDocument facts,
        string relative,
        string logicalId,
        MethodDef method,
        int line,
        Instruction instr,
        List<Kind> stack,
        Code code)
    {
        if (instr.Operand is not IMethod callee)
        {
            return;
        }

        var argc = StackArgCount(callee, code);
        var args = new List<Kind>();
        for (var i = 0; i < argc; i++)
        {
            args.Add(Pop(stack));
        }
        args.Reverse();
        var argTaint = args.Count == 0 ? Kind.Clean : args.Max();
        var full = callee.FullName ?? "";
        var name = callee.Name?.String ?? "";

        if (IsSource(full, name))
        {
            Push(stack, Kind.Strong);
            return;
        }

        if (IsSanitizer(full, name))
        {
            Push(stack, Kind.Clean);
            return;
        }

        var sink = MatchSink(full, name);
        if (sink != null && argTaint != Kind.Clean)
        {
            var proven = argTaint == Kind.Strong;
            facts.AddFinding(FindingBuilder.Create(
                sink.RuleCode, sink.Type, sink.Severity,
                proven ? "PROVEN" : "CANDIDATE",
                proven ? ConfidenceScale.ProvenTraced : ConfidenceScale.Candidate,
                relative, Math.Max(line, 1),
                (proven ? "IL value-flow to sink '" : "IL stack taint may reach sink '") + full + "'",
                "il",
                logicalId,
                method.Name.String,
                "Inspect callers; prefer parameterized APIs / encode output.",
                trace: new[]
                {
                    FindingBuilder.TraceStep(proven ? "source" : "sink", relative, Math.Max(line, 1), full, logicalId)
                }));
        }

        var sig = callee.MethodSig;
        if (code != Code.Newobj && (sig == null || sig.RetType == null || sig.RetType.FullName == "System.Void"))
        {
            return;
        }
        Push(stack, argTaint);
    }

    private SinkEntry? MatchSink(string full, string name)
    {
        foreach (var sink in _spec.Sinks.Where(s =>
                     s.ArtifactKinds == null || s.ArtifactKinds.Contains("il") || s.ArtifactKinds.Contains("cs")))
        {
            foreach (var pattern in sink.Patterns)
            {
                if (full.Contains(pattern, StringComparison.OrdinalIgnoreCase)
                    || name.Contains(pattern, StringComparison.OrdinalIgnoreCase))
                {
                    return sink;
                }
            }
        }
        return null;
    }

    private static bool IsSource(string full, string name) =>
        full.Contains("HttpRequest", StringComparison.OrdinalIgnoreCase)
        || full.Contains("HttpContext", StringComparison.OrdinalIgnoreCase)
        || name is "get_Query" or "get_Form" or "get_Headers" or "get_Cookies"
            or "get_Item" or "get_QueryString";

    private bool IsSanitizer(string full, string name)
    {
        foreach (var san in _spec.Sanitizers)
        {
            foreach (var pattern in san.Patterns)
            {
                if (full.Contains(pattern, StringComparison.OrdinalIgnoreCase)
                    || name.Contains(pattern, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
        }
        return name.Contains("HtmlEncode", StringComparison.OrdinalIgnoreCase)
               || name.Contains("AddWithValue", StringComparison.OrdinalIgnoreCase);
    }

    private static int StackArgCount(IMethod callee, Code code)
    {
        var sig = callee.MethodSig;
        var n = sig?.Params.Count ?? 0;
        if (code != Code.Newobj && sig != null && sig.HasThis)
        {
            n++;
        }
        return n;
    }

    private static Kind ArgTaint(MethodDef method, int index)
    {
        if (index < 0)
        {
            return Kind.Clean;
        }
        if (!method.IsStatic && index == 0)
        {
            return Kind.Clean;
        }
        if (index < 0 || index >= method.Parameters.Count)
        {
            return Kind.Clean;
        }
        var p = method.Parameters[index];
        var type = p.Type?.FullName ?? "";
        return type.Contains("String") || type.Contains("Object") ? Kind.Weak : Kind.Clean;
    }

    private static int ArgIndex(Instruction instr, MethodDef method)
    {
        return instr.OpCode.Code switch
        {
            Code.Ldarg_0 => 0,
            Code.Ldarg_1 => 1,
            Code.Ldarg_2 => 2,
            Code.Ldarg_3 => 3,
            _ => instr.Operand is Parameter p ? p.Index : instr.Operand is int i ? i : 0
        };
    }

    private static int LocIndex(Instruction instr, Code code) => code switch
    {
        Code.Ldloc_0 or Code.Stloc_0 => 0,
        Code.Ldloc_1 or Code.Stloc_1 => 1,
        Code.Ldloc_2 or Code.Stloc_2 => 2,
        Code.Ldloc_3 or Code.Stloc_3 => 3,
        _ => instr.Operand is Local l ? l.Index : instr.Operand is int i ? i : 0
    };

    private static Kind Loc(Kind[] locals, int index) =>
        index >= 0 && index < locals.Length ? locals[index] : Kind.Clean;

    private static void SetLoc(Kind[] locals, int index, Kind value)
    {
        if (index >= 0 && index < locals.Length)
        {
            locals[index] = value;
        }
    }

    private static void Push(List<Kind> stack, Kind kind) => stack.Add(kind);

    private static Kind Pop(List<Kind> stack)
    {
        if (stack.Count == 0)
        {
            return Kind.Clean;
        }
        var v = stack[^1];
        stack.RemoveAt(stack.Count - 1);
        return v;
    }
}
