using AICodeaudit.CsharpAnalysisWorker.Facts;
using AICodeaudit.CsharpAnalysisWorker.Inventory;
using AICodeaudit.CsharpAnalysisWorker.Taint;
using dnlib.DotNet;
using dnlib.DotNet.Emit;
using dnlib.DotNet.Pdb;

namespace AICodeaudit.CsharpAnalysisWorker.Il;

public sealed class DnlibAnalyzer
{
    private readonly AnalysisSpec _spec;

    public DnlibAnalyzer(AnalysisSpec? spec = null)
    {
        _spec = spec ?? SpecLoader.Load();
    }

    public void Analyze(ProjectInventory inventory, FactsDocument facts)
    {
        if (inventory.ScanMode is "SOURCE" && inventory.DllFiles.Count == 0)
        {
            return;
        }

        foreach (var dll in inventory.DllFiles.Take(50))
        {
            var relative = inventory.Rel(dll);
            ModuleDefMD? module = null;
            try
            {
                module = ModuleDefMD.Load(dll);
                var methodCount = 0;
                foreach (var type in module.GetTypes())
                {
                    if (type.IsGlobalModuleType)
                    {
                        continue;
                    }

                    facts.AddSymbol(new Dictionary<string, object?>
                    {
                        ["kind"] = "il-type",
                        ["name"] = type.Name.String,
                        ["fqcn"] = type.FullName,
                        ["namespace"] = type.Namespace.String,
                        ["file"] = relative,
                        ["startLine"] = 0,
                        ["endLine"] = 0,
                        ["logicalId"] = $"csharp-il:{module.Assembly?.Name}::{type.FullName}"
                    });

                    foreach (var method in type.Methods)
                    {
                        methodCount++;
                        var logicalId = $"csharp-il:{module.Assembly?.Name}::{type.FullName}::{method.Name}";
                        var (startLine, endLine) = SequencePoints(method);
                        facts.AddSymbol(new Dictionary<string, object?>
                        {
                            ["kind"] = "il-method",
                            ["name"] = method.Name.String,
                            ["fqcn"] = type.FullName + "::" + method.Name,
                            ["className"] = type.FullName,
                            ["file"] = relative,
                            ["startLine"] = startLine,
                            ["endLine"] = endLine,
                            ["logicalId"] = logicalId
                        });

                        if (!method.HasBody)
                        {
                            continue;
                        }

                        foreach (var instr in method.Body.Instructions)
                        {
                            if (instr.OpCode.Code is not (Code.Call or Code.Callvirt or Code.Newobj))
                            {
                                continue;
                            }

                            if (instr.Operand is not IMethod callee)
                            {
                                continue;
                            }

                            var calleeId = $"csharp-il:{callee.DeclaringType?.DefinitionAssembly?.Name}::{callee.DeclaringType?.FullName}::{callee.Name}";
                            facts.AddCall(new Dictionary<string, object?>
                            {
                                ["from"] = method.Name.String,
                                ["to"] = callee.Name.String,
                                ["kind"] = "il-call",
                                ["file"] = relative,
                                ["line"] = startLine,
                                ["argCount"] = callee.MethodSig?.Params.Count ?? 0,
                                ["confidence"] = "HIGH",
                                ["callerLogicalId"] = logicalId,
                                ["calleeLogicalId"] = calleeId
                            });

                            ScanIlSink(facts, relative, logicalId, method.Name.String, startLine,
                                callee.FullName, callee.Name.String);
                        }
                    }
                }

                facts.AddAssembly(new Dictionary<string, object?>
                {
                    ["file"] = relative,
                    ["name"] = module.Assembly?.Name.String ?? Path.GetFileNameWithoutExtension(dll),
                    ["publicKeyToken"] = TokenHex(module.Assembly?.PublicKeyToken),
                    ["methodCount"] = methodCount,
                    ["parseStatus"] = "OK"
                });
            }
            catch (Exception ex)
            {
                facts.AddAssembly(new Dictionary<string, object?>
                {
                    ["file"] = relative,
                    ["name"] = Path.GetFileNameWithoutExtension(dll),
                    ["publicKeyToken"] = null,
                    ["methodCount"] = 0,
                    ["parseStatus"] = "FAILED",
                    ["message"] = ex.Message
                });
                facts.AddParseError(relative, "dnlib failed: " + ex.Message);
            }
            finally
            {
                module?.Dispose();
            }
        }
    }

    private void ScanIlSink(
        FactsDocument facts,
        string relative,
        string logicalId,
        string methodName,
        int line,
        string calleeFullName,
        string calleeName)
    {
        foreach (var sink in _spec.Sinks.Where(s =>
                     s.ArtifactKinds == null || s.ArtifactKinds.Contains("il") || s.ArtifactKinds.Contains("cs")))
        {
            foreach (var pattern in sink.Patterns)
            {
                if (!calleeFullName.Contains(pattern, StringComparison.OrdinalIgnoreCase)
                    && !calleeName.Contains(pattern, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                facts.AddFinding(FindingBuilder.Create(
                    sink.RuleCode, sink.Type, sink.Severity, "CANDIDATE", 0.5,
                    relative, Math.Max(line, 1),
                    $"IL call to sink-like API '{calleeFullName}'",
                    "il",
                    logicalId,
                    methodName,
                    "Inspect callers for untrusted data flowing into this API.",
                    trace: new[]
                    {
                        FindingBuilder.TraceStep("sink", relative, Math.Max(line, 1), calleeFullName, logicalId)
                    }));
            }
        }
    }

    private static string? TokenHex(PublicKeyBase? token)
    {
        if (token is null || token.IsNullOrEmpty)
        {
            return null;
        }

        try
        {
            return token.ToString()?.Replace("-", "").ToLowerInvariant();
        }
        catch
        {
            return null;
        }
    }

    private static (int Start, int End) SequencePoints(MethodDef method)
    {
        try
        {
            if (method.Body?.HasInstructions != true)
            {
                return (0, 0);
            }

            var points = method.Body.Instructions
                .Select(i => i.SequencePoint)
                .Where(sp => sp is not null && !sp.IsHidden)
                .Cast<SequencePoint>()
                .ToList();
            if (points.Count == 0)
            {
                return (0, 0);
            }

            return (points.Min(p => p.StartLine), points.Max(p => p.EndLine));
        }
        catch
        {
            return (0, 0);
        }
    }
}
