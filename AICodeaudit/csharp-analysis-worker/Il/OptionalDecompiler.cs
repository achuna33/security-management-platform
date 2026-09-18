using AICodeaudit.CsharpAnalysisWorker.Facts;
using AICodeaudit.CsharpAnalysisWorker.Taint;
using dnlib.DotNet;

namespace AICodeaudit.CsharpAnalysisWorker.Il;

/// <summary>
/// M3 optional ILSpy-style decompile → line taint. Default off
/// (analyzerOptions.decompile / CSHARP_WORKER_DECOMPILE).
/// </summary>
public sealed class OptionalDecompiler
{
    public static bool IsEnabled(IReadOnlyDictionary<string, object?>? analyzerOptions)
    {
        if (string.Equals(Environment.GetEnvironmentVariable("CSHARP_WORKER_DECOMPILE"), "true",
                StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }
        if (analyzerOptions != null
            && analyzerOptions.TryGetValue("decompile", out var raw)
            && raw != null
            && bool.TryParse(raw.ToString(), out var flag))
        {
            return flag;
        }
        return false;
    }

    public void TryDecompile(
        string dllPath,
        ModuleDefMD module,
        FactsDocument facts,
        TaintEngine taint)
    {
        Type? decompilerType;
        try
        {
            decompilerType = Type.GetType(
                "ICSharpCode.Decompiler.CSharp.CSharpDecompiler, ICSharpCode.Decompiler",
                throwOnError: false);
        }
        catch
        {
            decompilerType = null;
        }
        if (decompilerType is null)
        {
            facts.AddParseError(dllPath, "Optional decompiler requested but ICSharpCode.Decompiler is not loaded");
            return;
        }
        try
        {
            var settingsType = Type.GetType(
                "ICSharpCode.Decompiler.DecompilerSettings, ICSharpCode.Decompiler",
                throwOnError: false);
            var settings = settingsType is null ? null : Activator.CreateInstance(settingsType);
            var decompiler = Activator.CreateInstance(decompilerType, dllPath, settings);
            var method = decompilerType.GetMethod("DecompileWholeModuleAsString", Type.EmptyTypes);
            var text = method?.Invoke(decompiler, null)?.ToString();
            if (string.IsNullOrWhiteSpace(text))
            {
                return;
            }
            var relative = Path.GetFileNameWithoutExtension(dllPath) + ".decompiled.cs";
            taint.AnalyzeText(relative, text, facts);
        }
        catch (Exception ex)
        {
            facts.AddParseError(dllPath, "decompile failed: " + ex.Message);
        }
    }
}
