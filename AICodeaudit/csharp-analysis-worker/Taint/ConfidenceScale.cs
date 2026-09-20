namespace AICodeaudit.CsharpAnalysisWorker.Taint;

/// <summary>
/// Aligns with contracts/worker-v1/confidence-scale-v1.json
/// (Java TaintConfidencePolicy static map + traced PROVEN pin).
/// </summary>
public static class ConfidenceScale
{
    public const double ProvenTraced = 1.0;
    public const double ProvenStatic = 0.95;
    public const double Candidate = 0.45;
    public const double Inconclusive = 0.30;
    public const double Negative = 0.40;
}
