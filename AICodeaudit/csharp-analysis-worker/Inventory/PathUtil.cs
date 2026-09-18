namespace AICodeaudit.CsharpAnalysisWorker.Inventory;

/// <summary>
/// POSIX facts paths on every OS. bin/obj segments match case-insensitively
/// so Linux Docker and macOS APFS both see Bin/ and bin/.
/// </summary>
public static class PathUtil
{
    public static string Posix(string path) => path.Replace('\\', '/');

    public static bool HasDirSegment(string path, string name)
    {
        foreach (var part in Posix(path).Split('/'))
        {
            if (part.Equals(name, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }
        return false;
    }

    public static bool IsIgnoredScanPath(string path) =>
        HasDirSegment(path, "obj") || HasDirSegment(path, ".git") || HasDirSegment(path, "node_modules");

    public static bool IsBinDll(string path)
    {
        if (!path.EndsWith(".dll", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }
        return HasDirSegment(path, "bin");
    }
}
