namespace AICodeaudit.CsharpAnalysisWorker.Inventory;

public sealed class ProjectInventory
{
    public string Root { get; init; } = "";
    public List<string> CsharpFiles { get; init; } = new();
    public List<string> AspxFiles { get; init; } = new();
    public List<string> AspFiles { get; init; } = new();
    public List<string> DllFiles { get; init; } = new();
    public List<string> CsprojFiles { get; init; } = new();
    public List<string> Frameworks { get; init; } = new();
    public List<string> Signals { get; init; } = new();
    public List<string> Tfms { get; init; } = new();
    public string ScanMode { get; init; } = "SOURCE";

    public static ProjectInventory Scan(string projectPath, string frameworkHint = "auto", string scanModeHint = "auto")
    {
        var root = Path.GetFullPath(projectPath);
        if (!Directory.Exists(root))
        {
            throw new ArgumentException("project path does not exist or is not a directory: " + projectPath);
        }

        var csharp = Enumerate(root, "*.cs");
        var aspx = Enumerate(root, "*.aspx")
            .Concat(Enumerate(root, "*.ascx"))
            .Concat(Enumerate(root, "*.master"))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
        var asp = Enumerate(root, "*.asp");
        var dlls = Enumerate(root, "*.dll")
            .Where(p => p.Contains($"{Path.DirectorySeparatorChar}bin{Path.DirectorySeparatorChar}", StringComparison.OrdinalIgnoreCase)
                        || p.Contains("/bin/", StringComparison.OrdinalIgnoreCase)
                        || Path.GetDirectoryName(p)?.EndsWith("bin", StringComparison.OrdinalIgnoreCase) == true)
            .ToList();
        var csprojs = Enumerate(root, "*.csproj");

        var frameworks = new List<string>();
        var signals = new List<string>();
        var tfms = new List<string>();

        foreach (var csproj in csprojs.Take(20))
        {
            try
            {
                var text = File.ReadAllText(csproj);
                if (text.Contains("Microsoft.NET.Sdk.Web", StringComparison.OrdinalIgnoreCase)
                    || text.Contains("Microsoft.AspNetCore", StringComparison.OrdinalIgnoreCase))
                {
                    AddUnique(frameworks, "aspnet-core");
                    signals.Add("csproj:aspnet-core");
                }
                if (text.Contains("System.Web", StringComparison.OrdinalIgnoreCase)
                    || text.Contains("Microsoft.AspNet.Mvc", StringComparison.OrdinalIgnoreCase))
                {
                    AddUnique(frameworks, "aspnet-mvc");
                    signals.Add("csproj:aspnet-mvc");
                }
                foreach (var match in System.Text.RegularExpressions.Regex.Matches(text, @"<TargetFramework(?:s)?>([^<]+)</TargetFramework(?:s)?>"))
                {
                    foreach (var part in match.Groups[1].Value.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                    {
                        AddUnique(tfms, part);
                    }
                }
            }
            catch
            {
                // ignore unreadable csproj
            }
        }

        if (File.Exists(Path.Combine(root, "web.config")) || File.Exists(Path.Combine(root, "Web.config")))
        {
            signals.Add("web.config");
        }
        if (aspx.Count > 0)
        {
            AddUnique(frameworks, "webforms");
            signals.Add("aspx-present");
        }
        if (asp.Count > 0)
        {
            AddUnique(frameworks, "classic-asp");
            signals.Add("asp-present");
        }
        if (dlls.Count > 0)
        {
            signals.Add("bin-dll");
        }
        if (frameworks.Count == 0 && csharp.Count > 0)
        {
            AddUnique(frameworks, "classlib");
        }
        if (frameworks.Count == 0)
        {
            AddUnique(frameworks, "none");
        }

        if (!string.Equals(frameworkHint, "auto", StringComparison.OrdinalIgnoreCase)
            && !string.IsNullOrWhiteSpace(frameworkHint))
        {
            frameworks = new List<string> { frameworkHint.Trim().ToLowerInvariant() };
        }

        var scanMode = ResolveScanMode(scanModeHint, csharp.Count, dlls.Count, aspx.Count, asp.Count);

        return new ProjectInventory
        {
            Root = root,
            CsharpFiles = csharp,
            AspxFiles = aspx,
            AspFiles = asp,
            DllFiles = dlls,
            CsprojFiles = csprojs,
            Frameworks = frameworks,
            Signals = signals.Distinct().ToList(),
            Tfms = tfms,
            ScanMode = scanMode
        };
    }

    public Dictionary<string, object?> ToProjectFact() => new()
    {
        ["language"] = "CSHARP",
        ["frameworks"] = Frameworks,
        ["scanMode"] = ScanMode,
        ["csharpFileCount"] = CsharpFiles.Count,
        ["aspxFileCount"] = AspxFiles.Count,
        ["aspFileCount"] = AspFiles.Count,
        ["dllFileCount"] = DllFiles.Count,
        ["tfms"] = Tfms,
        ["signals"] = Signals
    };

    public string Rel(string absolute)
    {
        var rel = Path.GetRelativePath(Root, absolute).Replace('\\', '/');
        return rel;
    }

    private static string ResolveScanMode(string hint, int cs, int dll, int aspx, int asp)
    {
        if (!string.Equals(hint, "auto", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrWhiteSpace(hint))
        {
            return hint.Trim().ToUpperInvariant();
        }
        if (aspx > 0 || asp > 0)
        {
            return "LEGACY_WEB";
        }
        if (cs > 0 && dll > 0)
        {
            return "HYBRID";
        }
        if (cs == 0 && dll > 0)
        {
            return "BINARY";
        }
        return "SOURCE";
    }

    private static List<string> Enumerate(string root, string pattern) =>
        Directory.EnumerateFiles(root, pattern, SearchOption.AllDirectories)
            .Where(p => !p.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}", StringComparison.OrdinalIgnoreCase)
                        && !p.Contains($"{Path.DirectorySeparatorChar}.git{Path.DirectorySeparatorChar}", StringComparison.OrdinalIgnoreCase)
                        && !p.Contains($"{Path.DirectorySeparatorChar}node_modules{Path.DirectorySeparatorChar}", StringComparison.OrdinalIgnoreCase))
            .OrderBy(p => p, StringComparer.OrdinalIgnoreCase)
            .Take(20000)
            .ToList();

    private static void AddUnique(List<string> list, string value)
    {
        if (!list.Contains(value, StringComparer.OrdinalIgnoreCase))
        {
            list.Add(value);
        }
    }
}
