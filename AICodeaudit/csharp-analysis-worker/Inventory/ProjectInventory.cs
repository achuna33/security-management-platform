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
        if (File.Exists(root) && root.EndsWith(".zip", StringComparison.OrdinalIgnoreCase))
        {
            // zip 制品支持（对齐 go/node worker 的自解压能力）：解到临时目录后扫描，
            // findings 的 Rel() 路径相对解压根 = zip 内布局。ScanMode 探测照常。
            root = ExtractZipToTemp(root);
        }
        else if (!Directory.Exists(root))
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
        var dlls = Enumerate(root, "*.dll").Where(PathUtil.IsBinDll).ToList();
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
                foreach (System.Text.RegularExpressions.Match match in System.Text.RegularExpressions.Regex.Matches(
                             text, @"<TargetFramework(?:s)?>([^<]+)</TargetFramework(?:s)?>"))
                {
                    foreach (var part in match.Groups[1].Value.Split(new[] { ';' }, StringSplitOptions.RemoveEmptyEntries))
                    {
                        AddUnique(tfms, part.Trim());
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

    public string Rel(string absolute) => PathUtil.Posix(Path.GetRelativePath(Root, absolute));

    /** zip 解压到临时目录（worker 容器内 /tmp，随容器生命周期回收）。 */
    private static string ExtractZipToTemp(string zipPath)
    {
        var target = Path.Combine(Path.GetTempPath(), "csharp-zip-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(target);
        System.IO.Compression.ZipFile.ExtractToDirectory(zipPath, target);
        return target;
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
            .Where(p => !PathUtil.IsIgnoredScanPath(p))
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
