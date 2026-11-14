using AICodeaudit.CsharpAnalysisWorker.Pipeline;
using Xunit;

namespace AICodeaudit.CsharpAnalysisWorker.Tests;

/// <summary>
/// 2026-11-14 sitecms（SSCMS 7.4.0）车次回归：C# 引擎规则面三类缺陷的修复守卫。
/// <list type="bullet">
/// <item>裸子串 sink "GetAsync" 命中一切仓储方法 → 577 条 SSRF 洪水（精确率 3.6%）</item>
/// <item>裸子串 sink "Filter" 命中 FilterXxx / IsCreateFilterGray 同缀成员 → 3 条 LDAP 误报</item>
/// <item>接口派发不解析（_manager.GetCount 静态类型为接口）→ 实现类帧内真实 sink 全漏</item>
/// </list>
/// 对应修复：Specs 删裸 GetAsync、"Filter"→"=Filter"（MatchSink 精确名约定）+ 属性赋值
/// sink 接线类型/目标名 + AnalyzeCallee 接口实现派发 + MaxTrees 1500→3000。
/// </summary>
public class SinkPatternPrecisionTests
{
    [Fact]
    public void RepositoryGetAsyncIsNotSsrf()
    {
        var findings = Analyze("""
            using System.Threading.Tasks;

            public interface ISiteRepository
            {
                Task<object> GetAsync(int id);
            }

            public class ChannelsController
            {
                private readonly ISiteRepository _siteRepository;

                public ChannelsController(ISiteRepository siteRepository)
                {
                    _siteRepository = siteRepository;
                }

                public async Task<object> Update(string id)
                {
                    var site = await _siteRepository.GetAsync(int.Parse(id));
                    return site;
                }
            }
            """);
        // 修复前：MatchSink 方法名 contains "GetAsync" → 每处仓储取数都报 SSRF
        Assert.DoesNotContain(findings, map =>
            TypeOf(map) == "SSRF");
    }

    [Fact]
    public void HttpClientTypedCallStillFiresSsrf()
    {
        var findings = Analyze("""
            using System.Net.Http;

            public class FetchController
            {
                public string Proxy(string url)
                {
                    var http = new HttpClient();
                    return http.GetStringAsync(url).GetAwaiter().GetResult();
                }
            }
            """);
        // 类型模式 "HttpClient"（接收者 ContainingType）保真阳性召回
        Assert.Contains(findings, map =>
            TypeOf(map) == "SSRF" && VerdictOf(map) == "PROVEN");
    }

    [Fact]
    public void LdapFilterAssignmentStillFires()
    {
        var findings = Analyze("""
            public class LdapController
            {
                public string Search(string user)
                {
                    var searcher = new DirectorySearcher();
                    searcher.Filter = "(uid=" + user + ")";
                    return searcher.FindOne()?.ToString();
                }
            }
            """);
        // "=Filter" 精确名（赋值目标短名/属性名/方法名恰为 Filter）+ 类型模式
        // DirectorySearcher：真实 LDAP 注入不回归（2026-10-23 基准 ldap 四例守卫）
        Assert.Contains(findings, map =>
            TypeOf(map) == "LDAP_INJECTION" && VerdictOf(map) == "PROVEN");
    }

    [Fact]
    public void FilterPrefixedMembersAreNotLdap()
    {
        var findings = Analyze("""
            public static class StringUtils
            {
                public static string FilterXss(string s) => s;
                public static string FilterSqlAndXss(string s) => s;
            }

            public class Site
            {
                public bool IsCreateFilterGray { get; set; }
            }

            public class SettingsController
            {
                public void Submit(string value)
                {
                    var site = new Site { IsCreateFilterGray = value.Length > 0 };
                    var clean = StringUtils.FilterSqlAndXss(StringUtils.FilterXss(value));
                }
            }
            """);
        // 修复前：FilterXss / FilterSqlAndXss / IsCreateFilterGray 均 contains "Filter" → 误报
        Assert.DoesNotContain(findings, map =>
            TypeOf(map) == "LDAP_INJECTION");
    }

    [Fact]
    public void InterfaceDispatchReachesImplementationSink()
    {
        var dir = Path.Combine(Path.GetTempPath(), "csharp-iface-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            // 2026-11-14 sitecms 车次：SitesTablesController.RemoveCache(tableName) →
            // _databaseManager.GetCount(tableName)，字段类型 IDatabaseManager（接口），
            // 实现类帧内的 SQL sink 此前整链漏报。
            File.WriteAllText(Path.Combine(dir, "SitesTablesController.cs"), """
                using System.Threading.Tasks;

                public interface IDatabaseManager
                {
                    int GetCount(string tableName);
                }

                public class SitesTablesController
                {
                    private readonly IDatabaseManager _databaseManager;

                    public SitesTablesController(IDatabaseManager databaseManager)
                    {
                        _databaseManager = databaseManager;
                    }

                    public Task<string> RemoveCache(string tableName)
                    {
                        return Task.FromResult(_databaseManager.GetCount(tableName).ToString());
                    }
                }
                """);
            File.WriteAllText(Path.Combine(dir, "DatabaseManager.cs"), """
                using System.Data.SqlClient;

                public class DatabaseManager : IDatabaseManager
                {
                    public int GetCount(string tableName)
                    {
                        var cmd = new SqlCommand("SELECT COUNT(*) FROM " + tableName);
                        return cmd.ExecuteNonQuery();
                    }
                }
                """);
            var facts = new AnalysisPipeline().Run(dir, scanModeHint: "SOURCE");
            var findings = Findings(facts);
            Assert.Contains(findings, map =>
                TypeOf(map) == "SQL_INJECTION"
                && VerdictOf(map) == "PROVEN"
                // sink 落在实现类帧（DatabaseManager.cs）——跨帧接口派发成立的直接证据
                && FileOf(map).EndsWith("DatabaseManager.cs", StringComparison.OrdinalIgnoreCase));
        }
        finally
        {
            try { Directory.Delete(dir, true); } catch { /* ignore */ }
        }
    }

    private static List<Dictionary<string, object?>> Analyze(string source)
    {
        var dir = Path.Combine(Path.GetTempPath(), "csharp-prec-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            File.WriteAllText(Path.Combine(dir, "Case.cs"), source);
            var facts = new AnalysisPipeline().Run(dir, scanModeHint: "SOURCE");
            return Findings(facts);
        }
        finally
        {
            try { Directory.Delete(dir, true); } catch { /* ignore */ }
        }
    }

    private static List<Dictionary<string, object?>> Findings(Dictionary<string, object?> facts)
    {
        return facts.GetValueOrDefault("findings") is List<Dictionary<string, object?>> typed
            ? typed
            : new List<Dictionary<string, object?>>();
    }

    private static string? TypeOf(Dictionary<string, object?> map) =>
        map.GetValueOrDefault("type")?.ToString();

    private static string? VerdictOf(Dictionary<string, object?> map) =>
        map.GetValueOrDefault("verdict")?.ToString();

    private static string FileOf(Dictionary<string, object?> map) =>
        map.GetValueOrDefault("file")?.ToString() ?? "";
}
