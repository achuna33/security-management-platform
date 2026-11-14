using AICodeaudit.CsharpAnalysisWorker.Pipeline;
using Xunit;

namespace AICodeaudit.CsharpAnalysisWorker.Tests;

/// <summary>
/// 2026-11-14 sitecms（SSCMS 7.4.0）车次真源语料回归：裸子串 sink 规则面修复的实弹守卫。
/// 语料为原仓库 8 个文件（ChannelsController.Update/Append、SitesTablesController 系列、
/// ActionsSearchController.Submit、IDatabaseManager、DatabaseManager）。
/// 修复前基线：373 文件 × 577 条 SSRF（裸 "GetAsync"）+ FilterXxx/IsCreateFilterGray 误报
/// LDAP 3 条。修复后预期：SSRF/LDAP 均零输出（sink 收敛为类型模式/=Token 精确名）。
/// 注：RemoveCache→IDatabaseManager.GetCount→ExecuteScalar 的真实 SQLi 链在此 error-type
/// 语料下不可达（跨帧重入需 TargetMethod，Invalid 下不可得——P1 引用解析范畴，
/// 见 CompilationTaintEngine.VisitInvalid 注释）；resolved 路径的接口派发由
/// SinkPatternPrecisionTests.InterfaceDispatchReachesImplementationSink 守卫。
/// </summary>
public class SmokeSitecmsTests
{
    [Fact]
    public void SitecmsCorpusProducesNoSsrfOrLdapNoise()
    {
        var facts = new AnalysisPipeline().Run(Fixture(), scanModeHint: "SOURCE");
        var findings = facts.GetValueOrDefault("findings") as List<Dictionary<string, object?>> ?? new();

        Assert.DoesNotContain(findings, map =>
            string.Equals(map.GetValueOrDefault("type")?.ToString(), "SSRF", StringComparison.Ordinal));
        Assert.DoesNotContain(findings, map =>
            string.Equals(map.GetValueOrDefault("type")?.ToString(), "LDAP_INJECTION", StringComparison.Ordinal));
    }

    private static string Fixture()
    {
        var here = AppContext.BaseDirectory;
        var path = Path.GetFullPath(Path.Combine(here, "..", "..", "..", "fixtures", "sitecms-smoke"));
        if (!Directory.Exists(path))
        {
            path = Path.GetFullPath(Path.Combine(here, "fixtures", "sitecms-smoke"));
        }
        return path;
    }
}
