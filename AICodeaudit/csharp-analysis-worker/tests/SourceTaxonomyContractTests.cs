// TODO-203 契约第二批：source-taxonomy-v1 契约一致性闸门（Java SourceTaxonomyContractTest
// / Go taxonomy_test.go / Python test_taxonomy.py / Node pipeline.test.js 同款）——解析
// contracts/source-taxonomy-v1/taxonomy.json 断言 FindingBuilder.SourceKindBasePercent
// 一致，任一漂移即测试失败。C# 支持档位：WEB_REQUEST / UNKNOWN（workerSupport 矩阵）。
using System.Text.Json;
using AICodeaudit.CsharpAnalysisWorker.Facts;
using Xunit;

namespace AICodeaudit.CsharpAnalysisWorker.Tests;

public class SourceTaxonomyContractTests
{
    static JsonElement ContractKinds()
    {
        // tests/ → csharp-analysis-worker/ → AICodeaudit/contracts/
        var path = Path.Combine("..", "..", "..", "..", "..",
            "contracts", "source-taxonomy-v1", "taxonomy.json");
        Assert.True(File.Exists(path), "契约文件缺失: " + Path.GetFullPath(path));
        using var doc = JsonDocument.Parse(File.ReadAllText(path));
        return doc.RootElement.GetProperty("kinds").Clone();
    }

    [Fact]
    public void BasePercentMatchesContract()
    {
        var kinds = ContractKinds();
        var contract = new Dictionary<string, int>();
        foreach (var kind in kinds.EnumerateArray())
        {
            contract[kind.GetProperty("name").GetString()!] =
                kind.GetProperty("basePercent").GetInt32();
        }

        Assert.Equal(contract["WEB_REQUEST"], FindingBuilder.SourceKindBasePercent["WEB_REQUEST"]);
        Assert.Equal(contract["UNKNOWN"], FindingBuilder.SourceKindBasePercent["UNKNOWN"]);
        // 未识别档回落 UNKNOWN 刻度
        Assert.Equal(contract["UNKNOWN"], FindingBuilder.BasePercentFor("not-a-kind"));
        Assert.Equal(contract["UNKNOWN"], FindingBuilder.BasePercentFor(null));
    }

    [Fact]
    public void NoAssumedKindWithoutCapping()
    {
        // C# 无 ASSUMED_ALL_PARAMS 档（workerSupport 矩阵 assumedCap: n/a）——若未来引入
        // 该档必须同步实现 verdict 封顶 CANDIDATE（契约 verdictRules.assumedCap），本断言守护
        // 矩阵语义不被静默突破。
        Assert.False(FindingBuilder.SourceKindBasePercent.ContainsKey("ASSUMED_ALL_PARAMS"),
            "引入 ASSUMED_ALL_PARAMS 档必须同步实现 verdict 封顶 CANDIDATE（契约 verdictRules.assumedCap）");
    }
}
