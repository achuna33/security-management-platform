using AICodeaudit.CsharpAnalysisWorker.Facts;
using AICodeaudit.CsharpAnalysisWorker.Inventory;
using AICodeaudit.CsharpAnalysisWorker.Roslyn;
using System.Security.Cryptography;
using System.Text;
using Xunit;

namespace AICodeaudit.CsharpAnalysisWorker.Tests;

public class SourceMethodBoundaryTests
{
    [Fact]
    public void UnicodeCrLfAndExpressionBodyHaveExactByteBoundaries()
    {
        var source = "// 中文😀\r\nabstract class Orders { public string Load() => \"订单😀\"; public abstract string Other(); }";
        var facts = Analyze(source);
        var symbol = facts.Symbols.Single(symbol => "Load".Equals(symbol.GetValueOrDefault("name")));
        var boundary = Assert.IsType<Dictionary<string, object?>>(symbol["sourceBoundary"]);
        var bytes = Encoding.UTF8.GetBytes(source);
        var start = Assert.IsType<int>(boundary["byteStart"]);
        var end = Assert.IsType<int>(boundary["byteEndExclusive"]);
        Assert.Equal("public string Load() => \"订单😀\";", Encoding.UTF8.GetString(bytes, start, end - start));
        Assert.Equal(Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant(), boundary["sourceSha256"]);
        Assert.Equal("roslyn", boundary["parser"]);
        Assert.NotNull(boundary["parserVersion"]);
        Assert.Equal("BODY_PRESENT", boundary["bodyState"]);
        var abstractMethod = facts.Symbols.Single(symbol => "Other".Equals(symbol.GetValueOrDefault("name")));
        Assert.Equal("SIGNATURE_ONLY", Assert.IsType<Dictionary<string, object?>>(abstractMethod["sourceBoundary"])["bodyState"]);
    }

    [Fact]
    public void ParseErrorsCannotEmitMethodProof()
    {
        var facts = Analyze("class Orders { public string Load() { return \"broken\";");
        Assert.NotEmpty(facts.ParseErrors);
        Assert.All(facts.Symbols.Where(symbol => symbol.ContainsKey("sourceBoundary")), symbol => Assert.Null(symbol["sourceBoundary"]));
    }

    private static FactsDocument Analyze(string source)
    {
        var root = Path.Combine(Path.GetTempPath(), "csharp-boundary-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        try
        {
            File.WriteAllText(Path.Combine(root, "Orders.cs"), source, new UTF8Encoding(false));
            var facts = new FactsDocument(new Dictionary<string, object?>());
            new RoslynAnalyzer().Analyze(ProjectInventory.Scan(root), facts);
            return facts;
        }
        finally
        {
            Directory.Delete(root, true);
        }
    }
}
