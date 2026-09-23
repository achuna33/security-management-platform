using AICodeaudit.CsharpAnalysisWorker.Pipeline;
using Xunit;
using System.Linq;

namespace AICodeaudit.CsharpAnalysisWorker.Tests;

public class CrossFileCallBindingTests
{
    [Fact]
    public void SameNameMethodCallBindsToOtherFileNotLocalDecoy()
    {
        var root = Fixture("cross-file-calls");
        var facts = new AnalysisPipeline().Run(root, scanModeHint: "SOURCE");
        var calls = Calls(facts);
        var entryCalls = calls.Where(map =>
        {
            var caller = map.GetValueOrDefault("callerLogicalId")?.ToString() ?? "";
            var to = map.GetValueOrDefault("to")?.ToString() ?? "";
            return caller.Contains("Controller.Entry", StringComparison.Ordinal)
                   && string.Equals(to, "Save", StringComparison.Ordinal);
        }).ToList();
        Assert.NotEmpty(entryCalls);
        Assert.All(entryCalls, map =>
        {
            var callee = map.GetValueOrDefault("calleeLogicalId")?.ToString() ?? "";
            Assert.Contains("Service.cs", callee, StringComparison.Ordinal);
            Assert.Contains("Service.Save", callee, StringComparison.Ordinal);
            Assert.DoesNotContain("Controller.Save", callee, StringComparison.Ordinal);
            Assert.DoesNotContain("Controller.cs", callee, StringComparison.Ordinal);
        });
    }

    private static string Fixture(string name)
    {
        var here = AppContext.BaseDirectory;
        var path = Path.GetFullPath(Path.Combine(here, "..", "..", "..", "fixtures", name));
        if (!Directory.Exists(path))
        {
            path = Path.GetFullPath(Path.Combine(here, "fixtures", name));
        }
        return path;
    }

    private static List<Dictionary<string, object?>> Calls(Dictionary<string, object?> facts)
    {
        if (facts.GetValueOrDefault("calls") is List<Dictionary<string, object?>> typed)
        {
            return typed;
        }
        return new List<Dictionary<string, object?>>();
    }
}
