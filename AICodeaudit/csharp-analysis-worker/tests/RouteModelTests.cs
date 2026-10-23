using AICodeaudit.CsharpAnalysisWorker.Pipeline;
using Xunit;
using System.Linq;

namespace AICodeaudit.CsharpAnalysisWorker.Tests;

/// <summary>
/// 多语言链证据 P1 路由模型：类级 [Route] 前缀拼接 + [controller] token 解析
/// + MVC 约定路由（Controller 后缀公共 action）。入口质量直接决定链的
/// entry(HTTP_ROUTE+真实 ref) 与 ∪ 图 EXPOSES。
/// </summary>
public class RouteModelTests
{
    [Fact]
    public void ClassRoutePrefixConcatenatesWithControllerToken()
    {
        var facts = new AnalysisPipeline().Run(Fixture("routing-model"), scanModeHint: "SOURCE");
        var routes = Routes(facts);

        // [Route("api/[controller]")] + [HttpGet("search")] → api/User/search
        var search = routes.FirstOrDefault(r =>
            "UserController.Search".Equals(r.GetValueOrDefault("action")?.ToString(), StringComparison.Ordinal));
        Assert.NotNull(search);
        Assert.Equal("api/User/search", search!.GetValueOrDefault("uri")?.ToString());
        Assert.Equal("GET", search.GetValueOrDefault("httpMethod")?.ToString());

        // [HttpPost] 无参 → 用类级前缀：api/User
        var create = routes.FirstOrDefault(r =>
            "UserController.Create".Equals(r.GetValueOrDefault("action")?.ToString(), StringComparison.Ordinal));
        Assert.NotNull(create);
        Assert.Equal("api/User", create!.GetValueOrDefault("uri")?.ToString());
        Assert.Equal("POST", create.GetValueOrDefault("httpMethod")?.ToString());

        // 私有方法不产路由
        Assert.DoesNotContain(routes, r =>
            "UserController.Helper".Equals(r.GetValueOrDefault("action")?.ToString(), StringComparison.Ordinal));
    }

    [Fact]
    public void ConventionalControllerActionsGetDefaultTemplateRoutes()
    {
        var facts = new AnalysisPipeline().Run(Fixture("routing-model"), scanModeHint: "SOURCE");
        var routes = Routes(facts);

        // 约定路由：Controller 后缀 + 公共 action + 无特性 → /{controller}/{action}，ANY
        var list = routes.FirstOrDefault(r =>
            "ReportController.List".Equals(r.GetValueOrDefault("action")?.ToString(), StringComparison.Ordinal));
        Assert.NotNull(list);
        Assert.Equal("/Report/List", list!.GetValueOrDefault("uri")?.ToString());
        Assert.Equal("ANY", list.GetValueOrDefault("httpMethod")?.ToString());
        Assert.Equal("aspnet-core-conventional", list.GetValueOrDefault("framework")?.ToString());

        Assert.Contains(routes, r =>
            "/Report/Export".Equals(r.GetValueOrDefault("uri")?.ToString(), StringComparison.Ordinal));
        // 私有方法不产约定路由
        Assert.DoesNotContain(routes, r =>
            "ReportController.Secret".Equals(r.GetValueOrDefault("action")?.ToString(), StringComparison.Ordinal));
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

    private static List<Dictionary<string, object?>> Routes(Dictionary<string, object?> facts)
    {
        if (facts.GetValueOrDefault("routes") is List<Dictionary<string, object?>> typed)
        {
            return typed;
        }
        return new List<Dictionary<string, object?>>();
    }
}
