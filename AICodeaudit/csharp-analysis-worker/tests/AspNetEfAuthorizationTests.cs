using AICodeaudit.CsharpAnalysisWorker.Facts;
using AICodeaudit.CsharpAnalysisWorker.Inventory;
using AICodeaudit.CsharpAnalysisWorker.Pipeline;
using AICodeaudit.CsharpAnalysisWorker.Roslyn;
using System.Security.Cryptography;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using Xunit;

namespace AICodeaudit.CsharpAnalysisWorker.Tests;

public sealed class AspNetEfAuthorizationTests : IDisposable
{
    private readonly string directory = Path.Combine(Path.GetTempPath(), "csharp-authz-" + Guid.NewGuid().ToString("N"));
    public AspNetEfAuthorizationTests() { Directory.CreateDirectory(directory); }
    public void Dispose() { Directory.Delete(directory, true); }

    [Fact]
    public void ActualCrossFileDbSetQueriesAndControllerVariantsRetainAllSources()
    {
        var facts = Analyze(); var business = Assert.IsType<Dictionary<string, object?>>(facts.BusinessRelationFacts);
        Assert.Equal(AspNetEfAuthorizationExtractor.Schema, business["schemaVersion"]); Assert.Equal("PARTIAL", business["completeness"]);
        var resource = Assert.Single(Rows(business, "resources")); Assert.Equal("App.Data.AppDb", resource["contextFqcn"]);
        Assert.Equal("App.Models.Order", resource["entityFqcn"]); Assert.Equal("Orders", resource["dbSetName"]);
        var operations = Rows(business, "operations"); Assert.Equal(2, operations.Count);
        var read = Assert.Single(operations, operation => Equals(operation["api"], "ToListAsync"));
        Assert.Equal(2, Rows(read, "predicates").Count); Assert.Empty(Rows(read, "saveSources"));
        var write = Assert.Single(operations, operation => Equals(operation["api"], "Add"));
        Assert.Single(Rows(write, "saveSources")); Assert.Single(Rows(write, "argumentSources"));
        Assert.Equal(4, Rows(business, "routes").Count);
        Assert.Contains(Rows(business, "routes"), route => Equals(route["path"], "/api/Orders/{id}"));
        Assert.Contains(Rows(business, "routes"), route => Equals(route["path"], "/internal/Orders/{id}"));
        Assert.All(Rows(business, "routes"), route => Assert.Single(Rows(route, "authorizationSources")));
        Assert.All(facts.Routes, route => Assert.True(route.ContainsKey("httpMethod") && route.ContainsKey("uri") && route.ContainsKey("action")));
        Assert.Contains(facts.Routes, route => route.ContainsKey("handlerLogicalId")); VerifySources(business);
    }

    [Fact]
    public void ActualPredicateAndIgnoreFilterMutationIsNotASafetyConclusion()
    {
        var original = Analyze().BusinessRelationFacts!;
        var controller = Controller.Replace("_db.Orders.Where", "_db.Orders.IgnoreQueryFilters().Where", StringComparison.Ordinal)
            .Replace("order.Id == id", "order.Id == id || order.OwnerId == tenant", StringComparison.Ordinal);
        var changed = Analyze(new() { ["Controllers/Orders.cs"] = controller }).BusinessRelationFacts!;
        var read = Rows(changed, "operations").Single(operation => Equals(operation["api"], "ToListAsync"));
        Assert.Single(Rows(read, "scopeSources")); Assert.Equal("PARTIAL", changed["completeness"]);
        Assert.NotEqual(SourceHash(Rows(original, "operations")[0]), SourceHash(read)); VerifySources(changed);
    }

    [Fact]
    public void WrongFrameworkImportAndQueryAliasesCannotBecomeBoundOperations()
    {
        var wrong = Analyze(new() { ["Data/AppDb.cs"] = Context.Replace("Microsoft.EntityFrameworkCore", "Other.EntityFrameworkCore", StringComparison.Ordinal) }).BusinessRelationFacts!;
        Assert.Empty(Rows(wrong, "resources")); Assert.Empty(Rows(wrong, "operations"));
        var alias = Controller.Replace("return _db.Orders.Where", "var query = _db.Orders; return query.Where", StringComparison.Ordinal);
        var facts = Analyze(new() { ["Controllers/Orders.cs"] = alias }).BusinessRelationFacts!;
        Assert.Single(Rows(facts, "operations")); Assert.Contains("QUERY_RECEIVER_OR_ALIAS_UNRESOLVED", Debts(facts));
    }

    [Fact]
    public void DynamicRoutesWrongMvcAndDuplicateDeclarationsKeepTheLegacyDenominator()
    {
        var facts = Analyze(new() { ["Controllers/Orders.cs"] = Controller.Replace("HttpGet(\"{id}\")", "HttpGet(PathValue)", StringComparison.Ordinal) });
        Assert.Equal(2, Rows(facts.BusinessRelationFacts!, "routes").Count); Assert.Contains("DYNAMIC_ROUTE_PATH_UNRESOLVED", Debts(facts.BusinessRelationFacts!));
        Assert.True(facts.Routes.Count >= 2);
        facts = Analyze(new() { ["Controllers/Orders.cs"] = Controller.Replace("Microsoft.AspNetCore.Mvc", "Other.Mvc", StringComparison.Ordinal) });
        Assert.Empty(Rows(facts.BusinessRelationFacts!, "routes")); Assert.NotEmpty(facts.Routes);
        facts = Analyze(new() { ["Data/Duplicate.cs"] = Context });
        Assert.Empty(Rows(facts.BusinessRelationFacts!, "resources")); Assert.Contains("TYPE_DECLARATION_AMBIGUOUS", Debts(facts.BusinessRelationFacts!));
    }

    [Fact]
    public void UnicodeCrLfByteRangesAndUtf16ColumnsAreActualAndReproducible()
    {
        var files = Sources().ToDictionary(item => item.Key, item => item.Value.Replace("namespace ", "// 中文😀\nnamespace ", StringComparison.Ordinal)
            .Replace("return _db", "var label = \"😀\"; return _db", StringComparison.Ordinal).Replace("\n", "\r\n", StringComparison.Ordinal));
        var facts = Analyze(files).BusinessRelationFacts!; Assert.Equal(2, Rows(facts, "operations").Count); VerifySources(facts);
    }

    [Fact]
    public void FieldShadowingAndNestedOperationsDoNotBorrowTheOuterReceiver()
    {
        var shadowed = Controller.Replace("Read(long id, long tenant)", "Read(long id, long tenant, object _db)", StringComparison.Ordinal);
        var facts = Analyze(new() { ["Controllers/Orders.cs"] = shadowed }).BusinessRelationFacts!;
        Assert.Single(Rows(facts, "operations")); Assert.Contains("QUERY_RECEIVER_OR_ALIAS_UNRESOLVED", Debts(facts));
        var nested = Controller.Replace("return _db.Orders.Where", "return (() => _db.Orders.Where", StringComparison.Ordinal)
            .Replace(".ToListAsync();", ".ToListAsync())();", StringComparison.Ordinal);
        facts = Analyze(new() { ["Controllers/Orders.cs"] = nested }).BusinessRelationFacts!;
        Assert.Single(Rows(facts, "operations")); Assert.Contains("NESTED_OPERATION_UNRESOLVED", Debts(facts));
    }

    [Fact]
    public void PipelineAndIncrementalResultsPreserveNativeFactsWithoutClaimingClosure()
    {
        Analyze(); var result = new AnalysisPipeline().Run(directory, scanModeHint: "SOURCE");
        var facts = Assert.IsType<Dictionary<string, object?>>(result["businessRelationFacts"]);
        Assert.Equal(2, Rows(facts, "operations").Count);
        result = new AnalysisPipeline().Run(directory, scanModeHint: "SOURCE", changedFiles: new[] { "Controllers/Orders.cs" });
        facts = Assert.IsType<Dictionary<string, object?>>(result["businessRelationFacts"]);
        Assert.Contains("INCREMENTAL_FACTS_NOT_A_COMPLETE_SCOPE", Debts(facts)); Assert.Equal("PARTIAL", facts["completeness"]);
    }

    [Fact]
    public void CoordinateAndQueryDepthBudgetsStayExplicitInsteadOfProducingInvalidPayloads()
    {
        var controller = Controller.Replace("_db.Orders.Where", "_db.Orders" + string.Concat(Enumerable.Repeat(".AsNoTracking()", 129)) + ".Where", StringComparison.Ordinal);
        var facts = Analyze(new() { ["Controllers/Orders.cs"] = controller }).BusinessRelationFacts!;
        Assert.Empty(Rows(facts, "resources")); Assert.Empty(Rows(facts, "operations")); Assert.Empty(Rows(facts, "routes"));
        Assert.Contains("QUERY_CHAIN_DEPTH_BUDGET", Debts(facts));
    }

    [Fact]
    public void AliasBindingsParseFailuresAndOverloadedHandlersStayUnresolved()
    {
        var alias = Controller.Replace("using App.Data;", "using App.Data;\nusing AppDb = OtherDb;", StringComparison.Ordinal);
        var facts = Analyze(new() { ["Controllers/Orders.cs"] = alias }).BusinessRelationFacts!;
        Assert.Empty(Rows(facts, "operations")); Assert.Empty(Rows(facts, "routes")); Assert.Contains("USING_ALIAS_OR_GLOBAL_SCOPE_UNRESOLVED", Debts(facts));
        facts = Analyze(new() { ["Controllers/Orders.cs"] = Controller + "{ broken" }).BusinessRelationFacts!;
        Assert.Empty(Rows(facts, "operations")); Assert.Contains("SOURCE_EXTENSION_OR_PARSE_UNSUPPORTED", Debts(facts));
        var overloaded = Controller.Replace("    [HttpPost", "    public object Read(long id) { return null; }\n    [HttpPost", StringComparison.Ordinal);
        facts = Analyze(new() { ["Controllers/Orders.cs"] = overloaded }).BusinessRelationFacts!;
        Assert.Single(Rows(facts, "operations")); Assert.Contains("HANDLER_SYMBOL_OR_BOUNDARY_UNRESOLVED", Debts(facts));
    }

    [Fact]
    public async Task RealHttpAndCliShareNativeFactsWhileUnauthorizedRequestsStayBlocked()
    {
        Analyze(); var expected = new AnalysisPipeline().Run(directory, scanModeHint: "SOURCE");
        var listener = new TcpListener(IPAddress.Loopback, 0); listener.Start(); var port = ((IPEndPoint)listener.LocalEndpoint).Port; listener.Stop();
        var start = new ProcessStartInfo("dotnet") { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false };
        start.ArgumentList.Add(typeof(AnalysisPipeline).Assembly.Location); start.ArgumentList.Add("--urls"); start.ArgumentList.Add("http://127.0.0.1:" + port);
        start.Environment["CSHARP_WORKER_TOKEN"] = "authorization-test-token"; start.Environment["ENGINE_HEARTBEAT_SERVER_URL"] = "";
        start.Environment["CSHARP_WORKER_URL"] = "http://127.0.0.1:" + port;
        using var process = Process.Start(start); Assert.NotNull(process);
        var stdout = process.StandardOutput.ReadToEndAsync(); var stderr = process.StandardError.ReadToEndAsync();
        using var handler = new HttpClientHandler { UseProxy = false };
        using var client = new HttpClient(handler) { BaseAddress = new Uri("http://127.0.0.1:" + port), Timeout = TimeSpan.FromSeconds(5) };
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        try
        {
            var ready = false;
            while (!deadline.IsCancellationRequested && !process.HasExited)
            {
                try { var health = await client.GetAsync("/healthz", deadline.Token); if (health.IsSuccessStatusCode) { ready = true; break; } }
                catch (HttpRequestException) { }
                await Task.Delay(100, deadline.Token);
            }
            Assert.True(ready, process.HasExited ? await stderr : "Native worker did not become ready");
            var unauthorized = await client.GetAsync("/worker/v1/capabilities", deadline.Token); Assert.Equal(HttpStatusCode.Unauthorized, unauthorized.StatusCode);
            client.DefaultRequestHeaders.Add("X-Worker-Token", "authorization-test-token");
            using var body = new StringContent(JsonSerializer.Serialize(new { analysisRunId = "csharp-authz-http", engine = "CSHARP_SAST", artifactPath = directory,
                analyzerOptions = new { scanMode = "SOURCE" } }), Encoding.UTF8, "application/json");
            var submitted = await client.PostAsync("/worker/v1/analysis-runs", body, deadline.Token); Assert.Equal(HttpStatusCode.OK, submitted.StatusCode);
            var completed = false;
            while (!deadline.IsCancellationRequested)
            {
                using var status = JsonDocument.Parse(await client.GetStringAsync("/worker/v1/analysis-runs/csharp-authz-http", deadline.Token));
                var state = status.RootElement.GetProperty("state").GetString();
                if (state == "COMPLETED") { completed = true; break; }
                Assert.NotEqual("FAILED", state); await Task.Delay(100, deadline.Token);
            }
            Assert.True(completed);
            using var result = JsonDocument.Parse(await client.GetStringAsync("/worker/v1/analysis-runs/csharp-authz-http/result", deadline.Token));
            var facts = result.RootElement.GetProperty("facts");
            Assert.Equal(JsonSerializer.Serialize(expected["businessRelationFacts"]), JsonSerializer.Serialize(facts.GetProperty("businessRelationFacts")));
            Assert.Equal(JsonSerializer.Serialize(expected["routes"]), JsonSerializer.Serialize(facts.GetProperty("routes")));
        }
        finally
        {
            if (!process.HasExited) process.Kill(entireProcessTree: true);
            await process.WaitForExitAsync(); await stdout; await stderr;
        }
    }

    private FactsDocument Analyze(Dictionary<string, string>? overrides = null)
    {
        foreach (var path in Directory.GetFiles(directory, "*.cs", SearchOption.AllDirectories)) File.Delete(path);
        var files = Sources(); if (overrides != null) foreach (var item in overrides) files[item.Key] = item.Value;
        foreach (var item in files) { var path = Path.Combine(directory, item.Key); Directory.CreateDirectory(Path.GetDirectoryName(path)!); File.WriteAllText(path, item.Value, new UTF8Encoding(false)); }
        var facts = new FactsDocument(new()); new RoslynAnalyzer().Analyze(ProjectInventory.Scan(directory), facts); return facts;
    }

    private static List<Dictionary<string, object?>> Rows(Dictionary<string, object?> owner, string key) => Assert.IsType<List<Dictionary<string, object?>>>(owner[key]);
    private static List<string> Debts(Dictionary<string, object?> facts) => Assert.IsType<List<string>>(facts["discoveryDebts"]);
    private static object? SourceHash(Dictionary<string, object?> operation) => Assert.IsType<Dictionary<string, object?>>(operation["source"])["sourceSha256"];
    private void VerifySources(object? value)
    {
        if (value is Dictionary<string, object?> source)
        {
            if (source.ContainsKey("sourceSha256"))
            {
                var bytes = File.ReadAllBytes(Path.Combine(directory, Assert.IsType<string>(source["file"])));
                Assert.Equal(Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant(), source["sourceSha256"]);
                var start = Assert.IsType<int>(source["byteStart"]); var end = Assert.IsType<int>(source["byteEndExclusive"]);
                Assert.InRange(start, 0, bytes.Length - 1); Assert.InRange(end, start + 1, bytes.Length);
                foreach (var position in new[] { (start, "line", "column"), (end, "endLine", "endColumnExclusive") })
                {
                    var prefix = Encoding.UTF8.GetString(bytes, 0, position.Item1);
                    Assert.Equal(prefix.Count(character => character == '\n') + 1, source[position.Item2]);
                    Assert.Equal(prefix.Length - prefix.LastIndexOf('\n'), source[position.Item3]);
                }
            }
            foreach (var nested in source.Values) VerifySources(nested);
        }
        else if (value is IEnumerable<Dictionary<string, object?>> rows) foreach (var row in rows) VerifySources(row);
    }

    private static Dictionary<string, string> Sources() => new() { ["Data/AppDb.cs"] = Context, ["Models/Order.cs"] = "namespace App.Models; public class Order { public long Id { get; set; } public long TenantId { get; set; } public long OwnerId { get; set; } }\n", ["Controllers/Orders.cs"] = Controller };
    private const string Context = "using Microsoft.EntityFrameworkCore;\nusing App.Models;\nnamespace App.Data;\npublic class AppDb : DbContext { public DbSet<Order> Orders { get; set; } }\n";
    private const string Controller = """
using App.Data;
using App.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Authorization;
namespace App.Controllers;
[Route("api/[controller]")]
[Route("internal/[controller]")]
[Authorize]
public class OrdersController : ControllerBase {
    private readonly AppDb _db;
    public OrdersController(AppDb db) { _db = db; }
    [HttpGet("{id}")]
    public object Read(long id, long tenant) {
        return _db.Orders.Where(order => order.Id == id).Where(order => order.TenantId == tenant).ToListAsync();
    }
    [HttpPost("{id}")]
    public object Write(Order input) {
        _db.Orders.Add(input);
        return _db.SaveChangesAsync();
    }
}
""";
}
