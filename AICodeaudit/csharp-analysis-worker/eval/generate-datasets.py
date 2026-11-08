#!/usr/bin/env python3
# C# 引擎基准语料生成器（TODO-162 多语言专属基准 · P5，docs/多语言引擎基准设计.md §3.5）。
# 用法：cd csharp-analysis-worker/eval && python3 generate-datasets.py
# 规则面对齐 Specs/sources-sinks-sanitizers.yml（csharp-* 8 规则 + 3 净化器）。
import json, os, shutil

SOURCES = [
    ("query",  'var userInput = Request.Query["id"].ToString();'),
    ("form",   'var userInput = Request.Form["id"].ToString();'),
    ("header", 'var userInput = Request.Headers["x-id"].ToString();'),
    ("cookie", 'var userInput = Request.Cookies["c"].ToString();'),
]

USINGS = {
    "sqli": "using System.Data.SqlClient;",
    "xss": "",
    "pathtraver": "using System.IO;",
    "cmdi": "using System.Diagnostics;",
    "ssrf": "using System.Net.Http;",
    "deser": "using System.Runtime.Serialization.Formatters.Binary;",
    "ldap": "using System.DirectoryServices;",
}

CATEGORIES = {
    "sqli": ("csharp-sql-injection", [
        'var cmd = new SqlCommand("SELECT * FROM users WHERE id=\'" + userInput + "\'"); var r = cmd.ExecuteReader();',
        'var cmd2 = new SqlCommand(); cmd2.CommandText = "SELECT * FROM t WHERE k=\'" + userInput + "\'";',
        'var rows = DbSet.FromSqlRaw("SELECT * FROM t WHERE id=" + userInput);',
    ], [
        'var cmd = new SqlCommand("SELECT * FROM users WHERE id=@id"); cmd.Parameters.AddWithValue("@id", userInput);',
    ]),
    "xss": ("csharp-xss", [
        'Response.WriteAsync("<p>" + userInput + "</p>");',
        'ViewBag.Body = Html.Raw(userInput);',
    ], [
        'Response.WriteAsync("<p>" + HttpUtility.HtmlEncode(userInput) + "</p>");',
    ]),
    "pathtraver": ("csharp-path-traversal", [
        'var content = File.ReadAllText("/data/" + userInput);',
        'var stream = File.Open(userInput, FileMode.Open);',
    ], [
        'var content = File.ReadAllText("/data/static/" + Path.GetFileName(userInput));',
    ]),
    "cmdi": ("csharp-command-injection", [
        'Process.Start("sh", "-c \\"echo " + userInput + "\\"");',
        'var psi = new ProcessStartInfo { FileName = userInput }; Process.Start(psi);',
    ], [
        'var psiSafe = new ProcessStartInfo("ls"); psiSafe.ArgumentList.Add(userInput); Process.Start(psiSafe);',
    ]),
    "ssrf": ("csharp-ssrf", [
        'var body = new HttpClient().GetStringAsync(userInput).Result;',
        'var resp = new HttpClient().GetAsync(userInput).Result;',
    ], [
        'var body = new HttpClient().GetStringAsync("https://api.internal.example.com/v1").Result;',
    ]),
    "deser": ("csharp-insecure-deserialization", [
        'var ms = new MemoryStream(Encoding.UTF8.GetBytes(userInput)); var obj = new BinaryFormatter().Deserialize(ms);',
    ], []),
    "ldap": ("csharp-ldap-injection", [
        'var searcher = new DirectorySearcher(); searcher.Filter = "(uid=" + userInput + ")";',
    ], []),
}

def build(cat, sub, decl, snippet, vuln, rule):
    usings = USINGS.get(cat, "")
    header = f"// 生成样本 csharp-generate-datasets@v1｜{cat}/{sub}｜{'vulnerable' if vuln else 'safe'} (期望规则: {rule})\n"
    u = f"{usings}\nusing Microsoft.AspNetCore.Mvc;\n\n" if usings else "using Microsoft.AspNetCore.Mvc;\n\n"
    return (header + u +
            "public class HandlerController : Controller\n{\n"
            "    [HttpGet(\"/t\")]\n"
            "    public IActionResult Handler()\n"
            "    {\n"
            f"        {decl}\n"
            f"        {snippet}\n"
            "        return Ok();\n"
            "    }\n}\n")

out_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "datasets")
shutil.rmtree(out_dir, ignore_errors=True)
os.makedirs(out_dir)
total = 0
for cat, (rule, vulns, safes) in CATEGORIES.items():
    for vi, snippet in enumerate(vulns):
        for si, (sid, decl) in enumerate(SOURCES):
            sample_id = f"{cat}-v{vi+1:02d}-s{si}"
            d = os.path.join(out_dir, sample_id); os.makedirs(d)
            open(os.path.join(d, "code.cs"), "w").write(build(cat, f"vuln{vi+1}/src{si}", decl, snippet, True, rule))
            json.dump({"sampleId": sample_id, "countsTowardMetrics": True, "category": cat,
                       "vulnerable": True, "expectedRule": rule, "expectedFinding": f"{rule}",
                       "generatedBy": "csharp-generate-datasets@v1"},
                      open(os.path.join(d, "label.json"), "w"), ensure_ascii=False, indent=2)
            total += 1
    for s2, snippet in enumerate(safes):
        sample_id = f"{cat}-safe{s2+1:02d}"
        d = os.path.join(out_dir, sample_id); os.makedirs(d)
        open(os.path.join(d, "code.cs"), "w").write(build(cat, f"safe{s2+1}", SOURCES[0][1], snippet, False, rule))
        json.dump({"sampleId": sample_id, "countsTowardMetrics": True, "category": cat,
                   "vulnerable": False, "expectedRule": rule, "generatedBy": "csharp-generate-datasets@v1"},
                  open(os.path.join(d, "label.json"), "w"), ensure_ascii=False, indent=2)
        total += 1
print(f"generated {total} samples -> {out_dir}")

# ---- 暂缓形态靶点（TODO-202，方案 §3.3：语料先行解冻——只落靶点不动引擎）----
# 三形态（WebSocket/GraphQL/gRPC）当前引擎零覆盖：ws.ReceiveAsync 结果/Hub 方法参数/resolver
# 参数/grpc request 字段均无种子机制（编译期种子只有 From* 特性/HttpRequest 形参/Razor 约定），
# 预期全 fn（"有靶点没引擎"如实落档）。未引用类型（Hub/ItemBase/HotChocolate 注解）走 error-type
# 路径（worker 有先例处理）。引擎覆盖归 P4 解冻批，届时翻 countsTowardMetrics=true。
PENDING = [
    ("websocket", "WebSocket 消息源 → sink（暂缓形态靶点：ASP.NET WebSocket / SignalR）", [
        ("aspnet-ws-vuln", True, '''// 生成样本 csharp-generate-datasets@v1|websocket/aspnet-ws-vuln|vulnerable
using System.Data.SqlClient;
using System.Net.WebSockets;
using Microsoft.AspNetCore.Mvc;

public class WsHandlerController : Controller
{
    [HttpGet("/ws")]
    public async System.Threading.Tasks.Task<IActionResult> Handler()
    {
        if (HttpContext.WebSockets.IsWebSocketRequest)
        {
            var ws = await HttpContext.WebSockets.AcceptWebSocketAsync();
            var buffer = new byte[1024];
            var result = await ws.ReceiveAsync(new ArraySegment<byte>(buffer), System.Threading.CancellationToken.None);
            var userInput = System.Text.Encoding.UTF8.GetString(buffer, 0, result.Count);
            var cmd = new SqlCommand("SELECT * FROM users WHERE name='" + userInput + "'");
            cmd.ExecuteReader();
        }
        return Ok();
    }
}
'''),
        ("signalr-hub-vuln", True, '''// 生成样本 csharp-generate-datasets@v1|websocket/signalr-hub-vuln|vulnerable
using System.Data.SqlClient;
using Microsoft.AspNetCore.SignalR;

public class ChatHub : Hub
{
    public async System.Threading.Tasks.Task Send(string message)
    {
        var cmd = new SqlCommand("SELECT * FROM messages WHERE body='" + message + "'");
        cmd.ExecuteReader();
        await Clients.All.SendAsync("done", "ok");
    }
}
'''),
        ("aspnet-ws-safe-param", False, '''// 生成样本 csharp-generate-datasets@v1|websocket/aspnet-ws-safe-param|safe
using System.Data.SqlClient;
using System.Net.WebSockets;
using Microsoft.AspNetCore.Mvc;

public class WsHandlerController : Controller
{
    [HttpGet("/ws")]
    public async System.Threading.Tasks.Task<IActionResult> Handler()
    {
        if (HttpContext.WebSockets.IsWebSocketRequest)
        {
            var ws = await HttpContext.WebSockets.AcceptWebSocketAsync();
            var buffer = new byte[1024];
            var result = await ws.ReceiveAsync(new ArraySegment<byte>(buffer), System.Threading.CancellationToken.None);
            var userInput = System.Text.Encoding.UTF8.GetString(buffer, 0, result.Count);
            var cmd = new SqlCommand("SELECT * FROM users WHERE name=@name");
            cmd.Parameters.AddWithValue("@name", userInput);
            cmd.ExecuteReader();
        }
        return Ok();
    }
}
'''),
        ("signalr-hub-safe-param", False, '''// 生成样本 csharp-generate-datasets@v1|websocket/signalr-hub-safe-param|safe
using System.Data.SqlClient;
using Microsoft.AspNetCore.SignalR;

public class ChatHub : Hub
{
    public async System.Threading.Tasks.Task Send(string message)
    {
        var cmd = new SqlCommand("SELECT * FROM messages WHERE body=@body");
        cmd.Parameters.AddWithValue("@body", message);
        cmd.ExecuteReader();
        await Clients.All.SendAsync("done", "ok");
    }
}
'''),
    ]),
    ("graphql", "GraphQL resolver 参数源 → sink（暂缓形态靶点：HotChocolate）", [
        ("hotchocolate-query-vuln", True, '''// 生成样本 csharp-generate-datasets@v1|graphql/hotchocolate-query-vuln|vulnerable
using System.Data.SqlClient;

public class Query
{
    public string GetUser(string name)
    {
        var cmd = new SqlCommand("SELECT * FROM users WHERE name='" + name + "'");
        cmd.ExecuteReader();
        return "ok";
    }
}
'''),
        ("hotchocolate-mutation-vuln", True, '''// 生成样本 csharp-generate-datasets@v1|graphql/hotchocolate-mutation-vuln|vulnerable
using System.Data.SqlClient;

public class Mutation
{
    public string RenameUser(string name)
    {
        var cmd = new SqlCommand("UPDATE users SET name='" + name + "' WHERE 1=1");
        cmd.ExecuteNonQuery();
        return "ok";
    }
}
'''),
        ("hotchocolate-safe-param", False, '''// 生成样本 csharp-generate-datasets@v1|graphql/hotchocolate-safe-param|safe
using System.Data.SqlClient;

public class Query
{
    public string GetUser(string name)
    {
        var cmd = new SqlCommand("SELECT * FROM users WHERE name=@name");
        cmd.Parameters.AddWithValue("@name", name);
        cmd.ExecuteReader();
        return "ok";
    }
}
'''),
        ("hotchocolate-mutation-safe-param", False, '''// 生成样本 csharp-generate-datasets@v1|graphql/hotchocolate-mutation-safe-param|safe
using System.Data.SqlClient;

public class Mutation
{
    public string RenameUser(string name)
    {
        var cmd = new SqlCommand("UPDATE users SET name=@name WHERE 1=1");
        cmd.Parameters.AddWithValue("@name", name);
        cmd.ExecuteNonQuery();
        return "ok";
    }
}
'''),
    ]),
    ("grpc", "gRPC servicer 请求源 → sink（暂缓形态靶点：grpc ASP.NET Core）", [
        ("grpc-unary-vuln", True, '''// 生成样本 csharp-generate-datasets@v1|grpc/grpc-unary-vuln|vulnerable
using System.Data.SqlClient;
using Grpc.Core;
using Microsoft.AspNetCore.Mvc;

public class ItemService : Item.ItemBase
{
    public override System.Threading.Tasks.Task<ItemReply> GetItem(GetItemRequest request, ServerCallContext context)
    {
        var cmd = new SqlCommand("SELECT * FROM items WHERE id='" + request.ItemId + "'");
        cmd.ExecuteReader();
        return System.Threading.Tasks.Task.FromResult(new ItemReply());
    }
}
'''),
        ("grpc-async-vuln", True, '''// 生成样本 csharp-generate-datasets@v1|grpc/grpc-async-vuln|vulnerable
using System.Data.SqlClient;
using Grpc.Core;
using Microsoft.AspNetCore.Mvc;

public class ItemService : Item.ItemBase
{
    public override async System.Threading.Tasks.Task<ItemReply> Lookup(GetItemRequest request, ServerCallContext context)
    {
        var cmd = new SqlCommand("SELECT * FROM items WHERE id='" + request.ItemId + "'");
        cmd.ExecuteReader();
        return await System.Threading.Tasks.Task.FromResult(new ItemReply());
    }
}
'''),
        ("grpc-safe-param", False, '''// 生成样本 csharp-generate-datasets@v1|grpc/grpc-safe-param|safe
using System.Data.SqlClient;
using Grpc.Core;
using Microsoft.AspNetCore.Mvc;

public class ItemService : Item.ItemBase
{
    public override System.Threading.Tasks.Task<ItemReply> GetItem(GetItemRequest request, ServerCallContext context)
    {
        var cmd = new SqlCommand("SELECT * FROM items WHERE id=@id");
        cmd.Parameters.AddWithValue("@id", request.ItemId);
        cmd.ExecuteReader();
        return System.Threading.Tasks.Task.FromResult(new ItemReply());
    }
}
'''),
        ("grpc-async-safe-param", False, '''// 生成样本 csharp-generate-datasets@v1|grpc/grpc-async-safe-param|safe
using System.Data.SqlClient;
using Grpc.Core;
using Microsoft.AspNetCore.Mvc;

public class ItemService : Item.ItemBase
{
    public override async System.Threading.Tasks.Task<ItemReply> Lookup(GetItemRequest request, ServerCallContext context)
    {
        var cmd = new SqlCommand("SELECT * FROM items WHERE id=@id");
        cmd.Parameters.AddWithValue("@id", request.ItemId);
        cmd.ExecuteReader();
        return await System.Threading.Tasks.Task.FromResult(new ItemReply());
    }
}
'''),
    ]),
]

pending_total = 0
for cat, expect, samples in PENDING:
    for sid, vuln, code in samples:
        sample_id = f"{cat}-{sid}"
        d = os.path.join(out_dir, sample_id); os.makedirs(d)
        open(os.path.join(d, "code.cs"), "w").write(code)
        json.dump({"sampleId": sample_id, "countsTowardMetrics": False, "category": cat,
                   "vulnerable": vuln, "expectedFinding": expect if vuln else "",
                   "generatedBy": "csharp-generate-datasets@v1"},
                  open(os.path.join(d, "label.json"), "w"), ensure_ascii=False, indent=2)
        pending_total += 1
print(f"generated {total} samples -> {out_dir} (pending targets: {pending_total})")
