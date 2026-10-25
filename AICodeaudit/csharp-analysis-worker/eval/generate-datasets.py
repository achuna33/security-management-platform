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
