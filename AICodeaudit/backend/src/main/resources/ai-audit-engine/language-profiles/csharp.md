# C# language profile

Use this profile with the generic core. It does not weaken evidence, coverage,
reachability, checkpoint, or authorization gates.

## Identity

- Language short code: `csharp` (aliases: `cs`, `c#`, `.net`, `dotnet`, `aspnet`)
- Engine: `CSHARP_SAST` (worker-v1, port 18088)
- Signature dialect: `csharp-logical-v1`
- Logical id prefix: `csharp:` (IL: `csharp-il:`, Classic ASP: `asp:`)
- Supplement fence: `csharp` (HitDefect / 补码 Markdown 围栏必须用此标签，禁止默认 `java`)
- Do **not** route F# / VB.NET here only because they share the CLR.

## Detection

1. Inventory `.cs`, `.csproj`, `.sln`, `.aspx` / `.ascx` / `.master`, `.asp`,
   `web.config` / `App.config`, and `bin/*.dll`. Ignore `.cshtml` / `.razor` until
   listed in the scan manifest.
2. Framework signals (worker `ProjectInventory`):
   - `Microsoft.NET.Sdk.Web` / `Microsoft.AspNetCore` → `aspnet-core`
   - `System.Web` / `Microsoft.AspNet.Mvc` → `aspnet-mvc`
   - `.aspx` → `webforms`
   - `.asp` → `classic-asp`
   - source + dll → `HYBRID`; dll only → `BINARY`; else `SOURCE` / `LEGACY_WEB`
3. Entry points: `[HttpGet]/[HttpPost]` / `MapGet`, WebForms `Page_Load`,
   Classic ASP pages, public library APIs that accept `HttpRequest` / `[FromQuery]`.

## Frameworks and sinks

Treat these as first-party sinks unless a sanitizer is on the same value path:

| Class | Typical sinks | Sanitizers |
|---|---|---|
| SQL | `SqlCommand`, `FromSqlRaw`, `ExecuteSqlRaw`, ADODB `Execute` | `SqlParameter`, `Parameters.Add`, `FromSqlInterpolated` |
| XSS | `Response.Write`, `Html.Raw`, `<%= %>` | `HtmlEncode`, `<%: %>` |
| Path | `File.Open`, `Path.Combine` | `Path.GetFileName` / `GetFullPath` |
| Deser | `BinaryFormatter`, `TypeNameHandling.All` | avoid type-name binders |
| Command | `Process.Start` | argument allow-lists |
| SSRF / XXE / LDAP | `HttpClient`/`WebRequest`, `XmlDocument`, `DirectorySearcher` | fixed URI / safe XML settings / escaped filters |

IL (`csharp-il:`) findings may be PROVEN only when CIL value-flow shows
HttpRequest-like sources. Line-level YAML remains CANDIDATE.

## False positives and recovery

- Parameterized SQL (`SqlParameter`) is SANITIZED, not a defect.
- Classic ASP `Execute` concatenation is CANDIDATE, never PROVEN from markup heuristics.
- Encoded ASPX (`<%: %>`, `HtmlEncode`) is not XSS.
- Optional IL decompile (`CSHARP_WORKER_DECOMPILE`) is off by default; do not treat decompiled text as PROVEN.
- Missing PDB → `line=0`; identify methods by `logicalId`, not line maps.

## AI audit

When reviewing C# HitDefects:

1. Fence every code block as `csharp`.
2. Copy `csharp:` / `csharp-il:` / `asp:` signatures from the「签名:」lines; do not invent Java JNI descriptors.
3. Ask for supplement methods using those logical ids (`CsharpMethodHintResolver`).
4. Recheck CANDIDATE traces; only PROVEN IOperation/IL-strong flows are proof.
