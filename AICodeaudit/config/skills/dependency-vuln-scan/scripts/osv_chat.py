#!/usr/bin/env python3
"""对话钩子版依赖漏洞扫描（hook: chat）。

stdin 契约（平台 ChatSkillPromptEnricher 注入）：
  {"scene":"audit_chat","projectId":..,"language":"..","message":"..",
   "context":{"dependencies":{"components":[...],...}},   # 平台数据域（可选）
   "projectSourcePath":"/abs/path/to/artifact","projectSourceKind":"zip|dir"}

行为：
  - zip 解压到临时目录（zip-slip 防护）后扫描；dir 直接扫描；
  - 复用 osv_scan 的清单发现/OSV 批查/富化逻辑，确定性结果作为 hints 注入对话回复；
  - stdout 输出平台脚本契约 {"status":"success","hints":[...],"data":{...}}；
    data.export 为消息级完整产物声明（filename + sections[{title,header,rows}]，四节：
    扫描概况/漏洞明细/无修复版本/依赖清单），平台渲染成完整 CSV 报告供消息级下载；
  - 无源码路径/无清单/网络失败 → {"status":"failed","message":...}（失败开放）。
"""
import json
import sys
import tempfile
import zipfile
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import osv_scan  # noqa: E402  同目录复用清单发现与 OSV 查询逻辑

MAX_HINTS = 30

FINDING_HEADER = [
    "严重度", "CVSS", "CVSS向量", "CWE", "漏洞编号", "漏洞标题", "详细描述",
    "依赖", "生态", "当前版本", "影响引入版本", "修复版本", "范围",
    "来源清单", "发布时间", "更新时间", "OSV链接", "参考链接",
]

DEP_HEADER = ["生态", "包名", "当前版本", "版本来源", "范围", "来源清单", "已知漏洞数"]


def _dep_origin(d) -> str:
    return "BOM 解析" if getattr(d, "origin", "declared") == "bom" else "声明"


def inventory_from_context(ctx: dict):
    """平台 dependencies 数据域（含父 POM/BOM 解析，Nexus 优先/官方仓库回退）→ 权威依赖库存。

    返回 {deps: {(eco,name,ver): Dep}, declared, bom, unresolved: [(eco, name)], source, manifests}；
    平台未注入（无制品/无清单）时返回 None，脚本退回自身解析。
    """
    dep_ctx = ((ctx.get("context") or {}).get("dependencies") or {})
    comps = dep_ctx.get("components")
    if not isinstance(comps, list) or not comps:
        return None
    deps: dict[tuple, osv_scan.Dep] = {}
    unresolved: list[tuple[str, str]] = []
    declared = bom = 0
    for c in comps:
        eco = str(c.get("ecosystem") or "").split(":")[0].strip()
        name = str(c.get("packageName") or "").strip()
        if not eco or not name:
            continue
        ver = c.get("version")
        src = str(c.get("sourcePath") or "")
        src_name = src.rsplit("/", 1)[-1] if src else "平台清单"
        if ver:
            d = osv_scan.Dep(eco, name, str(ver),
                             dev=str(c.get("scope") or "") in ("test", "provided"),
                             sources={src_name})
            d.origin = "bom" if c.get("resolutionSource") == "bom" else "declared"
            if d.origin == "bom":
                bom += 1
            else:
                declared += 1
            deps[(eco, name.lower(), str(ver))] = d
        else:
            unresolved.append((eco, name))
    if not deps and not unresolved:
        return None
    return {"deps": deps, "declared": declared, "bom": bom, "unresolved": unresolved,
            "source": str(dep_ctx.get("source") or "manifest-parse"),
            "manifests": dep_ctx.get("manifests") or []}


def _safe_extract(zip_path: Path, target: Path) -> None:
    target = target.resolve()
    with zipfile.ZipFile(zip_path) as zf:
        for name in zf.namelist():
            dest = (target / name).resolve()
            if not str(dest).startswith(str(target) + "/") and dest != target:
                raise ValueError(f"zip 条目越界: {name}")
        zf.extractall(target)


def scan_root(root: Path, timeout: int = 30) -> dict:
    manifests, unsupported, orphan = osv_scan.discover([root])
    if not manifests:
        raise RuntimeError(
            "源码中未发现受支持的依赖清单（lockfile/requirements/pom.xml/go.mod/Cargo.lock 等）")

    merged: dict[tuple, osv_scan.Dep] = {}
    manifest_meta = []
    for path, parser, kind in sorted(manifests, key=lambda x: str(x[0])):
        try:
            parsed = parser(path)
        except Exception as e:  # noqa: BLE001
            manifest_meta.append({"file": path.name, "kind": kind, "deps": 0, "error": str(e)})
            continue
        manifest_meta.append({"file": path.name, "kind": kind, "deps": len(parsed)})
        for d in parsed:
            key = (d.ecosystem, d.name.lower(), d.version)
            if key in merged:
                merged[key].dev = merged[key].dev and d.dev
            else:
                d.sources = {path.name}
                merged[key] = d

    deps = sorted(merged.values(), key=lambda d: (d.ecosystem, d.name.lower(), d.version))
    if not deps:
        raise RuntimeError("清单中未解析到钉死版本（版本范围无法精确匹配 OSV）")

    findings = collect_findings(deps, timeout)
    return {"manifests": manifest_meta, "deps": deps, "findings": findings,
            "unsupported": [p.name for p in unsupported]}


def collect_findings(deps, timeout: int = 30) -> list:
    """对依赖列表批量查 OSV 并富化去重（供初始扫描与 BOM 合并补查复用）。"""
    vulns_per_dep = osv_scan.query_osv(deps, timeout)
    findings = []
    seen_ids: dict[tuple, set] = {}
    for dep, vulns in zip(deps, vulns_per_dep):
        key = (dep.ecosystem, dep.name.lower(), dep.version)
        seen = seen_ids.setdefault(key, set())
        for v in vulns:
            f = osv_scan.enrich(dep, v)
            ident = {f["id"], *f["cves"]}
            if ident & seen:
                continue
            seen |= ident
            findings.append(f)
    findings.sort(key=lambda f: (-osv_scan.sev_rank(f), f["ecosystem"], f["name"].lower()))
    return findings


def _finding_row(f: dict) -> list:
    ids = "; ".join(f.get("all_ids") or ([f["id"]] + (f.get("cves") or [])))
    return [
        f.get("label") or "未标注",
        f.get("score") if f.get("score") is not None else "",
        f.get("vector") or "",
        f.get("cwe") or "",
        ids,
        f.get("summary") or "",
        f.get("detail") or f.get("summary") or "",
        f["name"], f["ecosystem"], f["version"],
        f.get("introduced") or "",
        " / ".join(f.get("fixed") or []) or "无修复版本",
        "dev" if f.get("dev") else "prod",
        "; ".join(sorted(f.get("sources") or [])),
        f.get("published") or "",
        f.get("modified") or "",
        f.get("url") or "",
        "; ".join(f.get("refs") or []),
    ]


SEVERITY_TO_PLATFORM = {"严重": "CRITICAL", "高危": "HIGH", "中危": "MEDIUM", "低危": "LOW"}


def build_ingest(result: dict, findings: list) -> dict:
    """data.ingest 组件扫描快照（平台通用回传契约）：全量组件 + 全量漏洞明细，落库组件风险页。

    severity 用平台域值（CRITICAL/HIGH/MEDIUM/LOW）；组件字段与平台 ResolvedDependency 对齐。
    """
    components = [
        {"ecosystem": d.ecosystem, "packageName": d.name, "version": d.version,
         "scope": "test" if d.dev else "compile",
         "direct": True, "versionResolved": bool(d.version),
         "resolutionSource": getattr(d, "origin", "declared"),
         "sourcePath": "; ".join(sorted(d.sources or [])) or None}
        for d in result["deps"]
    ]
    fs = []
    for f in findings:
        fs.append({
            "ecosystem": f["ecosystem"], "packageName": f["name"], "version": f["version"],
            "vulnId": f.get("id") or "CHAT-UNKNOWN",
            "cveIds": f.get("cves") or [],
            "severity": SEVERITY_TO_PLATFORM.get(f.get("label") or "", "LOW"),
            "summary": (f.get("summary") or "") or None,
            "published": f.get("published") or None,
            "detailsUrl": f.get("url") or None,
            "cvssScore": f.get("score"),
            "affectedVersions": ([f["introduced"] + ".." + f["fixed"][-1]]
                                 if f.get("introduced") and f.get("fixed") else []),
        })
    return {"components": components, "findings": fs}


def build_export(result: dict, findings: list, sev_count: dict, ctx: dict,
                 coverage: dict | None = None) -> dict:
    """data.export 消息级完整产物声明（平台通用 CSV 成文契约：filename + sections[{title,header,rows}]）。"""
    now = datetime.now()
    overview = [
        ["报告说明", "AI 审计对话生成的依赖漏洞扫描（SCA）完整报告"],
        ["项目ID", str(ctx.get("projectId") or "—")],
        ["扫描方式", "osv-chat-hook（源码清单 + OSV.dev）"],
        ["数据来源", "https://api.osv.dev（OSV 漏洞库批量查询）"],
        ["扫描时间", now.strftime("%Y-%m-%d %H:%M:%S")],
        ["依赖总数（参与匹配）", str(len(result["deps"]))],
        ["漏洞总数", str(len(findings))],
    ]
    if coverage:
        overview.append([
            "数据口径",
            ("" if coverage.get("sca_snapshot") else "未使用组件扫描快照（建议发起一次正式扫描获得完整传递依赖与可达性覆盖）；")
            + f"版本声明 {coverage.get('declared', 0)} / BOM 解析 {coverage.get('bom', 0)}"
            + "（父 POM/BOM，Nexus 私服优先、失败回退 Maven Central）"
            + f" / 未声明 {coverage.get('unresolved_count', 0)}（无法精确匹配，不代表安全）",
        ])
        if coverage.get("unresolved"):
            overview.append(["未声明组件", "; ".join(coverage["unresolved"])])
    for label, count in sorted(sev_count.items(),
                               key=lambda kv: -osv_scan.sev_rank({"score": None, "label": kv[0]})):
        overview.append([f"{label}漏洞", str(count)])
    for m in result["manifests"]:
        err = f"（解析失败：{m['error']}）" if m.get("error") else f"（{m['deps']} 依赖）"
        overview.append(["清单文件", f"{m['file']} [{m['kind']}]{err}"])
    for name in result.get("unsupported") or []:
        overview.append(["不支持解析的清单", name])
    overview.append(["口径说明", "版本声明=清单内钉死版本；BOM 解析=父 POM/BOM dependencyManagement 补全（含 Nexus 私服/官方仓库拉取）；"
                                "未声明=版本不可知、无法精确匹配；传递依赖未展开，可用 mvn dependency:tree / OSV-Scanner 补全"])

    # 依赖清单带已知漏洞数（按 生态+包名 汇总）
    vuln_by_dep: dict[tuple, int] = {}
    for f in findings:
        key = (f["ecosystem"].split(":")[0], f["name"].lower())
        vuln_by_dep[key] = vuln_by_dep.get(key, 0) + 1

    dep_rows = [[d.ecosystem, d.name, d.version, _dep_origin(d),
                 "dev" if d.dev else "prod",
                 "; ".join(sorted(d.sources or [])),
                 str(vuln_by_dep.get((d.ecosystem.split(":")[0], d.name.lower()), 0))]
                for d in result["deps"]]
    if coverage and coverage.get("unresolved_items"):
        for eco, name in coverage["unresolved_items"]:
            dep_rows.append([eco, name, "未声明", "未声明", "", "", ""])

    sections = [
        {"title": "扫描概况", "header": ["指标", "值"], "rows": overview},
        {"title": "漏洞明细", "header": FINDING_HEADER,
         "rows": [_finding_row(f) for f in findings]},
    ]
    no_fix = [f for f in findings if not (f.get("fixed") or [])]
    if no_fix:
        sections.append({"title": "无修复版本漏洞（无法通过升级解决，需评估缓解或替换）",
                         "header": FINDING_HEADER, "rows": [_finding_row(f) for f in no_fix]})
    sections.append({"title": "依赖清单", "header": DEP_HEADER, "rows": dep_rows})
    return {"filename": f"dependency-vuln-scan-{now.strftime('%Y%m%d-%H%M')}.csv",
            "sections": sections}


def main() -> None:
    try:
        ctx = json.load(sys.stdin)
    except Exception as e:  # noqa: BLE001
        print(json.dumps({"status": "failed", "message": f"stdin JSON 解析失败: {e}"}))
        return

    src = ctx.get("projectSourcePath")
    kind = ctx.get("projectSourceKind")
    if not src:
        print(json.dumps({"status": "failed",
                          "message": "上下文缺少 projectSourcePath（项目未上传源码或制品未物化）"}))
        return
    root = Path(src)
    if not root.exists():
        print(json.dumps({"status": "failed", "message": f"源码路径不存在: {src}"}))
        return

    try:
        if kind == "zip":
            with tempfile.TemporaryDirectory(prefix="osv-chat-") as tmp:
                _safe_extract(root, Path(tmp))
                result = scan_root(Path(tmp))
        else:
            result = scan_root(root)
    except RuntimeError as e:
        print(json.dumps({"status": "failed", "message": str(e)}))
        return
    except Exception as e:  # noqa: BLE001  网络/解压等失败统一失败开放
        print(json.dumps({"status": "failed", "message": f"扫描失败: {e}"}))
        return

    # 平台依赖库存（含父 POM/BOM 解析，Nexus 私服优先/官方仓库回退）为权威口径：
    # 平台条目优先，脚本自身解析（钉死版本）补充平台未覆盖的生态
    inv = inventory_from_context(ctx)
    coverage = None
    if inv is not None:
        merged = dict(inv["deps"])
        extra = 0
        for d in result["deps"]:
            key = (d.ecosystem.split(":")[0], d.name.lower(), d.version)
            if key not in merged:
                merged[key] = d
                extra += 1
        original_keys = {(d.ecosystem.split(":")[0], d.name.lower(), d.version)
                         for d in result["deps"]}
        result["deps"] = sorted(merged.values(),
                                key=lambda d: (d.ecosystem, d.name.lower(), d.version))
        # BOM 解析等平台条目是扫描后才合并进来的——对新增依赖补跑 OSV 匹配，否则只进清单不查漏洞
        new_deps = [d for key, d in merged.items() if key not in original_keys]
        if new_deps:
            result["findings"] = sorted(result["findings"] + collect_findings(new_deps),
                                        key=lambda f: (-osv_scan.sev_rank(f), f["ecosystem"], f["name"].lower()))
        coverage = {
            "inventory_source": "platform-context",
            "sca_snapshot": inv["source"] == "sca-scan",
            "declared": inv["declared"] + extra,
            "bom": inv["bom"],
            "unresolved_count": len(inv["unresolved"]),
            "unresolved": [f"{eco}:{name}" for eco, name in inv["unresolved"]],
            "unresolved_items": inv["unresolved"],
        }
    else:
        coverage = {"inventory_source": "script-only", "sca_snapshot": False,
                    "declared": len(result["deps"]), "bom": 0,
                    "unresolved_count": 0, "unresolved": [], "unresolved_items": []}

    # 合并/补查之后再取引用——此前在合并前取值导致 BOM 补查结果不进 hints/data/export
    findings = result["findings"]

    hints = []
    for f in findings[:MAX_HINTS]:
        fix = " / ".join(f["fixed"][:2]) if f["fixed"] else "无修复版本"
        ident = ", ".join(f["cves"][:2]) or f["id"]
        label = f.get("label") or ("评分 " + str(f.get("score")) if f.get("score") is not None else "未标注")
        hints.append(f"[{label}] {f['name']}@{f['ecosystem']} "
                     f"{f['version']} → 修复 {fix}（{ident}）{f.get('summary', '')}".strip())
    if len(findings) > MAX_HINTS:
        hints.append(f"…另有 {len(findings) - MAX_HINTS} 条漏洞未列出（见 data.findings_head）")
    # 数据口径置顶：无快照建议 / BOM 解析通道 / 未声明清单（未声明 ≠ 安全）
    if inv is not None:
        parts = [f"版本声明 {coverage['declared']}"]
        if inv["bom"]:
            parts.append(f"BOM 解析 {inv['bom']}（父 POM/BOM，Nexus 私服优先、失败回退 Maven Central）")
        if inv["unresolved"]:
            parts.append(f"未声明 {len(inv['unresolved'])}：{'、'.join(coverage['unresolved'])}（无法精确匹配，不代表安全）")
        if not coverage["sca_snapshot"]:
            parts.append("未使用组件扫描快照——建议发起一次正式扫描获得完整传递依赖与可达性覆盖")
        hints.insert(0, "[数据口径] " + "；".join(parts))

    sev_count: dict[str, int] = {}
    for f in findings:
        label = f.get("label") or "未标注"
        sev_count[label] = sev_count.get(label, 0) + 1

    data = {
        "scan_method": "osv-chat-hook（源码清单 + OSV.dev）",
        "dependencies_total": len(result["deps"]),
        "findings_total": len(findings),
        "findings_by_severity": sev_count,
        "manifests": result["manifests"],
        "data_coverage": coverage,
        "findings_head": [
            {"id": f["id"], "ecosystem": f["ecosystem"], "name": f["name"],
             "version": f["version"], "fixed": f.get("fixed") or [],
             "cves": f.get("cves", []), "label": f.get("label") or "",
             "score": f.get("score"), "summary": f.get("summary") or "",
             "dev": bool(f.get("dev")), "url": f.get("url") or ""}
            for f in findings[:MAX_HINTS]
        ],
        "export": build_export(result, findings, sev_count, ctx, coverage),
        "ingest": build_ingest(result, findings),
    }
    print(json.dumps({"status": "success", "hints": hints, "data": data},
                     ensure_ascii=False))


if __name__ == "__main__":
    main()
