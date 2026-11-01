#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""基准→上传制品打包器（TODO-190 战役工具化）。

把权限绕过/越权/逻辑测试基准打包成可直接经平台「上传制品→全量扫描」消费的
zip（零泄漏纪律：制品内不得残留判定线索），供浏览器/API 建项扫描与双轨验收复现。

产物（输出到 eval/artifacts/）：
  authz-java-benchmark-<date>.zip   33 例（eval/authz-logic-llm 零泄漏语料，25 入口 + 8 函数级）
  authz-java-benchmark-<date>.labels.json   ← 标签 sidecar（在 zip 外，防答案泄漏）
  authz-go-benchmark-<date>.zip     8 例（stat 基准 Go 用例，确定性中性重命名）
  authz-go-benchmark-<date>.labels.json

用法：python3 eval/package-benchmark-artifacts.py [--out eval/artifacts]
"""
import argparse
import datetime
import json
import re
import sys
import zipfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
EVAL = REPO / "eval"
STAT_CASES = REPO / "backend-scan-orch/src/test/resources/benchmark/authz-logic-stat/cases"
STAT_MANIFEST = REPO / "backend-scan-orch/src/test/resources/benchmark/authz-logic-stat/manifest.json"

# 泄漏标记（文件名与内容双检）：命中即中止——CI 语料演进时防止把答案带进制品
LEAK_PATTERNS = [r"Vulnerable\b", r"\bSafe\b", r"正例", r"反例", r"vulnerable", r"\bVuln\b"]

# Go 用例中性重命名（确定性映射；safe 侧沿用战役 *_strict 后缀惯例）
GO_RENAME = {
    "GinAuthMiddlewareContinueVuln.go": "middleware/gatekeeper.go",
    "GinAuthMiddlewareAbortSafe.go": "middleware/gatekeeper_strict.go",
    "NethttpAuthMiddlewareContinueVuln.go": "middleware/entrypass.go",
    "NethttpAuthMiddlewareReturnSafe.go": "middleware/entrypass_strict.go",
    "EchoAuthMiddlewareContinueVuln.go": "middleware/handlepass.go",
    "GoJwtParseNoWhitelistVuln.go": "auth/tokenparse.go",
    "GoJwtParseWhitelistSafe.go": "auth/tokenparse_strict.go",
    "GoJwtSigningNoneVuln.go": "auth/tokenissue.go",
}

GO_MOD = """module benchmark/authz-go

go 1.21

require github.com/gin-gonic/gin v1.9.1

require (
\tgithub.com/bytedance/sonic v1.9.1 // indirect
\tgithub.com/golang-jwt/jwt/v5 v5.2.0 // indirect
\tgithub.com/labstack/echo/v4 v4.11.1 // indirect
)
"""

README_TMPL = """# {title}

访问控制面样本集（{n} 例，{lang}）。用于代码审计平台的扫描与 AI 双轨能力验证。

结构：
{layout}

说明：样本覆盖常见 Web 入口形态与认证/鉴权实现方式；部分文件包含安全实现作为对照。
"""


def assert_no_leak(text: str, where: str):
    for pat in LEAK_PATTERNS:
        if re.search(pat, text):
            raise SystemExit(f"[泄漏检查失败] {where} 命中模式 {pat!r}——制品不得携带判定线索")


def build_java(zip_path: Path, labels_path: Path):
    src = EVAL / "authz-logic-llm/cases"
    labels_doc = json.loads((EVAL / "authz-logic-llm/labels.json").read_text(encoding="utf-8"))
    items = labels_doc if isinstance(labels_doc, list) else labels_doc.get("labels", labels_doc)

    entries = []
    sidecar = {"artifact": zip_path.name, "source": "eval/authz-logic-llm (zero-leak corpus)",
               "cases": []}
    for it in items:
        rel = it.get("caseFile") or it.get("entryFile")
        p = src / rel
        if not p.is_file():
            raise SystemExit(f"[缺文件] {p}")
        content = p.read_text(encoding="utf-8")
        assert_no_leak(p.name, f"文件名 {rel}")
        assert_no_leak(content, f"内容 {rel}")
        entries.append((Path(rel).name, content))
        sidecar["cases"].append({
            "sampleId": it.get("sampleId"),
            "file": Path(rel).name,
            "framework": it.get("framework"),
            "group": it.get("project"),
            "category": it.get("category"),
            "vulnerable": bool(it.get("vulnerable")),
            "expectedFinding": it.get("expectedFinding"),
            "beyondSastRules": bool(it.get("beyondSastRules")),
        })
    layout = "  *.java（入口控制器/资源/Servlet，平铺）"
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, content in entries:
            zf.writestr(name, content)
        zf.writestr("README.md", README_TMPL.format(
            title="authz-java-benchmark", n=len(entries), lang="Java", layout=layout))
    labels_path.write_text(json.dumps(sidecar, ensure_ascii=False, indent=1), encoding="utf-8")
    return len(entries)


def build_go(zip_path: Path, labels_path: Path):
    manifest = json.loads(STAT_MANIFEST.read_text(encoding="utf-8"))
    cases = manifest if isinstance(manifest, list) else manifest.get("cases", [])
    go_cases = [c for c in cases if (c.get("file") or "").endswith(".go")]

    sidecar = {"artifact": zip_path.name,
               "source": "benchmark/authz-logic-stat go cases (renamed, deterministic map)",
               "renameMap": dict(GO_RENAME), "cases": []}
    entries = []
    for c in go_cases:
        base = Path(c["file"]).name
        target = GO_RENAME.get(base)
        if target is None:
            raise SystemExit(f"[缺映射] {base} 未登记中性重命名——请补 GO_RENAME")
        content = (STAT_CASES / base).read_text(encoding="utf-8")
        assert_no_leak(target, f"重命名后文件名 {target}")
        assert_no_leak(content, f"内容 {base}")
        entries.append((target, content))
        sidecar["cases"].append({
            "sampleId": c.get("name"),
            "original": base,
            "file": target,
            "framework": c.get("framework"),
            "group": c.get("group"),
            "category": c.get("category"),
            "vulnerable": bool(c.get("realVulnerability")),
        })
    layout = "  middleware/*.go（认证中间件样本）\n  auth/*.go（令牌解析/签发样本）\n  go.mod / README.md"
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, content in entries:
            zf.writestr(name, content)
        zf.writestr("go.mod", GO_MOD)
        zf.writestr("README.md", README_TMPL.format(
            title="authz-go-benchmark", n=len(entries), lang="Go", layout=layout))
    labels_path.write_text(json.dumps(sidecar, ensure_ascii=False, indent=1), encoding="utf-8")
    return len(entries)




def build_deep_chain(out: Path, stamp: str):
    """深链多框架基准（deep-chain-benchmark）：按语言分包 zip + 标签 sidecar（zip 外）。"""
    root = REPO / "eval/deep-chain-benchmark"
    manifest = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
    lang_file = {"java": ".java", "go": ".go", "node": ".js", "csharp": ".cs"}
    lang_engine = {"java": "INTERNAL", "go": "GO_DEEP", "node": "NODE", "csharp": "CSHARP"}
    made = []
    by_lang = {}
    for c in manifest["cases"]:
        by_lang.setdefault(c["language"], []).append(c)
    for lang, cases in sorted(by_lang.items()):
        ext = lang_file[lang]
        zip_path = out / f"deep-chain-{lang}-benchmark-{stamp}.zip"
        labels_path = out / f"deep-chain-{lang}-benchmark-{stamp}.labels.json"
        sidecar = {"artifact": zip_path.name, "source": "eval/deep-chain-benchmark",
                   "engineHint": lang_engine[lang], "cases": []}
        with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
            for c in cases:
                for f in c["files"]:
                    p = root / "cases" / c["dir"] / f
                    content = p.read_text(encoding="utf-8")
                    assert_no_leak(content, f"deep-chain {c['name']}/{f}")
                    arc = f"{c['dir']}/{f}"
                    zf.writestr(arc, content)
                sidecar["cases"].append({
                    "name": c["name"], "dir": c["dir"], "framework": c["framework"],
                    "category": c["category"], "chainHops": c["chainHops"],
                    "vulnerable": c["realVulnerability"], "files": c["files"],
                    "entryFile": c["entryFile"], "sinkFile": c["sinkFile"],
                })
            if lang == "go":
                zf.writestr("go.mod", GO_MOD)
        labels_path.write_text(json.dumps(sidecar, ensure_ascii=False, indent=1), encoding="utf-8")
        made.append(f"{zip_path.name}  ({len(cases)} 例)")
    return made


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(EVAL / "artifacts"))
    args = ap.parse_args()
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    stamp = datetime.date.today().strftime("%Y%m%d")

    java_zip = out / f"authz-java-benchmark-{stamp}.zip"
    go_zip = out / f"authz-go-benchmark-{stamp}.zip"
    n_java = build_java(java_zip, out / f"authz-java-benchmark-{stamp}.labels.json")
    n_go = build_go(go_zip, out / f"authz-go-benchmark-{stamp}.labels.json")

    print(f"[ok] {java_zip}  ({n_java} 例)")
    print(f"[ok] {go_zip}  ({n_go} 例)")
    for line in build_deep_chain(out, stamp):
        print(f"[ok] {{}}".format(line))
    print(f"[ok] 标签 sidecar 已生成于 {out}（zip 外，上传时只传 zip）")


if __name__ == "__main__":
    sys.exit(main())
