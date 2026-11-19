#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""基准→上传制品打包器（TODO-190 战役工具化）。

把权限绕过/越权/逻辑测试基准打包成可直接经平台「上传制品→全量扫描」消费的
zip（零泄漏纪律：制品内不得残留判定线索），供浏览器/API 建项扫描与双轨验收复现。

产物（输出到 eval/artifacts/）：
  authz-java-benchmark-<date>.zip   eval/authz-logic-llm 中的 Java 源码条目
  authz-java-benchmark-<date>.labels.json   ← 标签 sidecar（在 zip 外，防答案泄漏）
  authz-go-benchmark-<date>.zip     8 例（stat 基准 Go 用例，确定性中性重命名）
  authz-go-benchmark-<date>.labels.json

用法：python3 eval/package-benchmark-artifacts.py [--out eval/artifacts]
"""
import argparse
import datetime
import hashlib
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

PACKAGING_VERSION = "source-artifact/2"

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

{lang} 源码项目（{n} 个源码单元）。

结构：
{layout}

各源码目录独立保留原有实现；请根据实际源码和依赖关系分析。
"""


def assert_no_leak(text: str, where: str):
    for pat in LEAK_PATTERNS:
        if re.search(pat, text):
            raise SystemExit(f"[泄漏检查失败] {where} 命中模式 {pat!r}——制品不得携带判定线索")


def write_source_archive(zip_path: Path, entries):
    members = {}
    for name, content in entries:
        if name in members:
            raise SystemExit(f"[重复源码成员] {name}")
        assert_no_leak(name, f"制品成员 {name}")
        if re.search(r"(?:^|[/_.-])(?:strict|fixed|labels?|expected)(?:[/_.-]|$)", name, re.I):
            raise SystemExit(f"[判定线索成员] {name}")
        assert_no_leak(content, f"成员内容 {name}")
        members[name] = content
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as archive:
        for name in sorted(members):
            member = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            member.compress_type = zipfile.ZIP_DEFLATED
            member.create_system = 3
            member.external_attr = 0o100644 << 16
            archive.writestr(member, members[name].encode("utf-8"))
    return hashlib.sha256(zip_path.read_bytes()).hexdigest()


def build_java(zip_path: Path, labels_path: Path):
    src = EVAL / "authz-logic-llm/cases"
    labels_doc = json.loads((EVAL / "authz-logic-llm/labels.json").read_text(encoding="utf-8"))
    items = labels_doc if isinstance(labels_doc, list) else labels_doc.get("labels", labels_doc)

    entries = []
    sidecar = {"artifact": zip_path.name, "packagingVersion": PACKAGING_VERSION,
               "source": "eval/authz-logic-llm (token-screened corpus)",
               "excludedCases": [], "cases": []}
    for it in items:
        rel = it.get("caseFile") or it.get("entryFile")
        if not rel or Path(rel).suffix.lower() != ".java":
            sidecar["excludedCases"].append({"sampleId": it.get("sampleId"), "file": rel,
                                             "reason": "OUTSIDE_JAVA_ARTIFACT_SCOPE"})
            continue
        p = src / rel
        if not p.is_file():
            raise SystemExit(f"[缺文件] {p}")
        content = p.read_text(encoding="utf-8")
        assert_no_leak(p.name, f"文件名 {rel}")
        assert_no_leak(content, f"内容 {rel}")
        entries.append((Path(rel).name, content))
        sidecar["cases"].append({
            "sampleId": it.get("sampleId"),
            "name": it.get("sampleId"),
            "file": Path(rel).name,
            "files": [Path(rel).name],
            "framework": it.get("framework"),
            "group": it.get("project"),
            "category": it.get("category"),
            "vulnerable": bool(it.get("vulnerable")),
            "expectedFinding": it.get("expectedFinding"),
            "beyondSastRules": bool(it.get("beyondSastRules")),
        })
    layout = "  *.java（入口控制器/资源/Servlet，平铺）"
    members = entries + [("README.md", README_TMPL.format(
        title="Java source project", n=len(entries), lang="Java", layout=layout))]
    sidecar["artifactSha256"] = write_source_archive(zip_path, members)
    labels_path.write_text(json.dumps(sidecar, ensure_ascii=False, indent=1), encoding="utf-8")
    return len(entries)


def build_go(zip_path: Path, labels_path: Path):
    manifest = json.loads(STAT_MANIFEST.read_text(encoding="utf-8"))
    cases = manifest if isinstance(manifest, list) else manifest.get("cases", [])
    go_cases = [c for c in cases if (c.get("file") or "").endswith(".go")]

    sidecar = {"artifact": zip_path.name, "packagingVersion": PACKAGING_VERSION,
               "source": "benchmark/authz-logic-stat go cases (source-hash names)",
               "renameMap": {}, "cases": []}
    entries = []
    for c in go_cases:
        base = Path(c["file"]).name
        content = (STAT_CASES / base).read_text(encoding="utf-8")
        token = hashlib.sha256(content.encode("utf-8")).hexdigest()[:20]
        target = f"samples/{token}/unit_{token}.go"
        sidecar["renameMap"][base] = target
        assert_no_leak(target, f"重命名后文件名 {target}")
        assert_no_leak(content, f"内容 {base}")
        entries.append((target, content))
        sidecar["cases"].append({
            "sampleId": c.get("name"),
            "name": c.get("name"),
            "original": base,
            "file": target,
            "files": [target],
            "framework": c.get("framework"),
            "group": c.get("group"),
            "category": c.get("category"),
            "vulnerable": bool(c.get("realVulnerability")),
        })
    layout = "  samples/<source-hash>/unit_<source-hash>.go\n  go.mod / README.md"
    members = entries + [("go.mod", GO_MOD), ("README.md", README_TMPL.format(
        title="Go source project", n=len(entries), lang="Go", layout=layout))]
    sidecar["artifactSha256"] = write_source_archive(zip_path, members)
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
    ap.add_argument("--suite", choices=("all", "authz", "deep-chain"), default="all")
    args = ap.parse_args()
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    stamp = datetime.date.today().strftime("%Y%m%d")

    if args.suite in ("all", "authz"):
        java_zip = out / f"authz-java-benchmark-{stamp}.zip"
        go_zip = out / f"authz-go-benchmark-{stamp}.zip"
        n_java = build_java(java_zip, out / f"authz-java-benchmark-{stamp}.labels.json")
        n_go = build_go(go_zip, out / f"authz-go-benchmark-{stamp}.labels.json")
        print(f"[ok] {java_zip}  ({n_java} 例)")
        print(f"[ok] {go_zip}  ({n_go} 例)")
    if args.suite in ("all", "deep-chain"):
        for line in build_deep_chain(out, stamp):
            print(f"[ok] {line}")
    print(f"[ok] 标签 sidecar 已生成于 {out}（zip 外，上传时只传 zip）")


if __name__ == "__main__":
    sys.exit(main())
