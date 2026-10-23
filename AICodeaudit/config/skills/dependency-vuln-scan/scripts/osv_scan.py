#!/usr/bin/env python3
"""依赖漏洞扫描（多语言 SCA）—— 清单解析 + OSV.dev 批量查询。

仅依赖 Python 3 标准库，无需安装任何包。支持生态与清单：
  npm       package-lock.json / npm-shrinkwrap.json / yarn.lock(v1/berry)
  PyPI      requirements*.txt / Pipfile.lock / pyproject.toml（仅 Poetry 精确版本）
  Maven     pom.xml（仅直接依赖，传递依赖不可见）
  Go        go.mod
  crates.io Cargo.lock
  RubyGems  Gemfile.lock
  NuGet     packages.lock.json / *.csproj
  Packagist composer.lock

不支持（提示改用本地工具 pnpm audit / gradle / bundle 等）：
  pnpm-lock.yaml、build.gradle(.kts)、Gemfile（无 lock）、mix.lock、
  pubspec.lock、Package.resolved、Podfile.lock、PEP 621 范围依赖

用法：
  python3 osv_scan.py [路径...] [--json] [--csv 路径] [--no-csv] [--timeout 秒]
  Markdown 模式默认把全量明细导出为 CSV（明细表只展示前 10 条）

退出码：0 正常完成；2 未发现清单或无依赖；3 网络或 OSV 服务错误。
"""

from __future__ import annotations

import argparse
import concurrent.futures
import csv
import io
import json
import math
import os
import re
import sys
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path

OSV_QUERYBATCH = "https://api.osv.dev/v1/querybatch"

SKIP_DIRS = {
    "node_modules", ".git", ".hg", ".svn", "vendor", "target", "dist",
    "build", "out", ".venv", "venv", "env", "__pycache__", ".tox",
    ".idea", ".vscode", ".gradle", ".next", ".cache", "coverage",
    "site-packages", "Pods", ".terraform", ". poetry_cache_placeholder",
}
SKIP_DIRS.discard(". poetry_cache_placeholder")

UNSUPPORTED_MANIFESTS = {
    "pnpm-lock.yaml", "build.gradle", "build.gradle.kts", "gradle.lockfile",
    "gemfile", "mix.lock", "pubspec.lock", "package.resolved", "podfile.lock",
}


@dataclass
class Dep:
    ecosystem: str
    name: str
    version: str
    dev: bool = False
    sources: set = field(default_factory=set)


# ---------------------------------------------------------------- 读取工具

def _read_text(path: Path) -> str:
    for enc in ("utf-8", "utf-8-sig", "gbk", "latin-1"):
        try:
            return path.read_text(encoding=enc)
        except UnicodeDecodeError:
            continue
    return path.read_text(encoding="utf-8", errors="replace")


def _norm_pypi(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name.strip()).lower()


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


# ---------------------------------------------------------------- 各生态解析器

def parse_package_lock(path: Path) -> list[Dep]:
    data = json.loads(_read_text(path))
    deps: list[Dep] = []
    dev_names = set()
    pkg_json = path.parent / "package.json"
    if pkg_json.exists():
        try:
            dev_names = set(json.loads(_read_text(pkg_json)).get("devDependencies", {}) or {})
        except Exception:
            pass
    packages = data.get("packages") or {}
    for key, info in packages.items():
        if "node_modules/" not in key:
            continue  # 根项目与 workspace 链接
        name = key.rsplit("node_modules/", 1)[-1]
        version = info.get("version")
        if not name or not version:
            continue
        deps.append(Dep("npm", name, version,
                        dev=info.get("dev") is True or name in dev_names))
    if not packages:  # lockfileVersion 1 没有 packages 段
        for name, info in (data.get("dependencies") or {}).items():
            version = info.get("version")
            if version:
                deps.append(Dep("npm", name, version, dev=name in dev_names))
    return deps


def parse_yarn_lock(path: Path) -> list[Dep]:
    text = _read_text(path)
    deps: list[Dep] = []
    names: list[str] = []
    version: str | None = None

    def flush():
        nonlocal names, version
        if names and version:
            for n in dict.fromkeys(names):
                deps.append(Dep("npm", n, version))
        names, version = [], None

    for raw in text.splitlines():
        line = raw.rstrip()
        if not line.strip():
            continue
        if not raw[0].isspace():
            if line.endswith(":"):
                flush()
                spec = line[:-1]
                for tok in spec.split(","):
                    tok = tok.strip().strip('"').strip("'")
                    if not tok or "@" not in tok[1:]:
                        continue
                    names.append(tok.rsplit("@", 1)[0])
            else:
                flush()
        else:
            m = re.match(r'\s*version\s*[:=]?\s*"?([^"\s]+)"?', line)
            if m:
                version = m.group(1)
    flush()
    return deps


def parse_requirements(path: Path) -> list[Dep]:
    deps: list[Dep] = []
    for raw in _read_text(path).splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith(("-", "git+", "http://", "https://",
                                        "svn+", "hg+", "bzr+")):
            continue
        line = line.split(";", 1)[0].strip()
        m = re.match(r'^([A-Za-z0-9][A-Za-z0-9._\-]*)\s*(?:\[[^\]]*\])?\s*==\s*([^\s,;]+)', line)
        if m:
            deps.append(Dep("PyPI", _norm_pypi(m.group(1)), m.group(2).rstrip("=+")))
    return deps


def parse_pipfile_lock(path: Path) -> list[Dep]:
    data = json.loads(_read_text(path))
    deps: list[Dep] = []
    for section, dev in (("default", False), ("develop", True)):
        for name, info in (data.get(section) or {}).items():
            ver = (info or {}).get("version", "")
            m = re.match(r"^==\s*(.+)$", ver or "")
            if m:
                deps.append(Dep("PyPI", _norm_pypi(name), m.group(1), dev=dev))
    return deps


def parse_pyproject_poetry(path: Path) -> list[Dep]:
    deps: list[Dep] = []
    in_sec = False
    for raw in _read_text(path).splitlines():
        s = raw.strip()
        if s.startswith("[") and s.endswith("]"):
            in_sec = s.replace(" ", "") == "[tool.poetry.dependencies]"
            continue
        if not in_sec:
            continue
        m = re.match(r'^([A-Za-z0-9_.\-]+)\s*=\s*(.+)$', s)
        if not m:
            continue
        name, rhs = m.group(1), m.group(2).strip().rstrip(",")
        if name.lower() == "python":
            continue
        vm = re.match(r'^"([^"]+)"$', rhs) or re.search(r'\bversion\s*=\s*"([^"]+)"', rhs)
        if not vm:
            continue
        ver = vm.group(1).strip()
        # 只接受精确版本，^/~ 等范围无法匹配 OSV
        if re.fullmatch(r"\d+(\.\d+)*([+.\-][0-9A-Za-z.]+)*", ver):
            deps.append(Dep("PyPI", _norm_pypi(name), ver))
    return deps


def parse_pom(path: Path) -> list[Dep]:
    try:
        root = ET.fromstring(_read_text(path))
    except ET.ParseError:
        return []
    props: dict[str, str] = {}
    for el in root.iter():
        if _local(el.tag) == "properties":
            for c in el:
                props[_local(c.tag)] = (c.text or "").strip()

    def resolve(v: str | None) -> str | None:
        for _ in range(6):
            if v is None:
                return None
            m = re.search(r"\$\{([^}]+)\}", v)
            if not m:
                return v
            rep = props.get(m.group(1))
            if rep is None:
                return None  # 来自父 POM/BOM 的属性，本文件解析不到
            v = v.replace(m.group(0), rep)
        return None

    deps: list[Dep] = []
    seen: set[tuple[str, str]] = set()
    for el in root.iter():
        if _local(el.tag) != "dependency":
            continue
        vals = {_local(c.tag): (c.text or "").strip() for c in el}
        gid, aid = vals.get("groupId", ""), vals.get("artifactId", "")
        if not gid or not aid or (gid, aid) in seen:
            continue
        ver = resolve(vals.get("version"))
        if not ver:
            continue
        seen.add((gid, aid))
        deps.append(Dep("Maven", f"{gid}:{aid}", ver,
                        dev=vals.get("scope") in ("test", "provided")))
    return deps


def parse_go_mod(path: Path) -> list[Dep]:
    text = _read_text(path)
    deps: list[Dep] = []
    seen: set[tuple[str, str]] = set()

    def add(name: str, ver: str):
        if name and ver.startswith("v") and (name, ver) not in seen:
            seen.add((name, ver))
            deps.append(Dep("Go", name, ver))

    for m in re.finditer(r"^\s*require\s+([^\s(].*)$", text, re.M):
        for nm, vr in re.findall(r"(\S+)\s+(v\S+)", m.group(1)):
            add(nm, vr)
    for blk in re.finditer(r"^\s*require\s*\(([^)]*)\)", text, re.M | re.S):
        for line in blk.group(1).splitlines():
            m = re.match(r"\s*(\S+)\s+(v\S+)", line)
            if m:
                add(m.group(1), m.group(2))
    return deps


def parse_cargo_lock(path: Path) -> list[Dep]:
    deps: list[Dep] = []
    name = version = None

    def flush():
        nonlocal name, version
        if name and version:
            deps.append(Dep("crates.io", name, version))
        name = version = None

    for raw in _read_text(path).splitlines():
        s = raw.strip()
        if s == "[[package]]":
            flush()
        elif s.startswith("["):
            continue
        elif re.match(r'^name\s*=', s):
            name = s.split("=", 1)[1].strip().strip('"')
        elif re.match(r'^version\s*=', s):
            version = s.split("=", 1)[1].strip().strip('"')
    flush()
    return deps


def parse_gemfile_lock(path: Path) -> list[Dep]:
    deps: list[Dep] = []
    section = None
    in_specs = False
    for raw in _read_text(path).splitlines():
        line = raw.rstrip("\n")
        if line and not line[0].isspace():
            section, in_specs = line.strip(), False
            continue
        if section != "GEM":
            continue
        if line.strip() == "specs:":
            in_specs = True
            continue
        if in_specs:
            if not line.strip():
                in_specs = False
                continue
            m = re.match(r"^ {4}(\S+) \(([^)]+)\)", line)
            if m:
                deps.append(Dep("RubyGems", m.group(1), m.group(2)))
    return deps


def parse_packages_lock(path: Path) -> list[Dep]:
    data = json.loads(_read_text(path))
    deps: list[Dep] = []
    seen: set[tuple[str, str]] = set()
    for group in (data.get("dependencies") or {}).values():
        for name, info in (group or {}).items():
            ver = (info or {}).get("resolved")
            if ver and (name.lower(), ver) not in seen:
                seen.add((name.lower(), ver))
                deps.append(Dep("NuGet", name.lower(), ver))
    return deps


def parse_csproj(path: Path) -> list[Dep]:
    text = _read_text(path)
    deps: list[Dep] = []
    seen: set[tuple[str, str]] = set()
    for tag in re.findall(r"<PackageReference\b[^>]*/?>", text, re.I):
        inc = re.search(r'\bInclude="([^"]+)"', tag, re.I)
        ver = re.search(r'\bVersion="([^"]+)"', tag, re.I)
        if inc and ver and (inc.group(1).lower(), ver.group(1)) not in seen:
            seen.add((inc.group(1).lower(), ver.group(1)))
            deps.append(Dep("NuGet", inc.group(1).lower(), ver.group(1)))
    return deps


def parse_composer_lock(path: Path) -> list[Dep]:
    data = json.loads(_read_text(path))
    deps: list[Dep] = []
    for section, dev in (("packages", False), ("packages-dev", True)):
        for info in data.get(section) or []:
            name, ver = info.get("name"), info.get("version")
            if name and ver:
                deps.append(Dep("Packagist", name, ver.lstrip("v"), dev=dev))
    return deps


EXACT_MANIFESTS = {
    "package-lock.json": parse_package_lock,
    "npm-shrinkwrap.json": parse_package_lock,
    "yarn.lock": parse_yarn_lock,
    "pipfile.lock": parse_pipfile_lock,
    "composer.lock": parse_composer_lock,
    "cargo.lock": parse_cargo_lock,
    "gemfile.lock": parse_gemfile_lock,
    "go.mod": parse_go_mod,
    "packages.lock.json": parse_packages_lock,
    "pom.xml": parse_pom,
    "pyproject.toml": parse_pyproject_poetry,
}


# ---------------------------------------------------------------- 清单发现

def discover(roots: list[Path]):
    found: list[tuple[Path, object, str]] = []
    unsupported: set[Path] = set()
    seen_paths: set[Path] = set()
    has_node_lock: set[Path] = set()  # 目录级：已有 npm 系锁文件

    for root in roots:
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
            for fn in filenames:
                p = Path(dirpath) / fn
                if p in seen_paths:
                    continue
                low = fn.lower()
                if low in ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock"):
                    has_node_lock.add(p.parent)
                if low in EXACT_MANIFESTS:
                    if low == "pom.xml" and "target" in p.parts:
                        continue
                    seen_paths.add(p)
                    found.append((p, EXACT_MANIFESTS[low], low))
                elif low.startswith("requirements") and low.endswith(".txt"):
                    seen_paths.add(p)
                    found.append((p, parse_requirements, low))
                elif low.endswith(".csproj"):
                    seen_paths.add(p)
                    found.append((p, parse_csproj, low))
                elif low in UNSUPPORTED_MANIFESTS:
                    if low == "gemfile" and (p.parent / "Gemfile.lock").exists():
                        continue
                    unsupported.add(p)

    # 只有 package.json 而无锁文件的目录，提示不可精确扫描
    orphan_pkg_json = []
    for root in roots:
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
            if "package.json" in [f.lower() for f in filenames]:
                d = Path(dirpath)
                if d not in has_node_lock and (d / "package.json") not in orphan_pkg_json:
                    if not (d / "package-lock.json").exists():
                        orphan_pkg_json.append(d / "package.json")
    return found, sorted(unsupported), orphan_pkg_json


# ---------------------------------------------------------------- OSV 查询

def _is_conn_error(e: Exception) -> bool:
    # URLError 且非 HTTPError：代理不可达/连接被拒等传输层错误
    return isinstance(e, urllib.error.URLError) and not isinstance(e, urllib.error.HTTPError)


def _open_with_fallback(url: str, timeout: int, holder: list,
                        data: bytes | None = None, retries: int = 3):
    """带失效代理降级的 HTTP 请求。

    urllib 会自动使用 HTTP_PROXY/HTTPS_PROXY；本地代理失效（连接被拒）时
    自动切换直连 opener。每次重试新建 Request：走代理失败的 Request 会被
    set_proxy 原地改写 host，复用会一直连向失效代理。
    """
    last_err: Exception | None = None
    for attempt in range(retries):
        req = urllib.request.Request(
            url, data=data,
            headers={"Content-Type": "application/json", "User-Agent": "zcode-dep-vuln-scan/1.0"})
        try:
            if holder and holder[0] is not None:
                return holder[0].open(req, timeout=timeout)
            return urllib.request.urlopen(req, timeout=timeout)
        except Exception as e:  # noqa: BLE001
            last_err = e
            if (not holder or holder[0] is None) and _is_conn_error(e):
                if not holder:
                    holder.append(None)
                holder[0] = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            time.sleep(1.0 + attempt)
    raise last_err  # type: ignore[misc]


def query_osv(deps: list[Dep], timeout: int) -> list[list[dict]]:
    """按 (ecosystem, name, version) 批量查询，返回与 deps 对齐的漏洞列表。

    querybatch 返回的是裁剪记录（无 severity/affected/summary），因此对命中
    的漏洞 ID 再并发取回完整详情后替换。
    """
    holder: list = []
    trimmed: list[list[dict]] = []
    for start in range(0, len(deps), 1000):
        chunk = deps[start:start + 1000]
        body = {"queries": [
            {"package": {"ecosystem": d.ecosystem, "name": d.name}, "version": d.version}
            for d in chunk
        ]}
        with _open_with_fallback(OSV_QUERYBATCH, timeout, holder,
                                 data=json.dumps(body).encode()) as resp:
            out = json.load(resp)
        for res in out.get("results", []):
            trimmed.append(res.get("vulns") or [])

    ids = {v.get("id") for vulns in trimmed for v in vulns if v.get("id")}
    if not ids:
        return trimmed
    details: dict[str, dict] = {}
    failed: list[str] = []

    def get_one(vid: str):
        # 单条详情失败只降级不中断：重试后仍失败则沿用精简记录
        for attempt in range(3):
            try:
                with _open_with_fallback(f"https://api.osv.dev/v1/vulns/{vid}",
                                         timeout, holder) as r:
                    return vid, json.load(r)
            except Exception:  # noqa: BLE001
                time.sleep(1.0 + attempt)
        return vid, None

    workers = min(8, len(ids))
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        for vid, rec in ex.map(get_one, sorted(ids)):
            if rec is None:
                failed.append(vid)
            else:
                details[vid] = rec
    if failed:
        print(f"⚠️ {len(failed)} 条漏洞详情获取失败（网络抖动），"
              f"这些条目将缺少 CVSS/修复版本：{', '.join(failed[:5])}"
              f"{'...' if len(failed) > 5 else ''}", file=sys.stderr)
    return [[details.get(v.get("id"), v) for v in vulns] for vulns in trimmed]


# ---------------------------------------------------------------- 严重度

_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC = {"L": 0.77, "H": 0.44}
_PR_U = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_C = {"N": 0.85, "L": 0.68, "H": 0.5}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}


def _roundup(x: float) -> float:
    i = int(x * 10)
    return i / 10 if math.isclose(x * 10, i, abs_tol=1e-9) else (i + 1) / 10


def cvss_base_score(vector: str) -> float | None:
    """CVSS 3.x 基础分。解析失败返回 None。"""
    try:
        parts = dict(p.split(":", 1) for p in vector.split("/") if ":" in p)
        scope_changed = parts["S"] == "C"
        pr = (_PR_C if scope_changed else _PR_U)[parts["PR"]]
        iss = 1 - ((1 - _CIA[parts["C"]]) * (1 - _CIA[parts["I"]]) * (1 - _CIA[parts["A"]]))
        if scope_changed:
            impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
        else:
            impact = 6.42 * iss
        if impact <= 0:
            return 0.0
        expl = 8.22 * _AV[parts["AV"]] * _AC[parts["AC"]] * pr * _UI[parts["UI"]]
        score = min(1.08 * (impact + expl), 10) if scope_changed else min(impact + expl, 10)
        return round(_roundup(score), 1)
    except Exception:
        return None


_GHSA_LABEL = {"CRITICAL": "严重", "HIGH": "高危", "MODERATE": "中危",
               "MEDIUM": "中危", "LOW": "低危"}
_LABEL_RANK = {"严重": 9.5, "高危": 8.0, "中危": 5.5, "低危": 3.0}


def _ver_key(v: str):
    v = v.strip().lstrip("v")
    key = []
    for p in re.split(r"[.\-+_]", v):
        m = re.match(r"(\d+)(.*)", p)
        if m:
            key.append((1, int(m.group(1)), m.group(2)))
        else:
            key.append((0, 0, p))
    return key


def _ver_gt(a: str, b: str) -> bool:
    try:
        ka, kb = _ver_key(a), _ver_key(b)
        n = max(len(ka), len(kb))
        ka += [(0, 0, "")] * (n - len(ka))
        kb += [(0, 0, "")] * (n - len(kb))
        return ka > kb
    except Exception:
        return True  # 无法比较时保守认为存在更新修复


def enrich(dep: Dep, vuln: dict) -> dict:
    """从 OSV 漏洞记录提取报告所需字段。"""
    score = None
    for sev in vuln.get("severity") or []:
        if sev.get("type") == "CVSS_V3":
            s = cvss_base_score(sev.get("score", ""))
            if s is not None:
                score = s
                break
    if score is not None:
        label = ("严重" if score >= 9 else "高危" if score >= 7
                 else "中危" if score >= 4 else "低危")
    else:
        gs = str((vuln.get("database_specific") or {}).get("severity") or "").upper()
        label = _GHSA_LABEL.get(gs)

    aliases = vuln.get("aliases") or []
    cves = [a for a in aliases if a.startswith("CVE-")]
    osv_id = vuln.get("id") or ""

    fixed: list[str] = []
    for aff in vuln.get("affected") or []:
        pkg = aff.get("package") or {}
        if (pkg.get("name") or "").lower() != dep.name.lower():
            continue
        if (pkg.get("ecosystem") or "").split(":")[0] != dep.ecosystem.split(":")[0]:
            continue
        for rng in aff.get("ranges") or []:
            for ev in rng.get("events") or []:
                fx = ev.get("fixed")
                if fx and _ver_gt(fx, dep.version) and fx not in fixed:
                    fixed.append(fx)
    fixed.sort(key=_ver_key)

    summary = (vuln.get("summary") or vuln.get("details") or "").strip()
    summary = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", summary))[:80]

    return {
        "ecosystem": dep.ecosystem,
        "name": dep.name,
        "version": dep.version,
        "dev": dep.dev,
        "sources": sorted(dep.sources),
        "id": osv_id,
        "cves": cves,
        "label": label,
        "score": score,
        "fixed": fixed,
        "summary": summary,
        "url": f"https://osv.dev/vulnerability/{osv_id}" if osv_id else "",
    }


def sev_rank(f: dict) -> float:
    if f["score"] is not None:
        return f["score"]
    return _LABEL_RANK.get(f["label"], 0.1)


# ---------------------------------------------------------------- 渲染

_EMOJI = {"严重": "🔴", "高危": "🟠", "中危": "🟡", "低危": "🔵"}
_SEV_ORDER = ["严重", "高危", "中危", "低危", "未标注"]
TABLE_PREVIEW_ROWS = 10  # 聊天报告里明细表只展示前 N 条，全量走 CSV


def _badge(f: dict) -> str:
    """聊天端可渲染的严重度徽章：emoji + 等级 + CVSS 分数，不依赖颜色。"""
    label = f["label"] or "未标注"
    emo = _EMOJI.get(label, "⚪")
    if f["label"] and f["score"] is not None:
        return f"{emo} **{label}** ({f['score']})"
    return f"{emo} **{label}**"


def render_csv(findings) -> str:
    """全量漏洞明细的 CSV（utf-8-sig，Excel 打开中文不乱码）。"""
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["severity", "cvss_score", "ecosystem", "package", "current_version",
                "is_dev_dependency", "fixed_versions", "vulnerability_id", "cve_ids",
                "summary", "reference", "source_manifests"])
    for f in findings:
        w.writerow([f["label"] or "未标注",
                    f["score"] if f["score"] is not None else "",
                    f["ecosystem"], f["name"], f["version"],
                    "yes" if f["dev"] else "no",
                    " / ".join(f["fixed"]), f["id"], "; ".join(f["cves"]),
                    f["summary"], f["url"], "; ".join(f["sources"])])
    return buf.getvalue()


def render_markdown(roots, manifest_meta, unsupported, orphan_pkg_json,
                    deps, findings, csv_path: str | None = None) -> str:
    lines: list[str] = []
    n_dev = sum(1 for d in deps if d.dev)
    affected = {(f["ecosystem"], f["name"], f["version"]) for f in findings}
    counts: dict[str, int] = {}
    for f in findings:
        key = f["label"] or "未标注"
        counts[key] = counts.get(key, 0) + 1
    by_dep: dict[tuple, list[dict]] = {}
    for f in findings:
        by_dep.setdefault((f["ecosystem"], f["name"], f["version"], f["dev"]), []).append(f)

    # 结论前置：标题带漏洞数与分布，紧跟最优先处理动作，元信息压缩其后
    order = sorted(by_dep.items(),
                   key=lambda kv: (-max(sev_rank(f) for f in kv[1]),
                                   not any(f["fixed"] for f in kv[1]), kv[0][3], kv[0][1]))
    n_fixable = sum(1 for fs in by_dep.values() if any(f["fixed"] for f in fs))
    if findings:
        dist = " · ".join(f"{_EMOJI.get(k, '⚪')} {k} {v}"
                          for k, v in sorted(counts.items(),
                                             key=lambda kv: _SEV_ORDER.index(kv[0])))
        lines.append(f"## 🔍 依赖漏洞扫描报告：{len(findings)} 个漏洞（{dist}）")
        lines.append("")
        lines.append(f"**结论**：共 **{len(findings)}** 个漏洞命中 **{len(affected)}** 个依赖，"
                     f"**{n_fixable}** 个有修复版本可直接升级。最优先——")
        for i, ((eco, name, ver, dev), fs) in enumerate(order[:2], 1):
            top = max(fs, key=sev_rank)
            top_fixed = top["fixed"][0] if top["fixed"] else None
            arrow = f" → 升级至 `{top_fixed}`" if top_fixed else "（暂无修复版本，需评估缓解/替换）"
            lines.append(f"{i}. **{name}** ({eco}) `{ver}`{arrow}（{_badge(top)}，共 {len(fs)} 个漏洞）")
    else:
        lines.append("## 🔍 依赖漏洞扫描报告：✅ 未发现已知漏洞")
        lines.append("")
        lines.append("OSV 仅覆盖已公开披露的漏洞，且清单解析不到的传递依赖（如 pom.xml）不在覆盖范围内。")
    lines.append("")
    lines.append(f"**元信息**：范围 `{'、'.join(str(r) for r in roots)}` ｜ 数据源 OSV.dev ｜ "
                 f"依赖 {len(deps)}（生产 {len(deps) - n_dev} / 开发 {n_dev}）")
    manifests_line = "、".join(
        f"`{Path(m['file']).name}`（{m['deps']} 项{'，解析失败' if m['error'] else ''}）"
        for m in manifest_meta)
    lines.append(f"**清单覆盖** {manifests_line}")
    for p in unsupported:
        lines.append(f"> ⚠️ `{p.name}` 本脚本不解析，建议用对应本地审计工具覆盖")
    for p in orphan_pkg_json:
        lines.append(f"> ⚠️ `{p}` 没有锁文件（package-lock.json/yarn.lock），锁定版本不可知，未纳入扫描")
    lines.append("")
    if not findings:
        return "\n".join(lines)
    if counts.get("未标注"):
        lines.append("⚪ 未标注多来自 PyPI 通告缺失 CVSS，**不代表风险低**。")
        lines.append("")

    lines.append("### 漏洞明细")
    lines.append("")
    if csv_path:
        lines.append(f"📥 **下载 CSV**（全部 {len(findings)} 条）：`{csv_path}`"
                     f" —— 表格默认只展示最严重的前 {TABLE_PREVIEW_ROWS} 条")
        lines.append("")
    lines.append("| 严重度 | 依赖 | 当前版本 | 修复版本 | 漏洞编号 | 简介 |")
    lines.append("|---|---|---|---|---|---|")
    for f in findings[:TABLE_PREVIEW_ROWS]:
        dep_cell = f"**{f['name']}** ({f['ecosystem']}){' ·dev' if f['dev'] else ''}"
        fixed = " / ".join(f["fixed"][:3]) if f["fixed"] else "—（暂无修复版本）"
        shown = []
        for i in ([f["cves"][0]] if f["cves"] else []) + ([f["id"]] if f["id"] else []):
            if i not in shown:
                shown.append(i)
        # osv.dev 详情页支持 CVE/GHSA/PYSEC 等任意编号形式直接访问
        id_cell = ", ".join(f"[{i}](https://osv.dev/vulnerability/{i})" for i in shown[:2])
        lines.append(f"| {_badge(f)} | {dep_cell} | {f['version']} | {fixed} | {id_cell} "
                     f"| {f['summary'].replace('|', ' ')} |")
    if len(findings) > TABLE_PREVIEW_ROWS:
        lines.append(f"| … | **其余 {len(findings) - TABLE_PREVIEW_ROWS} 条漏洞已省略**"
                     f"（按严重度截断，完整列表见 CSV 导出） | | | | |")
    lines.append("")

    lines.append("### 建议处理顺序")
    lines.append("")
    no_fix = []
    for i, ((eco, name, ver, dev), fs) in enumerate(order, 1):
        top = max(fs, key=sev_rank)
        top_fixed = top["fixed"][0] if top["fixed"] else None
        tag = f"（{_badge(top)}，共 {len(fs)} 个漏洞{'，dev 依赖' if dev else ''}）"
        if top_fixed:
            lines.append(f"{i}. **{name}** ({eco}) `{ver}` → 升级至 `{top_fixed}`{tag}")
        else:
            no_fix.append((name, eco, ver, fs))
    for name, eco, ver, fs in no_fix:
        ids = ", ".join(f["id"] for f in fs if f["id"])
        lines.append(f"- 无修复版本：**{name}** ({eco}) `{ver}`（{ids}）——"
                     f"上游暂未发布修复，需评估缓解措施或替代组件")
    return "\n".join(lines)


def render_json(roots, manifest_meta, unsupported, orphan_pkg_json,
                deps, findings) -> str:
    return json.dumps({
        "roots": [str(r) for r in roots],
        "manifests": manifest_meta,
        "unsupported_manifests": [str(p) for p in unsupported],
        "package_json_without_lock": [str(p) for p in orphan_pkg_json],
        "dependencies_total": len(deps),
        "findings": findings,
    }, ensure_ascii=False, indent=2)


# ---------------------------------------------------------------- 主流程

def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        description="依赖漏洞扫描（多语言 SCA，基于 OSV.dev）",
        formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("paths", nargs="*", default=["."], help="要扫描的路径（默认当前目录）")
    ap.add_argument("--json", action="store_true", help="输出 JSON 而非 Markdown")
    ap.add_argument("--csv", metavar="PATH",
                    help="CSV 导出路径（默认：当前目录 dep-vuln-report-时间戳.csv）")
    ap.add_argument("--no-csv", action="store_true", help="不导出 CSV（--json 模式本身不导出）")
    ap.add_argument("--timeout", type=int, default=30, help="OSV API 超时秒数")
    args = ap.parse_args(argv)

    roots = [Path(p).expanduser().resolve() for p in args.paths]
    for r in roots:
        if not r.exists():
            print(f"错误：路径不存在 {r}", file=sys.stderr)
            return 1

    manifests, unsupported, orphan_pkg_json = discover(roots)
    if not manifests:
        print("错误：未发现任何受支持的依赖清单（lockfile / requirements / pom.xml / "
              "go.mod / Cargo.lock / Gemfile.lock / composer.lock / csproj 等）",
              file=sys.stderr)
        return 2

    merged: dict[tuple, Dep] = {}
    manifest_meta = []
    for path, parser, kind in sorted(manifests, key=lambda x: str(x[0])):
        try:
            parsed = parser(path)
        except Exception as e:  # noqa: BLE001
            manifest_meta.append({"file": str(path), "kind": kind,
                                  "deps": 0, "error": str(e)})
            continue
        note = ""
        if kind == "pyproject.toml" and not parsed:
            note = "，非 Poetry 精确依赖段，已跳过"
        manifest_meta.append({"file": str(path), "kind": kind,
                             "deps": len(parsed), "error": None, "note": note})
        for d in parsed:
            key = (d.ecosystem, d.name.lower(), d.version)
            if key in merged:
                ex = merged[key]
                ex.dev = ex.dev and d.dev
                ex.sources |= {str(path)}
            else:
                d.sources = {str(path)}
                merged[key] = d

    deps = sorted(merged.values(), key=lambda d: (d.ecosystem, d.name.lower(), d.version))
    if not deps:
        print("错误：清单中未解析到任何钉死版本（版本范围无法精确匹配 OSV）", file=sys.stderr)
        return 2

    try:
        vulns_per_dep = query_osv(deps, args.timeout)
    except RuntimeError as e:
        print(f"错误：{e}", file=sys.stderr)
        print("请检查网络，或改用本地工具（npm audit / pip-audit / govulncheck 等）",
              file=sys.stderr)
        return 3

    findings = []
    seen_ids: dict[tuple, set] = {}
    for dep, vulns in zip(deps, vulns_per_dep):
        key = (dep.ecosystem, dep.name.lower(), dep.version)
        seen = seen_ids.setdefault(key, set())
        for v in vulns:
            f = enrich(dep, v)
            ident = {f["id"], *f["cves"]}
            if ident & seen:
                continue  # 同一漏洞在 GHSA/PYSEC/RUSTSEC 等库的镜像记录
            seen |= ident
            findings.append(f)
    findings.sort(key=lambda f: (-sev_rank(f), f["ecosystem"], f["name"].lower()))

    if args.json:
        print(render_json(roots, manifest_meta, unsupported, orphan_pkg_json,
                          deps, findings))
    else:
        csv_path = None
        if not args.no_csv:
            csv_file = (Path(args.csv).expanduser().resolve() if args.csv
                        else Path.cwd() / f"dep-vuln-report-{time.strftime('%Y%m%d-%H%M%S')}.csv")
            csv_file.write_text(render_csv(findings), encoding="utf-8-sig", errors="replace")
            csv_path = str(csv_file)
        print(render_markdown(roots, manifest_meta, unsupported, orphan_pkg_json,
                              deps, findings, csv_path=csv_path))
    return 0


if __name__ == "__main__":
    sys.exit(main())
