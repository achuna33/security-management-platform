#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""gold-diff 基准语料构建器（配 realworld-corpus/authz-cve-seeds.md §5/§10 SOP）。

输入：批次案例规格（如 eval/realworld-corpus/gold-diff/dev1.cases.json）
流程（每例）：
  1. 解析版本 ref：vuln = fixCommit 的 parent（GitHub API，失败回退 commit 页 HTML），
     fixed = fixedRef/fixedCommit/fixCommit；规格显式给 vulnRef/fixedRef 时优先；
  2. codeload 拉两版 tar.gz（缓存 .cache，不重复下载）；
  3. 裁剪：goldDiffFiles(basename 在树内解析为全路径，多命中全收) + extras glob；
     外科式选择天然满足轻去指纹（不含 README/docs/pom 等指纹文件）；
  4. 产出 <caseId>.{vuln,fixed}.zip（保留仓库相对路径，供评分器目录后缀对齐）
     + 批次正式 labels（projectId 占位 null，上传后回填）。

用法：python3 eval/build-gold-diff-corpus.py --cases eval/realworld-corpus/gold-diff/dev1.cases.json
"""
import argparse
import fnmatch
import io
import json
import re
import sys
import tarfile
import time
import urllib.request
import zipfile
from pathlib import Path

EVAL = Path(__file__).resolve().parent
UA = {"User-Agent": "aica-gold-diff-builder"}
MAX_FILES = 120          # 单版本入包文件上限（防 extras glob 失控）
MAX_MEMBER_BYTES = 2 * 1024 * 1024   # 单文件上限（只收源码/配置，防夹带大二进制）


def http_get(url, binary=False, retries=3, soft=False):
    last = None
    for i in range(retries):
        try:
            req = urllib.request.Request(url, headers=UA)
            with urllib.request.urlopen(req, timeout=120) as r:
                return r.read() if binary else r.read().decode("utf-8", "replace")
        except Exception as e:  # noqa: BLE001 网络重试
            last = e
            time.sleep(2 * (i + 1))
    if soft:
        return None
    raise SystemExit(f"[下载失败] {url}: {last}")


def repo_of(upstream):
    m = re.match(r"https://github\.com/([^/]+)/([^/]+)", upstream["repo"])
    if not m:
        raise SystemExit(f"[repo 非标准 GitHub] {upstream['repo']}")
    return m.group(1), m.group(2)


def sha_of(commit_url):
    m = re.search(r"/commit/([0-9a-f]{7,40})", commit_url)
    if not m:
        raise SystemExit(f"[commit URL 无 sha] {commit_url}")
    return m.group(1)


def expand_sha(owner, repo, sha):
    """短 SHA 展开为 40 位（gh api 可解析短 sha；codeload 需要全 sha）。已是 40 位直接返回。"""
    if len(sha) == 40:
        return sha
    import subprocess
    try:
        out = subprocess.run(["gh", "api", f"repos/{owner}/{repo}/commits/{sha}"],
                             capture_output=True, text=True, timeout=60)
        if out.returncode == 0:
            full = (json.loads(out.stdout).get("sha") or "")
            if len(full) == 40:
                return full
    except Exception:  # noqa: BLE001
        pass
    raise SystemExit(f"[短 SHA 展开失败] {owner}/{repo}@{sha}")


def parent_sha(owner, repo, sha):
    """三层：gh CLI（用户配额）→ 匿名 API → commit 页 HTML（内嵌 JSON，parents 有直排/对象两种形态）。"""
    import subprocess
    try:
        out = subprocess.run(["gh", "api", f"repos/{owner}/{repo}/commits/{sha}"],
                             capture_output=True, text=True, timeout=60)
        if out.returncode == 0:
            parents = (json.loads(out.stdout).get("parents")) or []
            if parents:
                return parents[0]["sha"]
    except Exception:  # noqa: BLE001 gh 缺失/未认证时走下一层
        pass
    txt = http_get(f"https://api.github.com/repos/{owner}/{repo}/commits/{sha}", soft=True)
    if txt:
        try:
            parents = (json.loads(txt).get("parents")) or []
            if parents:
                return parents[0]["sha"]
        except Exception:  # noqa: BLE001
            pass
    html = http_get(f"https://github.com/{owner}/{repo}/commit/{sha}", soft=True)
    if html:
        for pat in (r'"parents":\["([0-9a-f]{40})"\]',
                    r'"parents".{0,400}?"sha":\s*"([0-9a-f]{40})"'):
            m = re.search(pat, html, re.S)
            if m:
                return m.group(1)
    raise SystemExit(f"[parent 解析失败] {owner}/{repo}@{sha}（gh/匿名API/HTML 三层均未命中）")


def fetch_tree(cache: Path, owner, repo, ref):
    """下载并解包 tar.gz 到缓存目录，返回树根 Path。"""
    key = f"{owner}_{repo}_{ref}".replace("/", "_")
    root = cache / key
    if (root / ".done").exists():
        return root
    tar_bytes = http_get(f"https://codeload.github.com/{owner}/{repo}/tar.gz/{ref}", binary=True)
    raw = cache / f"{key}.tar.gz"
    raw.write_bytes(tar_bytes)
    tmp = cache / (key + ".extract")
    if tmp.exists():
        import shutil
        shutil.rmtree(tmp)
    tmp.mkdir(parents=True)
    with tarfile.open(raw, "r:gz") as tf:
        def pred(m):
            return (m.isfile() or m.isdir()) and m.size <= MAX_MEMBER_BYTES
        tf.extractall(tmp, filter="data" if hasattr(tarfile, "data_filter") else None,
                      members=[m for m in tf.getmembers() if pred(m)])
    inner = next(tmp.iterdir())   # tar 顶层 {repo}-{ref}/
    inner.rename(root)
    tmp.rmdir()
    (root / ".done").write_text("ok")
    raw.unlink()
    return root


def fetch_wp_plugin(cache: Path, slug, version):
    """WordPress 官方插件版本 zip（downloads.wordpress.org）——trac/svn 不可直抓，
    版本 zip 即 vuln/fixed 两版差分源。返回解包树根。"""
    key = f"wp_{slug}_{version}"
    root = cache / key
    if (root / ".done").exists():
        return root
    data = http_get(f"https://downloads.wordpress.org/plugin/{slug}.{version}.zip", binary=True)
    tmp = cache / (key + ".extract")
    if tmp.exists():
        import shutil
        shutil.rmtree(tmp)
    tmp.mkdir(parents=True)
    import zipfile as _zf
    with _zf.ZipFile(io.BytesIO(data)) as zf:
        zf.extractall(tmp)
    inner = next(tmp.iterdir())   # zip 顶层 <slug>/
    inner.rename(root)
    tmp.rmdir()
    (root / ".done").write_text("ok")
    return root


def rel_files(root: Path):
    out = []
    for p in root.rglob("*"):
        if p.is_file() and ".done" not in p.name:
            out.append(p.relative_to(root).as_posix())
    return sorted(out)


def gold_match(f, g):
    """gold 含目录即按全路径（精确/后缀）匹配——models.py/route.go 这类高频名必须走全路径防误配；
    裸 basename 仍按文件名匹配。"""
    if "/" in g:
        return f == g or f.endswith("/" + g)
    return f.rsplit("/", 1)[-1] == g


def select_files(case, files):
    """gold 解析（全路径或 basename，全收）+ extras glob。"""
    golds = {g: [] for g in case["goldDiffFiles"]}
    for f in files:
        for g in golds:
            if gold_match(f, g):
                golds[g].append(f)
    picked = sorted({p for v in golds.values() for p in v})
    for pat in case.get("extras") or []:
        matched = [f for f in files if fnmatch.fnmatch(f, pat)]
        picked += sorted(matched)
    picked = sorted(set(picked))
    if len(picked) > MAX_FILES:
        raise SystemExit(f"[文件超限] {case['caseId']} 选中 {len(picked)} > {MAX_FILES}，检查 extras")
    return picked, golds


def strip_fingerprint(text, name):
    """轻去指纹：pom/package.json 的 name/description/url 行整行抹除（其余保留原样）。"""
    if name.endswith("pom.xml"):
        return re.sub(r"<(name|description|url)>.*?</\1>", "", text, flags=re.S)
    if name == "package.json":
        try:
            d = json.loads(text)
            for k in ("name", "description", "homepage", "repository", "author"):
                d.pop(k, None)
            return json.dumps(d, ensure_ascii=False, indent=2)
        except Exception:  # noqa: BLE001 非法 json 原样保留
            return text
    return text


def make_zip(zip_path: Path, root: Path, files):
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
        for f in files:
            p = root / f
            if not p.is_file():
                continue
            try:
                text = p.read_text(encoding="utf-8")
                zf.writestr(f, strip_fingerprint(text, f))
            except UnicodeDecodeError:
                zf.write(p, f)   # 二进制原样（配 go.mod 之外的少量资源）


def build(case, out_dir: Path, cache: Path):
    up = case["upstream"]
    if case.get("wpPlugin"):
        wp = case["wpPlugin"]
        vroot = fetch_wp_plugin(cache, wp["slug"], wp["vulnVersion"])
        froot = fetch_wp_plugin(cache, wp["slug"], wp["fixedVersion"])
        vuln_ref = f"{wp['slug']}.{wp['vulnVersion']}"
        fixed_ref = f"{wp['slug']}.{wp['fixedVersion']}"
    else:
        owner, repo = repo_of(up)
        fix = expand_sha(owner, repo, sha_of(up["fixCommit"]))
        fixed_ref = case.get("fixedRef") or (expand_sha(owner, repo, sha_of(up["fixedCommit"])) if up.get("fixedCommit") else fix)
        vuln_ref = case.get("vulnRef") or parent_sha(owner, repo, fix)
        vroot = fetch_tree(cache, owner, repo, vuln_ref)
        froot = fetch_tree(cache, owner, repo, fixed_ref)
    vfiles, ffiles = rel_files(vroot), rel_files(froot)
    vpick, golds = select_files(case, vfiles)
    fpick, _ = select_files(case, ffiles)

    missing = [g for g, hits in golds.items() if not hits]
    if not any(golds.values()):
        raise SystemExit(f"[金标缺失] {case['caseId']} 漏洞版一个金标文件都没找到: {missing}")
    # 部分缺失 = 修复 commit 新增的文件（如 Nacos AuthHeaderUtil）——漏洞版无此文件属正常，
    # 记入 goldAddedByFix；它们仍参与修复版 FP 对拍（goldDiffFilesFixed）

    vuln_zip = out_dir / f"{case['caseId']}.vuln.zip"
    fixed_zip = out_dir / f"{case['caseId']}.fixed.zip"
    make_zip(vuln_zip, vroot, vpick)
    make_zip(fixed_zip, froot, fpick)

    # 修复版金标文件解析（可能被删/改名——DataEase 删端点类）
    gold_fixed = sorted({f for f in ffiles if any(gold_match(f, g) for g in golds)})
    return {
        "caseId": case["caseId"],
        "language": case["language"],
        "vulnClass": case["vulnClass"],
        "split": case["split"],
        "contaminationTier": case.get("contaminationTier"),
        "deidStatus": "light",
        "vulnProjectId": None,
        "fixedProjectId": None,
        "vulnRef": vuln_ref,
        "fixedRef": fixed_ref,
        "goldDiffFiles": sorted({p for v in golds.values() for p in v}),
        "goldDiffFilesFixed": gold_fixed or None,
        "goldAddedByFix": missing or None,
        "artifactVuln": str(vuln_zip.relative_to(EVAL)),
        "artifactFixed": str(fixed_zip.relative_to(EVAL)),
        "fileCount": {"vuln": len(vpick), "fixed": len(fpick)},
        "reviewStatus": "single-annotated",
        "upstream": up,
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cases", required=True)
    ap.add_argument("--out", default=None, help="labels 输出路径（缺省同目录 <batch>.gold-diff.labels.json）")
    args = ap.parse_args()

    spec = json.loads(Path(args.cases).read_text(encoding="utf-8"))
    batch = spec["batch"]
    spec_dir = Path(args.cases).resolve().parent
    out_dir = EVAL / "artifacts" / "gold-diff" / batch
    out_dir.mkdir(parents=True, exist_ok=True)
    cache = spec_dir / ".cache"
    cache.mkdir(exist_ok=True)

    labels = {"mode": "gold-diff", "batch": batch, "source": spec.get("source"),
              "cases": []}
    for c in spec["cases"]:
        entry = build(c, out_dir, cache)
        labels["cases"].append(entry)
        print(f"[ok] {entry['caseId']}: vuln@{entry['vulnRef'][:10]} {entry['fileCount']['vuln']} 文件 / "
              f"fixed@{entry['fixedRef'][:10]} {entry['fileCount']['fixed']} 文件 / "
              f"gold {len(entry['goldDiffFiles'])} 路径"
              + ("" if entry["goldDiffFilesFixed"] else "［修复版无同名金标文件］"))

    out_path = Path(args.out) if args.out else spec_dir / f"{batch}.gold-diff.labels.json"
    out_path.write_text(json.dumps(labels, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"[done] labels → {out_path}；zip → {out_dir}/")


if __name__ == "__main__":
    sys.exit(main())
