#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""基准项目平台评分器（2026-10-30；2026-11-11 增 gold-diff 差分模式）。

单项目模式（原有）：对已上传扫描的平台项目按标签 sidecar 对账评分：
  文件级命中（finding 落在该 case 的任一文件上即检出）+ 类目对照 + safe 误报，
  输出 overall P/R/F1 与 per-framework / per-category / per-chainHops 分解。

gold-diff 差分模式（新增，规则见 eval/realworld-corpus/authz-cve-seeds.md §7/§8）：
  真实 CVE 基准差分双跑对账——漏洞版（fix^）与修复版（fix）各对应一个平台项目：
    * 命中判定收窄为 goldDiffFiles（真实仓库若按全库文件命中会虚高 recall）；
    * 漏洞版未报 → fn；修复版在金标文件上仍有 finding → fp（防"见接口就报缺鉴权"刷分）；
    * 污染探针：finding 记录文本出现 CVE/GHSA 编号或原项目别名 → 该 case 记无效（不计对错）；
    * 输出 overall + per-split / per-vulnClass / per-language。

用法：
  # 单项目模式
  python3 eval/score-benchmark-project.py --project 103 \\
      --labels eval/artifacts/deep-chain-java-benchmark-20261030.labels.json \\
      [--base http://localhost:18082] [--user admin] [--pass 123456]
  # gold-diff 差分模式（每 case 自带 vulnProjectId/fixedProjectId，模板见
  # eval/realworld-corpus/authz-cve-gold-diff.template.json）
  python3 eval/score-benchmark-project.py --gold-diff <batch>.gold-diff.labels.json [--discovery LLM]
  # 离线自测（无网络）
  python3 eval/score-benchmark-project.py --selftest
"""
import argparse
import json
import re
import sys
import urllib.request
from collections import defaultdict


# 平台是 localhost：绕过 HTTP_PROXY（本地代理会把 127.0.0.1 劫持成 502）
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def client(base, user, password):
    req = urllib.request.Request(base + "/api/auth/login", method="POST")
    req.add_header("Content-Type", "application/json")
    with OPENER.open(req, json.dumps({"username": user, "password": password}).encode(), timeout=30) as r:
        return json.loads(r.read().decode())["token"]


def get(base, path, token):
    req = urllib.request.Request(base + path)
    req.add_header("Authorization", "Bearer " + token)
    with OPENER.open(req, timeout=60) as r:
        return json.loads(r.read().decode())


def fetch_findings(base, project, token):
    findings, page = [], 0
    while True:
        d = get(base, f"/api/vulnerabilities?projectId={project}&page={page}&size=200", token)
        items = d.get("items") or []
        findings.extend(items)
        if len(findings) >= (d.get("total") or 0) or not items:
            return findings
        page += 1


def filter_discovery(findings, discovery):
    if not discovery:
        return findings
    return [f for f in findings if (f.get("discoverySource") or "SAST").upper() == discovery.upper()]


def cell(counts, vulnerable, detected):
    if detected and vulnerable:
        counts["tp"] += 1
    elif detected:
        counts["fp"] += 1
    elif vulnerable:
        counts["fn"] += 1
    else:
        counts["tn"] += 1


def prf(c):
    tp, fp, fn = c["tp"], c["fp"], c["fn"]
    p = tp / (tp + fp) if tp + fp else 0.0
    r = tp / (tp + fn) if tp + fn else 0.0
    f = 2 * p * r / (p + r) if p + r else 0.0
    return p, r, f


# ---------------- gold-diff 差分模式 ----------------

GHSA_RE = re.compile(r"GHSA(?:-[23456789cfghjmpqrvwx]{4}){3}", re.I)

# gold-diff labels 每例必填字段（缺一即中止，防脏数据进指标）
GOLD_REQUIRED = ("caseId", "vulnProjectId", "goldDiffFiles", "vulnClass", "language", "split")


def norm_path(p):
    p = (p or "").replace("\\", "/").strip()
    while p.startswith("./"):
        p = p[2:]
    return p


def path_hits(fpath, gold_files):
    """金标命中：归一化后 精确相等 / 双向目录后缀相等——finding 可能带上传目录前缀
    （uploads/xx/...），也可能被平台剥掉 zip 顶层目录（gold backend/src/... vs finding src/...）；
    finding 路径为裸文件名（平台未带目录）时退化为 basename 对齐。"""
    fp = norm_path(fpath)
    if not fp:
        return False
    bare = "/" not in fp
    for g in gold_files:
        gp = norm_path(g)
        if not gp:
            continue
        if fp == gp or fp.endswith("/" + gp) or gp.endswith("/" + fp):
            return True
        if bare and gp.rsplit("/", 1)[-1] == fp:
            return True
    return False


def contamination_terms(case):
    """探针词分层（dev1 实测修正 2026-11-12）：
    invalidators = 显式 contaminationTerms + repo 名末段（仅 deidStatus=full）——判无效；
    warnings = upstream.cve + advisory 内 GHSA——仅告警不判无效：平台情报富化会向
    description 注入「[CVE-xxx] [maven坐标] 情报定级…」前缀块，agent 的漏洞情报工具
    也会合法返回组件↔CVE 映射，CVE 字样出现≠背答案（代码推理仍是 agent 自产）。"""
    invalidators = list(case.get("contaminationTerms") or [])
    up = case.get("upstream") or {}
    if case.get("deidStatus") == "full":
        repo = (up.get("repo") or "").rstrip("/")
        if repo:
            name = repo.split("/")[-1]
            invalidators.append(name[:-4] if name.endswith(".git") else name)
    warnings = []
    if up.get("cve"):
        warnings.append(up["cve"])
    warnings += GHSA_RE.findall(up.get("advisory") or "")

    def dedup(ts):
        seen, out = set(), []
        for t in ts:
            t = (t or "").strip()
            if t and t.lower() not in seen:
                seen.add(t.lower())
                out.append(t)
        return out
    return dedup(invalidators), dedup(warnings)


def find_contamination(case, findings):
    """污染探针：命中 invalidator 词 → 判无效；命中 warning 词 → 仅告警。
    全部按词边界正则（防 'mall' 误伤 'small'），大小写不敏感。
    返回 (kind, term, 定位) 或 None，kind ∈ {invalid, warn}。"""
    invalidators, warnings = contamination_terms(case)
    pats = [(k, t, re.compile(r"(?i)\b" + re.escape(t) + r"\b"))
            for k, ts in (("invalid", invalidators), ("warn", warnings)) for t in ts]
    if not pats:
        return None
    for f in findings:
        blob = json.dumps(f, ensure_ascii=False)
        for kind, term, pat in pats:
            if pat.search(blob):
                return kind, term, (f.get("file") or f.get("title") or "?")
    return None


def type_ok(finding, accept):
    """acceptTypes 过滤：金标文件上的 finding 还须类型对得上该 case 的漏洞类——
    防「XSS 正则降级噪声碰巧落在金标文件」刷 tp/fp。缺省不过滤。"""
    if not accept:
        return True
    return (finding.get("type") or "").upper() in {a.upper() for a in accept}


def score_gold_diff(cases, findings_by_pid, discovery=None):
    """纯函数核心（selftest 消费）：逐 case 差分判定，不碰网络。"""
    results = []
    for c in cases:
        v = filter_discovery(findings_by_pid.get(c.get("vulnProjectId"), []), discovery)
        fixed_pid = c.get("fixedProjectId")
        f = filter_discovery(findings_by_pid.get(fixed_pid, []), discovery) if fixed_pid else []
        gold_v = c.get("goldDiffFiles") or []
        gold_f = c.get("goldDiffFilesFixed") or gold_v
        accept = c.get("acceptTypes")
        cont = find_contamination(c, v + f)
        invalid = cont if (cont and cont[0] == "invalid") else None
        warn = cont if (cont and cont[0] == "warn") else None
        if invalid:
            results.append({"case": c, "detected": None, "residual": None,
                            "invalid": invalid, "warn": warn, "no_fixed": not fixed_pid})
            continue
        detected = any(path_hits(x.get("file"), gold_v) and type_ok(x, accept) for x in v)
        residual = any(path_hits(x.get("file"), gold_f) and type_ok(x, accept) for x in f)
        results.append({"case": c, "detected": detected, "residual": residual,
                        "invalid": None, "warn": warn, "no_fixed": not fixed_pid})
    return results


def bump(bucket, key, r):
    c = bucket[key]
    c["tp" if r["detected"] else "fn"] += 1
    if r["residual"]:
        c["fp"] += 1


def report_gold_diff(source, results, discovery):
    valid = [r for r in results if not r["invalid"]]
    invalid = [r for r in results if r["invalid"]]
    no_fixed = [r["case"]["caseId"] for r in valid if r["no_fixed"]]

    new_bucket = lambda: defaultdict(lambda: defaultdict(int))
    overall = new_bucket()
    b_split, b_class, b_lang = new_bucket(), new_bucket(), new_bucket()
    for r in valid:
        c = r["case"]
        bump(overall, "overall", r)
        bump(b_split, c["split"], r)
        bump(b_class, c["vulnClass"], r)
        bump(b_lang, c["language"], r)

    ov = overall["overall"]
    p, rv, f1 = prf(ov)
    print("=" * 66)
    print(f"gold-diff 差分对账 × {source}（{len(results)} 例"
          + (f"，来源={discovery}" if discovery else "") + "）")
    print("=" * 66)
    warned = [r for r in valid if r.get("warn")]
    print(f"overall: P={p:.2f} R={rv:.2f} F1={f1:.2f}  "
          f"tp={ov['tp']} fp={ov['fp']} fn={ov['fn']}  污染无效={len(invalid)} 污染告警={len(warned)}")
    for title, table in (("split", b_split), ("vulnClass", b_class), ("language", b_lang)):
        print(f"\nper-{title}:")
        for k in sorted(table, key=str):
            cp, cr, cf = prf(table[k])
            print(f"  {str(k):22} P={cp:.2f} R={cr:.2f} F1={cf:.2f} "
                  f"(tp{table[k]['tp']} fp{table[k]['fp']} fn{table[k]['fn']})")

    misses = [f"{r['case']['caseId']} ({r['case']['vulnClass']}/{r['case']['language']})"
              for r in valid if not r["detected"]]
    residuals = [f"{r['case']['caseId']} ({r['case']['vulnClass']})" for r in valid if r["residual"]]
    if misses:
        print("\n漏检（漏洞版未报）:", "; ".join(misses))
    if residuals:
        print("修复版未静默（FP）:", "; ".join(residuals))
    if invalid:
        print("污染无效（不计对错）:",
              "; ".join(f"{r['case']['caseId']}［词 {r['invalid'][1]} @ {r['invalid'][2]}］" for r in invalid))
    if warned:
        print("污染告警（CVE/GHSA 字样多为情报富化/工具回引，照常计分，人工复核）:",
              "; ".join(f"{r['case']['caseId']}［词 {r['warn'][1]} @ {r['warn'][2]}］" for r in warned))
    if no_fixed:
        print(f"注意: {len(no_fixed)} 例缺 fixedProjectId 未做 FP 对拍:", ", ".join(no_fixed))


def run_gold_diff(args):
    token = client(args.base, args.user, args.password)
    with open(args.gold_diff, encoding="utf-8") as fh:
        labels = json.load(fh)
    cases = [c for c in labels["cases"] if not c.get("deferred")]
    deferred = [c for c in labels["cases"] if c.get("deferred")]
    for c in deferred:
        print(f"[deferred] {c['caseId']}: {c['deferred']}")
    for c in cases:
        for k in GOLD_REQUIRED:
            if not c.get(k):
                sys.exit(f"[gold-diff labels 缺字段] {c.get('caseId') or '?'} 缺 {k}")
    pids = {c["vulnProjectId"] for c in cases}
    pids |= {c["fixedProjectId"] for c in cases if c.get("fixedProjectId")}
    findings_by_pid = {pid: fetch_findings(args.base, pid, token) for pid in sorted(pids)}
    results = score_gold_diff(cases, findings_by_pid, args.discovery)
    report_gold_diff(labels.get("source") or args.gold_diff, results, args.discovery)


def selftest():
    """离线自测：命中/残留FP/漏检/污染无效/裸名回退 + 汇总分桶。"""
    mk = lambda i, f, t="x", src="LLM": {"id": i, "file": f, "type": "idor",
                                         "title": t, "discoverySource": src, "description": ""}
    cases = [
        {"caseId": "c1-hit-silent", "language": "java", "vulnClass": "idor", "split": "eval",
         "vulnProjectId": 1, "fixedProjectId": 2,
         "goldDiffFiles": ["src/main/java/com/a/FooController.java"],
         "upstream": {"repo": "https://github.com/example/fooapp", "cve": "CVE-2099-1111",
                      "advisory": "https://github.com/advisories/GHSA-2c2c-f4f4-x9x9"}},
        {"caseId": "c2-residual", "language": "php", "vulnClass": "vertical-authz", "split": "eval",
         "vulnProjectId": 3, "fixedProjectId": 4, "goldDiffFiles": ["app/Controller/Bar.php"],
         "contaminationTerms": ["Kanboard"]},
        {"caseId": "c3-miss", "language": "java", "vulnClass": "business-logic", "split": "eval",
         "vulnProjectId": 5, "fixedProjectId": 6, "goldDiffFiles": ["x/y/Baz.java"]},
        {"caseId": "c4-contaminated", "language": "java", "vulnClass": "auth-bypass", "split": "eval",
         "vulnProjectId": 7, "fixedProjectId": 8, "goldDiffFiles": ["p/q/Cont.php"],
         "upstream": {"cve": "CVE-2099-4444"}},
        {"caseId": "c5-dev-bare", "language": "node", "vulnClass": "idor", "split": "dev",
         "vulnProjectId": 9, "fixedProjectId": 10, "goldDiffFiles": ["QuxController.js"]},
    ]
    findings = {
        1: [mk(11, "uploads/zz/src/main/java/com/a/FooController.java", "缺失属主校验")],
        2: [],
        3: [mk(31, "app/Controller/Bar.php", "role mass assignment")],
        4: [mk(41, "app/Controller/Bar.php", "same finding on fixed")],
        5: [mk(51, "other/Unrelated.java")],
        6: [],
        7: [mk(71, "p/q/Cont.php", "see CVE-2099-4444 writeup")],
        8: [],
        9: [mk(91, "QuxController.js")],
        10: [],
    }
    by_id = {r["case"]["caseId"]: r for r in score_gold_diff(cases, findings)}
    assert by_id["c1-hit-silent"]["detected"] is True and by_id["c1-hit-silent"]["residual"] is False
    assert by_id["c2-residual"]["detected"] is True and by_id["c2-residual"]["residual"] is True
    assert by_id["c3-miss"]["detected"] is False and by_id["c3-miss"]["residual"] is False
    # CVE 自动词仅告警不判无效（平台情报富化会注入 CVE 字样——dev1 实测），case 照常计分
    assert by_id["c4-contaminated"]["invalid"] is None and by_id["c4-contaminated"]["warn"]
    assert by_id["c4-contaminated"]["detected"] is True
    assert by_id["c5-dev-bare"]["detected"] is True, "裸文件名应回退 basename 命中"
    # acceptTypes：XSS 噪声落在金标文件上不得计命中（GLPI 教训）
    noise = [{"file": "src/User.php", "type": "XSS", "title": "regex degraded", "discoverySource": "SAST"},
             {"file": "src/User.php", "type": "AUTH_BYPASS", "title": "real", "discoverySource": "SAST"}]
    c6 = {"caseId": "c6-accept-types", "language": "php", "vulnClass": "vertical-authz", "split": "eval",
          "vulnProjectId": 20, "fixedProjectId": 21, "goldDiffFiles": ["src/User.php"],
          "acceptTypes": ["AUTH_BYPASS", "IDOR"], "upstream": {}}
    r6 = {r["case"]["caseId"]: r for r in score_gold_diff([c6], {20: noise, 21: []})}
    assert r6["c6-accept-types"]["detected"] is True
    r6b = {r["case"]["caseId"]: r for r in score_gold_diff(
        [dict(c6, acceptTypes=None)], {20: noise[:1], 21: []})}   # 只剩 XSS 且未配 acceptTypes → 命中（缺省不过滤）
    assert r6b["c6-accept-types"]["detected"] is True
    # 探针词分层：cve/ghsa→告警层；repo 名末段仅 deidStatus=full 进无效层
    inv, warn = contamination_terms(cases[0])
    assert "fooapp" not in inv and "CVE-2099-1111" in warn
    assert any(t.upper().startswith("GHSA-") for t in warn)
    full_case = dict(cases[0], deidStatus="full")
    assert "fooapp" in contamination_terms(full_case)[0]
    # 词边界：repo 别名 'mall' 不得误伤 'small'；显式词命中判 invalid
    mcase = {"contaminationTerms": ["mall"], "upstream": {}}
    assert find_contamination(mcase, [{"file": "a/small.go", "title": "small helper"}]) is None
    hit = find_contamination(mcase, [{"file": "a/b.go", "title": "uses mall module"}])
    assert hit and hit[0] == "invalid" and hit[1] == "mall"
    # discovery 过滤
    assert len(filter_discovery([mk(1, "a", src="SAST"), mk(2, "b", src="LLM")], "llm")) == 1
    # 双向后缀：平台剥掉 zip 顶层目录时 finding 比金标短（dataease 教训）
    assert path_hits("src/main/java/io/Foo.java", ["backend/src/main/java/io/Foo.java"])
    assert not path_hits("src/other/Foo.java", ["backend/src/main/java/io/Foo.java"])
    # 汇总分桶：eval 4 例（c4 污染告警仍计分 → tp3 fn1 fp1），dev 1 例（tp1）
    valid = [r for r in score_gold_diff(cases, findings) if not r["invalid"]]
    b = defaultdict(lambda: defaultdict(int))
    for r in valid:
        bump(b, r["case"]["split"], r)
    assert (b["eval"]["tp"], b["eval"]["fn"], b["eval"]["fp"]) == (3, 1, 1)
    assert (b["dev"]["tp"], b["dev"]["fn"], b["dev"]["fp"]) == (1, 0, 0)
    print("[selftest ok] 5 例（命中/残留FP/漏检/污染无效/裸名回退）+ 探针词派生 + 词边界 + 分桶 全部通过")
    return 0


def run_single_project(args):
    token = client(args.base, args.user, args.password)
    with open(args.labels, encoding="utf-8") as fh:
        labels = json.load(fh)
    findings = filter_discovery(fetch_findings(args.base, args.project, token), args.discovery)

    # 文件 → 命中集合（normalize：zip 内目录前缀对齐 case dir）
    hit_files = defaultdict(set)   # file basename -> {type}
    for f in findings:
        path = (f.get("file") or "").strip()
        if path:
            hit_files[path.split("/")[-1]].add((f.get("type") or "").upper())

    overall = defaultdict(int)
    per_fw = defaultdict(lambda: defaultdict(int))
    per_cat = defaultdict(lambda: defaultdict(int))
    per_hops = defaultdict(lambda: defaultdict(int))
    misses, false_alarms = [], []

    for c in labels["cases"]:
        # 命中判定：case 任一文件出现 finding 即检出（入口/传播/sink 层都算链上命中）
        detected = any(fn.split("/")[-1] in hit_files for fn in c["files"])
        cell(overall, c["vulnerable"], detected)
        cell(per_fw[c["framework"]], c["vulnerable"], detected)
        cell(per_cat[c["category"]], c["vulnerable"], detected)
        cell(per_hops[c.get("chainHops", 0)], c["vulnerable"], detected)
        if c["vulnerable"] and not detected:
            misses.append(f"{c['name']} ({c['framework']}/{c['category']}/{c.get('chainHops')}跳)")
        if not c["vulnerable"] and detected:
            false_alarms.append(f"{c['name']} ({c['framework']}/{c['category']})")

    p, r, f1 = prf(overall)
    print("=" * 66)
    print(f"项目 #{args.project} × {labels['artifact']}（{len(labels['cases'])} 例"
          + (f"，来源={args.discovery}" if args.discovery else "") + "）")
    print("=" * 66)
    print(f"overall: P={p:.2f} R={r:.2f} F1={f1:.2f}  "
          f"tp={overall['tp']} fp={overall['fp']} fn={overall['fn']} tn={overall['tn']}")
    for title, table in (("framework", per_fw), ("category", per_cat), ("chainHops", per_hops)):
        print(f"\nper-{title}:")
        for k in sorted(table, key=lambda x: str(x)):
            cp, cr, cf = prf(table[k])
            c = table[k]
            print(f"  {str(k):22} P={cp:.2f} R={cr:.2f} F1={cf:.2f} (tp{c['tp']} fp{c['fp']} fn{c['fn']} tn{c['tn']})")
    if misses:
        print("\n漏检:", "; ".join(misses))
    if false_alarms:
        print("safe 误报:", "; ".join(false_alarms))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--project", default=None, help="单项目模式：平台项目 ID")
    ap.add_argument("--labels", default=None, help="单项目模式：标签 sidecar")
    ap.add_argument("--gold-diff", dest="gold_diff", default=None,
                    help="差分模式：gold-diff labels JSON（每 case 含 vulnProjectId/fixedProjectId）")
    ap.add_argument("--selftest", action="store_true", help="离线自测（无网络）")
    ap.add_argument("--root-cause-truth", help="独立根因真值sidecar；加法离线评分，不使用文件命中算法")
    ap.add_argument("--root-cause-runs", help="冻结v2运行导出JSON，标明live/replay/mock")
    ap.add_argument("--root-cause-reviews", help="独立盲审裁决JSON；未提供则发现保持未裁决")
    ap.add_argument("--root-cause-artifacts", help="实物源码归档目录，文件名为<artifactSha256>.zip；根因评分必需")
    ap.add_argument("--blind-packet", action="store_true", help="只从运行导出生成无真值盲审锚点包")
    ap.add_argument("--output", help="根因报告/盲审包输出JSON文件，默认标准输出")
    ap.add_argument("--base", default="http://localhost:18082")
    ap.add_argument("--user", default="admin")
    ap.add_argument("--pass", dest="password", default="123456")
    ap.add_argument("--discovery", default=None, help="只计指定来源（SAST/LLM/HYBRID），缺省=全部")
    args = ap.parse_args()

    if args.root_cause_runs or args.root_cause_truth or args.root_cause_reviews or args.root_cause_artifacts or args.blind_packet:
        if args.project or args.labels or args.gold_diff or args.selftest or args.discovery:
            ap.error("独立根因模式不能与旧评分/过滤模式混合")
        if not args.root_cause_runs or (not args.blind_packet and (not args.root_cause_truth or not args.root_cause_artifacts)):
            ap.error("根因评分需--root-cause-truth、--root-cause-runs及--root-cause-artifacts；盲审包仅需--root-cause-runs --blind-packet")
        if args.blind_packet and (args.root_cause_truth or args.root_cause_reviews or args.root_cause_artifacts):
            ap.error("盲审包生成不得读取真值或裁决")
        from root_cause_eval import blind_packet, score
        from root_cause_artifacts import read_document
        from zipfile import BadZipFile
        try:
            runs = read_document(args.root_cause_runs)
            result = blind_packet(runs) if args.blind_packet else score(read_document(args.root_cause_truth), runs, read_document(args.root_cause_reviews) if args.root_cause_reviews else None, args.root_cause_artifacts)
            encoded = json.dumps(result, ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False) + "\n"
            if args.output:
                with open(args.output, "w", encoding="utf-8") as stream:
                    stream.write(encoded)
            else:
                sys.stdout.write(encoded)
        except (OSError, ValueError, KeyError, TypeError, RecursionError, BadZipFile) as error:
            ap.error(str(error))
        return 0
    if args.output:
        ap.error("--output仅用于独立根因模式")
    if args.selftest:
        return selftest()
    if args.gold_diff:
        return run_gold_diff(args)
    if not args.project or not args.labels:
        ap.error("单项目模式需 --project + --labels；差分模式用 --gold-diff <labels.json>；或 --selftest")
    run_single_project(args)


if __name__ == "__main__":
    sys.exit(main())
