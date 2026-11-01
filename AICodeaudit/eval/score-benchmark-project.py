#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""基准项目平台评分器（2026-10-30）。

对已上传扫描的平台项目按标签 sidecar 对账评分：
  文件级命中（finding 落在该 case 的任一文件上即检出）+ 类目对照 + safe 误报，
  输出 overall P/R/F1 与 per-framework / per-category / per-chainHops 分解。

用法：
  python3 eval/score-benchmark-project.py --project 103 \\
      --labels eval/artifacts/deep-chain-java-benchmark-20261030.labels.json \\
      [--base http://localhost:18082] [--user admin] [--pass 123456]
"""
import argparse
import json
import urllib.request
from collections import defaultdict


def client(base, user, password):
    req = urllib.request.Request(base + "/api/auth/login", method="POST")
    req.add_header("Content-Type", "application/json")
    with urllib.request.urlopen(req, json.dumps({"username": user, "password": password}).encode()) as r:
        return json.loads(r.read().decode())["token"]


def get(base, path, token):
    req = urllib.request.Request(base + path)
    req.add_header("Authorization", "Bearer " + token)
    with urllib.request.urlopen(req) as r:
        return json.loads(r.read().decode())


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


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--project", required=True)
    ap.add_argument("--labels", required=True)
    ap.add_argument("--base", default="http://localhost:18082")
    ap.add_argument("--user", default="admin")
    ap.add_argument("--pass", dest="password", default="123456")
    ap.add_argument("--discovery", default=None, help="只计指定来源（SAST/LLM/HYBRID），缺省=全部")
    args = ap.parse_args()

    token = client(args.base, args.user, args.password)
    labels = json.load(open(args.labels, encoding="utf-8"))

    # 拉全量漏洞行（分页）
    findings = []
    page = 0
    while True:
        d = get(args.base, f"/api/vulnerabilities?projectId={args.project}&page={page}&size=200", token)
        items = d.get("items") or []
        findings.extend(items)
        if len(findings) >= (d.get("total") or 0) or not items:
            break
        page += 1
    if args.discovery:
        findings = [f for f in findings if (f.get("discoverySource") or "SAST").upper() == args.discovery.upper()]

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


if __name__ == "__main__":
    main()
