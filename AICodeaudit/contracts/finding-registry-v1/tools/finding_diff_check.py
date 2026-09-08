#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""finding-registry-v1 拆分前后 finding 明细 diff 对拍脚本(微服务改造 M3 专项验收工具).

来源:总体设计方案 §6.3 —— finding 与 scan_result 跨 schema 禁 FK 是全方案唯一数据关系破坏点,
拆分前后同一任务的 finding 明细必须 diff 零差异(或白名单归因)。

用法:
    python3 finding_diff_check.py --before before.json --after after.json \
        [--whitelist whitelist.json] [--ignore-fields field1,field2]

输入 JSON:由 export-findings.sql 导出的 finding 行数组(每行一个对象,字段名为列名),
两个文件必须对应同一 project + 同一 task(拆分前单体库 vs 拆分后 finding schema)。

对拍口径:
- 自然键:fingerprint(跨拆分稳定;主键 id 在 RENAME 搬移下也稳定,但不作为对拍键);
- 默认全字段严格比对(None 与缺失等价);
- 差异必须逐条归因:--whitelist 提供 {fingerprint, field, reason} 条目,
  白名单外的任何缺失/新增/改值都使退出码为 1;
- 退出码 0 = 零差异或全部差异已白名单归因;1 = 存在未归因差异。
"""
import argparse
import json
import sys

NATURAL_KEY = "fingerprint"


def load_rows(path):
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data, list):
        raise SystemExit("%s: 期望 finding 行数组(JSON array)" % path)
    rows = {}
    for i, row in enumerate(data):
        key = row.get(NATURAL_KEY)
        if not key:
            raise SystemExit("%s: 第 %d 行缺少自然键 %s" % (path, i, NATURAL_KEY))
        if key in rows:
            raise SystemExit("%s: 自然键 %s=%s 重复" % (path, NATURAL_KEY, key))
        rows[key] = row
    return rows


def load_whitelist(path):
    if not path:
        return {}
    with open(path, "r", encoding="utf-8") as f:
        entries = json.load(f)
    wl = {}
    for e in entries:
        wl[(e[NATURAL_KEY], e["field"])] = e.get("reason", "")
    return wl


def main():
    ap = argparse.ArgumentParser(description="拆分前后 finding 明细 diff 对拍")
    ap.add_argument("--before", required=True, help="拆分前导出 JSON")
    ap.add_argument("--after", required=True, help="拆分后导出 JSON")
    ap.add_argument("--whitelist", help="白名单 JSON:[{fingerprint, field, reason}]")
    ap.add_argument("--ignore-fields", default="",
                    help="逗号分隔的豁免字段(全场生效,仅用于明确可重算字段,慎用)")
    args = ap.parse_args()

    ignore = {s.strip() for s in args.ignore_fields.split(",") if s.strip()}
    before = load_rows(args.before)
    after = load_rows(args.after)
    whitelist = load_whitelist(args.whitelist)

    unaccounted = []   # 未归因差异
    accounted = []     # 白名单归因差异

    def report(fp, field, old, new):
        if field in ignore:
            return
        entry = {"fingerprint": fp, "field": field, "before": old, "after": new}
        reason = whitelist.get((fp, field))
        if reason is not None:
            entry["reason"] = reason
            accounted.append(entry)
        else:
            unaccounted.append(entry)

    for fp in sorted(set(before) | set(after)):
        if fp not in before:
            report(fp, "<row>", None, "新增行")
            continue
        if fp not in after:
            report(fp, "<row>", "存在", None)
            continue
        b, a = before[fp], after[fp]
        for field in sorted(set(b) | set(a)):
            bv, av = b.get(field), a.get(field)
            if bv != av:
                report(fp, field, bv, av)

    # 白名单条目必须被消费,防止过期白名单掩盖未来差异
    consumed = {(e["fingerprint"], e["field"]) for e in accounted}
    stale = sorted(set(whitelist) - consumed)
    for fp, field in stale:
        unaccounted.append({"fingerprint": fp, "field": field,
                            "before": "<whitelist>", "after": "白名单条目未命中任何差异,请移除"})

    print("== finding diff 对拍结果 ==")
    print("before 行数: %d, after 行数: %d" % (len(before), len(after)))
    print("白名单归因差异: %d" % len(accounted))
    for e in accounted:
        print("  [已归因] %s.%s: %r -> %r (%s)" % (e["fingerprint"], e["field"], e["before"], e["after"], e["reason"]))
    print("未归因差异: %d" % len(unaccounted))
    for e in unaccounted:
        print("  [未归因] %s.%s: %r -> %r" % (e["fingerprint"], e["field"], e["before"], e["after"]))

    if unaccounted:
        print("结论: FAIL(存在未归因差异)")
        return 1
    print("结论: PASS(零差异%s)" % (",含 %d 条白名单归因" % len(accounted) if accounted else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
