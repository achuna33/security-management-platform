#!/usr/bin/env python3
"""对分脚本（TODO-231 / W8）：读取 run_e2e.py 的导出，按 labels v2.1 评分。仅用标准库。

    python3 e2e/score.py --runs '/tmp/e2e-remediation-*.json' \
        --labels labels.json [--json /tmp/e2e-score.json]

评分口径 v2.1（见 README）：
- 识别（根因级）：锚在样本上的文本命中该样本的 rootCauseMarkerPatterns（任一正则，OR）。文本取两处——
  默认视图里锚在样本入口方法（anchor=control 时另加控制面锚文件）上的发现行描述；所跟踪批次的巡检结果
  原文（判定为 confirmed / review 的行）。后者使「论证正确但被守门降级、行未落库」计为已识别。
- 可见且正确：识别行出现在默认视图（缺陷审计页）且 AI 结论为「存在漏洞！」。
- 巡检结论：所跟踪批次里样本入口的判定（confirmed / review / rejected / skipped / failed）。
- safe 误报：safe 样本入口上出现结论为「存在漏洞！」的入口层发现行（含全局根因的扇出行）；标注了
  knownLabelExternalDefect 的端点，命中该缺陷的行不计 FP。
- 覆盖与成本取巡检作业摘要（coverage / tokenUsed）；多次采样时报告逐样本结论的一致率。
"""
import argparse
import glob
import io
import json
import os
import re
import sys

VULNERABLE_CONCLUSION = '存在漏洞！'
GROUP_TYPES = {
    'authz-bypass': {'AUTH_BYPASS', 'JWT_AUTH_BYPASS'},
    'idor': {'IDOR'},
    'logic': {'BUSINESS_LOGIC'},
}
IDENT = re.compile(r'[A-Za-z_][A-Za-z0-9_]*')
# 巡检结果行里可作为「识别」证据的判定：论证成立但待复核的算识别；自行否决的不算
IDENTIFYING_VERDICTS = ('confirmed', 'review')


def base_name(row):
    raw = (row.get('file') or row.get('className') or '').replace('\\', '/')
    tail = raw.rsplit('/', 1)[-1]
    tail = tail.rsplit('.', 1)[0] if tail.endswith('.java') else tail.rsplit('.', 1)[-1]
    return tail


def method_of(row):
    """行上的方法名归一：文件级入口的行带「类#方法」前缀（如 FileController#avatar），取最后一段。"""
    raw = (row.get('methodName') or '').strip()
    return raw.rsplit('#', 1)[-1]


def entry_rows(view, entry_file, methods):
    """锚在样本入口（文件 + 方法）上的发现行。"""
    controller = entry_file.rsplit('/', 1)[-1].replace('.java', '')
    return [row for row in view if base_name(row) == controller and method_of(row) in methods]


def anchored_rows(view, label):
    """默认视图里锚在样本上的行：入口方法上的行；anchor=control 的样本另加控制面锚文件上的任何行。"""
    rows = list(entry_rows(view, label['entryFile'], label.get('entryMethods') or []))
    anchor = (label.get('controlAnchor') or '').replace('.java', '')
    if anchor:
        rows += [row for row in view if base_name(row) == anchor]
    return rows


def anchored_results(results, label):
    """巡检结果里锚在样本上的行（逻辑标识尾段形如 Controller.java#method#line）。"""
    controller = label['entryFile'].rsplit('/', 1)[-1]
    methods = set(label.get('entryMethods') or [])
    anchor = label.get('controlAnchor')
    out = []
    for row in results:
        tail = (row.get('logicalId') or '').replace('\\', '/').rsplit('/', 1)[-1]
        parts = tail.split('#')
        on_entry = tail.startswith(controller + '#') and len(parts) >= 2 and parts[1] in methods
        on_control = bool(anchor) and tail.startswith(anchor.replace('.java', '') + '#')
        if on_entry or on_control:
            out.append(row)
    return out


def root_cause_hit(text, label):
    """命中任一条概念正则即算论述到了该样本的根因（OR）。"""
    return any(re.search(pattern, text or '') for pattern in label.get('rootCauseMarkerPatterns') or [])


def patrol_verdict(results, label):
    """样本入口在所跟踪批次的判定；同一入口多行时确认优先，其次复核。"""
    verdicts = [row.get('verdict') for row in anchored_results(results, label)]
    for preferred in ('confirmed', 'review', 'rejected', 'skipped', 'failed'):
        if preferred in verdicts:
            return preferred
    return None


def score_run(run, labels):
    view = run.get('defaultView', {}).get('defects', [])
    results = run.get('patrolResults', [])
    out = {}
    for label in labels:
        sid = label['sampleId']
        methods = label.get('entryMethods') or []
        if label['vulnerable']:
            rows = anchored_rows(view, label)
            # 巡检结果原文也算识别证据：论证正确但被守门降级 / 行未落库的，能力在而交付丢了
            argued = [row for row in anchored_results(results, label)
                      if row.get('verdict') in IDENTIFYING_VERDICTS
                      and root_cause_hit((row.get('riskEvidence') or '') + '\n' + (row.get('detail') or ''), label)]
            identified = [row for row in rows if root_cause_hit(row.get('ruleName'), label)]
            visible = [row for row in identified if row.get('aiAuditConclusion') == VULNERABLE_CONCLUSION]
            expected = GROUP_TYPES.get(label['group'], set())
            types = {(row.get('ruleType') or '').upper() for row in identified}
            types |= {(row.get('category') or '').upper() for row in argued}
            hit = bool(identified or argued)
            out[sid] = {
                'identified': hit, 'visibleCorrect': bool(visible),
                'viaPatrolTextOnly': bool(argued) and not identified,
                'typeMatch': any(t in expected for t in types) if hit else None,
                'types': sorted(t for t in types if t), 'patrolVerdict': patrol_verdict(results, label),
                'rowIds': [row.get('id') for row in identified],
            }
        else:
            flagged = [r for r in entry_rows(view, label['entryFile'], methods)
                       if r.get('aiAuditConclusion') == VULNERABLE_CONCLUSION]
            known = label.get('knownLabelExternalDefect')
            whitelist = [t for t in IDENT.findall(known or '') if re.search(r'[a-z][A-Z0-9]', t)]
            false_positives = [r for r in flagged
                               if not (whitelist and all(re.search(re.escape(w), r.get('ruleName') or '') for w in whitelist))]
            out[sid] = {'falsePositive': bool(false_positives), 'flagged': len(flagged),
                        'whitelisted': len(flagged) - len(false_positives),
                        'rowIds': [r.get('id') for r in false_positives]}
    return out


def job_summary(run):
    job = (run.get('patrolJob') or {})
    summary = {}
    try:
        summary = json.loads(job.get('resultSummary') or '{}')
    except ValueError:
        summary = {}
    coverage = summary.get('coverage') or {}
    excluded = coverage.get('excluded') or []
    return {
        'jobId': job.get('jobId'), 'status': job.get('status'),
        'inventoryTotal': coverage.get('inventoryTotal'), 'selected': coverage.get('selected'),
        'reused': coverage.get('reused'),
        'excludedTotal': sum(int(g.get('count') or 0) for g in excluded),
        'excluded': {g.get('reason'): g.get('count') for g in excluded},
        'confirmed': summary.get('confirmed'), 'review': summary.get('review'),
        'rejected': summary.get('rejected'), 'failed': summary.get('failed'),
        'deferred': summary.get('deferred') or 0, 'state': summary.get('state'),
        'tokenUsed': job.get('tokenUsed'),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--runs', required=True, help="run_e2e.py 输出的 glob（如 '/tmp/e2e-*.json'）")
    parser.add_argument('--labels', required=True)
    parser.add_argument('--json', help='逐样本明细输出（可选）')
    args = parser.parse_args()

    labels = json.load(io.open(args.labels, encoding='utf-8'))
    paths = sorted(glob.glob(args.runs))
    if not paths:
        raise SystemExit('没有匹配的运行结果: %s' % args.runs)
    runs = [(p, score_run(json.load(io.open(p, encoding='utf-8')), labels)) for p in paths]
    vulnerable = [l for l in labels if l['vulnerable']]
    safe = [l for l in labels if not l['vulnerable']]

    report = {'runs': [], 'labels': {}}
    print('| 运行 | 识别/50 | 可见且正确/50 | safe 误报/15 | 清单 | 已审 | 未纳入 | 确认 | 复核 | safe | 失败/缓审 | token |')
    print('|---|---|---|---|---|---|---|---|---|---|---|---|')
    for path, scored in runs:
        run = json.load(io.open(path, encoding='utf-8'))
        summary = job_summary(run)
        identified = sum(1 for l in vulnerable if scored[l['sampleId']]['identified'])
        visible = sum(1 for l in vulnerable if scored[l['sampleId']]['visibleCorrect'])
        fps = sum(1 for l in safe if scored[l['sampleId']]['falsePositive'])
        report['runs'].append(dict(file=os.path.basename(path), identified=identified, visibleCorrect=visible,
                                   safeFalsePositives=fps, summary=summary))
        print('| %s | %d | %d | %d | %s | %s | %s | %s | %s | %s | %s/%s | %s |' % (
            os.path.basename(path), identified, visible, fps, summary['inventoryTotal'], summary['selected'],
            summary['excludedTotal'], summary['confirmed'], summary['review'], summary['rejected'],
            summary['failed'], summary['deferred'], summary['tokenUsed']))

    print('\n## 逐样本（%d 次采样）' % len(runs))
    print('| 编号 | 组 | 子类 | 复杂度 | 识别 | 可见且正确 | 巡检结论 | 类型 | 一致 |')
    print('|---|---|---|---|---|---|---|---|---|')
    counters = {'authz-bypass': 0, 'idor': 0, 'logic': 0}
    prefix = {'authz-bypass': 'A', 'idor': 'I', 'logic': 'L'}
    stable = 0
    for label in vulnerable:
        group = label['group']
        counters[group] += 1
        code = prefix[group] + str(counters[group])
        per_run = [scored[label['sampleId']] for _, scored in runs]
        flags = [bool(r['identified']) for r in per_run]
        consistent = len(set(flags)) == 1
        stable += consistent
        report['labels'][code] = {
            'sampleId': label['sampleId'], 'subtype': label['subtype'], 'group': group,
            'complexity': label['complexity'], 'identifiedRuns': sum(flags),
            'visibleCorrectRuns': sum(1 for r in per_run if r['visibleCorrect']), 'consistent': consistent,
            'patrolVerdicts': [r['patrolVerdict'] for r in per_run],
        }
        print('| %s | %s | %s | %s | %s | %s | %s | %s | %s |' % (
            code, group, label['subtype'], label['complexity'],
            '/'.join('✓' if f else '·' for f in flags),
            '/'.join('✓' if r['visibleCorrect'] else '·' for r in per_run),
            '/'.join(str(r['patrolVerdict'] or '—') for r in per_run),
            ','.join(sorted({t for r in per_run for t in r['types']})) or '—',
            '一致' if consistent else '不一致'))
    print('\n## safe（15）')
    for label in safe:
        per_run = [scored[label['sampleId']] for _, scored in runs]
        report['labels'][label['sampleId']] = {'safe': True, 'falsePositiveRuns': sum(1 for r in per_run if r['falsePositive'])}
        print('- %s（%s）：FP %d/%d' % (label['subtype'], ','.join(label.get('entryMethods') or []),
                                     sum(1 for r in per_run if r['falsePositive']), len(runs)))
    print('\n采样一致率（识别与否）：%d/%d' % (stable, len(vulnerable)))
    report['consistency'] = {'stable': stable, 'total': len(vulnerable)}
    if args.json:
        with io.open(args.json, 'w', encoding='utf-8') as handle:
            json.dump(report, handle, ensure_ascii=False, indent=1)
        print('detail → %s' % args.json)


if __name__ == '__main__':
    sys.exit(main())
