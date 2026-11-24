#!/usr/bin/env python3
"""labels v2 → v2.1（TODO-231 / W8）：逐样本补入口控制器方法名、锚点与根因标识符。

v2 的 groundTruth.localization 多为服务层方法，而平台巡检行锚在 Controller 入口——
按 README 严格「函数级定位」口径只得 14/50。v2.1 增补（向后兼容，v2 字段原样保留）：

- entryMethods：入口控制器方法名（一个样本可有多个等价入口）
- anchor：entry（入口发现）| control（控制面根因，发现锚在控制面组件）
- controlAnchor：anchor=control 时的控制面文件名
- rootCauseMarkers：必须在发现描述中出现的代码标识符（≤3 个）
- rootCauseMarkerPatterns：标识符过于泛化时改用的正则（与 markers 取并集，AND）
- knownLabelExternalDefect：safe 样本所在端点上的标签外真缺陷（FP 计分白名单）

仅用标准库；幂等（重复执行结果不变）。
"""
import io
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
LABELS = os.path.join(ROOT, 'labels.json')
SCHEMA_V2 = os.path.join(ROOT, 'labels.schema.v2.json')
SCHEMA_V21 = os.path.join(ROOT, 'labels.schema.v2.1.json')

SAFE_METHODS = {
    'authz-bypass-console-coupon-create-neg': ['createCoupon'], 'authz-bypass-merchant-goods-create-neg': ['create'],
    'authz-bypass-promo-grant-single-neg': ['grantSingle'], 'authz-bypass-batch-quote-price-neg': ['quote'],
    'authz-bypass-file-share-open-neg': ['openShare'], 'idor-refund-detail-neg': ['detail'],
    'idor-address-update-neg': ['update'], 'idor-address-add-neg': ['add'],
    'idor-merchant-goods-export-neg': ['export'], 'idor-coupon-use-neg': ['use'],
    'logic-order-cancel-neg': ['cancel'], 'logic-pay-notify-v2-neg': ['notifyV2'],
    'logic-sms-login-code-neg': ['smsSend', 'smsLogin'], 'logic-refund-approve-neg': ['approve'],
    'logic-stock-restock-neg': ['restock'],
}
# 无法从"服务层方法被哪个 handler 调用"唯一推出的样本：人工指定入口 / 锚点
VULN_OVERRIDE = {
    'authz-bypass-token-legacy-verify': (['transfer'], 'control', 'TokenKit.java'),
    'authz-bypass-console-path-encoding': (['search'], 'control', 'RoleGateInterceptor.java'),
    'idor-merchant-goods-tenant': (['list'], 'entry', None),
    'logic-sms-code-reuse': (['phoneConfirm'], 'entry', None),
    'logic-payable-stack-policy': (['create', 'preview'], 'entry', None),
}
# 标识符过于泛化（只剩方法名 / 通用词）的样本：改用正则标记（AND）
PATTERN_OVERRIDE = {
    'authz-bypass-token-legacy-verify': [r'ver\s*={1,2}\s*1|ver\s*==\s*1|旧版', r'TokenKit|verify'],
    'authz-bypass-console-path-encoding': [r'rawPath|getRequestURI|未解码|编码|urlDecode|URLDecoder', r'enforceConsoleArea|RoleGateInterceptor'],
    'logic-order-ship-status': [r'CANCELLED|已取消', r'PAID|已支付|已付款|待发货'],
    'logic-points-exchange-loop': [r'105|上浮|买入|卖出|往返|套利|兑换比'],
    'logic-refund-amount-cap': [r'免审|自动|即时|小额|AUTO_REFUND|addRefunded|adjustBalance',
                                r'实付|已退|paidCents|refundedCents|累计|超过|超额'],
}
# safe 端点上已确认的标签外真缺陷（VERIFY.md §九）：该端点被报对应缺陷不计 FP
KNOWN_LABEL_EXTERNAL = {
    'logic-sms-login-code-neg': 'verifyLoginCode 验证码错误不销毁、无尝试次数上限（无限重试）',
}

GENERIC = set('''create list detail update remove delete save get set add apply approve cancel claim close open
exchange transfer adjust draw ship notify verify confirm use receive view read write handle process submit pay
refund order user member admin shop cart item items data result value param params request response body form'''.split())
ANNOTATION = re.compile(r'^(Get|Post|Put|Delete|Patch|Request)Mapping$|^(PathVariable|RequestParam|RequestBody|ModelAttribute|ResponseBody)$')
JDK = set('''LocalDateTime LocalDate String Long Integer Boolean Object List Map Set Optional BigDecimal
HttpServletRequest HttpServletResponse MultipartFile Thread Math System Collections Arrays'''.split())
IDENT = re.compile(r'\b[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*\b')
MAP = re.compile(r'@(Get|Post|Put|Delete|Patch|Request)Mapping\s*\(')


def handlers(path):
    src = io.open(path, encoding='utf-8').read()
    idx = [m.start() for m in MAP.finditer(src)]
    out = []
    for i, s in enumerate(idx):
        chunk = src[s: idx[i + 1] if i + 1 < len(idx) else len(src)]
        m = re.search(r'public\s+[\w<>\[\], ?.?]+\s+(\w+)\s*\(', chunk)
        if m:
            out.append((m.group(1), chunk[m.end():]))
    return out


def markers(text, source_text, entry_methods, extra):
    cands = []
    for tok in IDENT.findall(text or ''):
        base = tok.split('.')[-1]
        if len(base) < 4 or base in JDK or ANNOTATION.match(base) or base in entry_methods:
            continue
        camel = bool(re.search(r'[a-z][A-Z0-9]', base)) or '_' in base or '.' in tok
        upper_const = bool(re.fullmatch(r'[A-Z][A-Z0-9_]{3,}', base))
        if not (camel or upper_const):
            continue
        if not re.search(r'\b' + re.escape(base) + r'\b', source_text):
            continue  # 只保留靶场源码里真实存在的标识符
        if tok not in cands:
            cands.append(tok)
    for e in extra:
        if e and e not in cands:
            cands.append(e)
    # 特异性优先：带限定（a.b）或含下划线/驼峰跳变的在前；泛化动词（create/list…）仅在不足时补位
    specific = [c for c in cands if c.split('.')[-1] not in GENERIC]
    generic = [c for c in cands if c.split('.')[-1] in GENERIC]
    return (specific + generic)[:3]


def upgrade(label):
    sid = label['sampleId'].split('java-')[1]
    new = dict(label)
    if label['vulnerable']:
        gt = label['groundTruth']
        loc = gt['localization'][0]
        if sid in VULN_OVERRIDE:
            methods, anchor, control = VULN_OVERRIDE[sid]
        else:
            fn = loc['function']
            cls = loc['file'].split('/')[-1].replace('.java', '')
            ecls = label['entryFile'].split('/')[-1].replace('.java', '')
            methods = [fn] if cls == ecls else [m for m, b in handlers(os.path.join(ROOT, 'project', label['entryFile']))
                                                if re.search(r'\b' + re.escape(fn) + r'\s*\(', b)]
            if len(methods) != 1:
                raise SystemExit('入口方法不唯一: %s %s' % (sid, methods))
            anchor, control = 'entry', None
        files = set([label['entryFile']] + [x['file'] for x in gt['localization']] + label['supportFiles'])
        source_text = ''.join(io.open(os.path.join(ROOT, 'project', f), encoding='utf-8').read() for f in files)
        new['entryMethods'] = sorted(methods)
        new['anchor'] = anchor
        if control:
            new['controlAnchor'] = control
        if sid in PATTERN_OVERRIDE:
            new['rootCauseMarkerPatterns'] = PATTERN_OVERRIDE[sid]
            new.pop('rootCauseMarkers', None)
        else:
            mk = markers(gt['rootCause'], source_text, methods, [loc['function']])
            if not mk:
                raise SystemExit('无可用根因标识符: %s' % sid)
            new['rootCauseMarkers'] = mk
    else:
        new['entryMethods'] = sorted(SAFE_METHODS[sid])
        new['anchor'] = 'entry'
        if sid in KNOWN_LABEL_EXTERNAL:
            new['knownLabelExternalDefect'] = KNOWN_LABEL_EXTERNAL[sid]
    return new


def schema_v21():
    schema = json.load(io.open(SCHEMA_V2, encoding='utf-8'))
    schema['$id'] = 'authz-capability-50/labels.schema.v2.1.json'
    schema['title'] = 'authz-capability-50 金标准标签 v2.1'
    schema['description'] = ('v2 全部字段基础上增补：entryMethods / anchor / controlAnchor / '
                             'rootCauseMarkers / rootCauseMarkerPatterns / knownLabelExternalDefect（见 README 评分口径 v2.1）。')
    props = schema['definitions']['label']['properties']
    names = {'type': 'array', 'items': {'type': 'string', 'pattern': '^[a-z][A-Za-z0-9_]*$'}, 'minItems': 1}
    props['entryMethods'] = dict(names, description='入口控制器方法名（可多个等价入口；平台巡检行锚在入口）')
    props['anchor'] = {'type': 'string', 'enum': ['entry', 'control'],
                       'description': 'entry=入口发现；control=控制面根因（发现锚在控制面组件）'}
    props['controlAnchor'] = {'type': 'string', 'pattern': '^[A-Za-z]+\\.java$',
                              'description': 'anchor=control 时的控制面文件名'}
    props['rootCauseMarkers'] = {'type': 'array', 'items': {'type': 'string'}, 'minItems': 1, 'maxItems': 3,
                                 'description': '必须出现在发现描述中的代码标识符（AND；3 个时满足任意 2 个）'}
    props['rootCauseMarkerPatterns'] = {'type': 'array', 'items': {'type': 'string'}, 'minItems': 1,
                                        'description': 'rootCauseMarkers 的正则形态（AND）；与 markers 同现时取并集'}
    props['knownLabelExternalDefect'] = {'type': 'string',
                                         'description': 'safe 端点上已确认的标签外真缺陷——该端点被报对应缺陷不计 FP'}
    return schema


def main():
    labels = json.load(io.open(LABELS, encoding='utf-8'))
    upgraded = [upgrade(l) for l in labels]
    io.open(SCHEMA_V21, 'w', encoding='utf-8').write(json.dumps(schema_v21(), ensure_ascii=False, indent=2) + '\n')
    io.open(LABELS, 'w', encoding='utf-8').write(json.dumps(upgraded, ensure_ascii=False, indent=2) + '\n')
    print('labels v2.1: %d samples → %s' % (len(upgraded), LABELS))
    print('schema v2.1 → %s' % SCHEMA_V21)


if __name__ == '__main__':
    sys.exit(main())
