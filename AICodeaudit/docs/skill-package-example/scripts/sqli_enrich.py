#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""pre_audit 钩子示例：从 stdin 读取审计上下文 JSON，输出确定性提示。

契约：
- stdin：{"skillId","script","hook","projectId","defectId","defectType","language",
          "slink","stack","codeBlocks", ...}（字段可能缺失，均需容错）
- stdout：单行 JSON {"status":"success","hints":[...],"data":{...}}
         失败输出 {"status":"failed","message":"..."}
注意：只允许向 stdout 写 JSON，调试信息写 stderr。
"""
import json
import re
import sys

CONCAT_PATTERNS = [
    (r'(\$)\{', 'MyBatis ${} 拼接'),
    (r'\b(?:String\.format|sprintf)\s*\(', 'format 拼接'),
    (r'["\'](?:\s*(?:SELECT|INSERT|UPDATE|DELETE)\b[^"\']*)?\s*\+\s*\w', '字符串 + 拼接'),
]

SAFE_PATTERNS = [
    (r'\bprepareStatement\b|#\{\w+\}|\bsetQuery\b|\bsetParameter\b', '存在参数化构造'),
]


def main():
    try:
        ctx = json.load(sys.stdin)
    except Exception as exc:  # noqa: BLE001
        print(json.dumps({'status': 'failed', 'message': 'stdin 非合法 JSON: %s' % exc},
                         ensure_ascii=False))
        return

    code = '\n'.join(str(ctx.get(key) or '') for key in ('slink', 'stack', 'codeBlocks'))
    hints = []
    concat_hits, safe_hits = 0, 0
    for pattern, label in CONCAT_PATTERNS:
        matches = re.findall(pattern, code, flags=re.IGNORECASE)
        if matches:
            concat_hits += len(matches)
            hints.append('检测到 %s（%d 处）' % (label, len(matches)))
    for pattern, label in SAFE_PATTERNS:
        matches = re.findall(pattern, code, flags=re.IGNORECASE)
        if matches:
            safe_hits += len(matches)
            hints.append('检测到 %s（%d 处）' % (label, len(matches)))
    if not hints:
        hints.append('未在给定上下文中检测到拼接/参数化特征，按基础规则判断')

    data = {
        'concatSignals': concat_hits,
        'parameterizedSignals': safe_hits,
        'contextChars': len(code),
    }
    print(json.dumps({'status': 'success', 'hints': hints, 'data': data}, ensure_ascii=False))


if __name__ == '__main__':
    main()
