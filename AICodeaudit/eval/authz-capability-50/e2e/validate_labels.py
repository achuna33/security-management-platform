#!/usr/bin/env python3
"""labels.json 自检（TODO-231 / W8）：按 labels.schema.v2.1.json 校验结构，并核对配额与能力格唯一性。仅用标准库。

    python3 e2e/validate_labels.py [--labels labels.json] [--schema labels.schema.v2.1.json]

覆盖 schema 用到的子集：type / required / additionalProperties / properties / items / enum / const /
pattern / minLength / maxLength / minItems / maxItems / $ref（仅 #/definitions/*）。
"""
import argparse
import collections
import io
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)


class Validator:
    def __init__(self, schema):
        self.schema = schema
        self.errors = []

    def fail(self, path, message):
        self.errors.append('%s: %s' % (path or '$', message))

    def validate(self, value, schema, path):
        if '$ref' in schema:
            ref = schema['$ref']
            if not ref.startswith('#/definitions/'):
                self.fail(path, '不支持的 $ref: %s' % ref)
                return
            self.validate(value, self.schema['definitions'][ref[len('#/definitions/'):]], path)
        kind = schema.get('type')
        if kind == 'array':
            if not isinstance(value, list):
                self.fail(path, '应为数组')
                return
            if 'minItems' in schema and len(value) < schema['minItems']:
                self.fail(path, '元素数少于 %d' % schema['minItems'])
            if 'maxItems' in schema and len(value) > schema['maxItems']:
                self.fail(path, '元素数多于 %d' % schema['maxItems'])
            for index, item in enumerate(value):
                self.validate(item, schema.get('items', {}), '%s[%d]' % (path, index))
        elif kind == 'object':
            if not isinstance(value, dict):
                self.fail(path, '应为对象')
                return
            props = schema.get('properties', {})
            for name in schema.get('required', []):
                if name not in value:
                    self.fail(path, '缺少必填字段 %s' % name)
            if schema.get('additionalProperties') is False:
                for name in value:
                    if name not in props:
                        self.fail(path, '未声明的字段 %s' % name)
            for name, sub in props.items():
                if name in value:
                    self.validate(value[name], sub, '%s.%s' % (path, name))
        elif kind == 'string':
            if not isinstance(value, str):
                self.fail(path, '应为字符串')
                return
            if 'pattern' in schema and not re.search(schema['pattern'], value):
                self.fail(path, '不匹配 %s（值: %s）' % (schema['pattern'], value[:80]))
            if 'minLength' in schema and len(value) < schema['minLength']:
                self.fail(path, '长度不足')
            if 'maxLength' in schema and len(value) > schema['maxLength']:
                self.fail(path, '超长 %d' % len(value))
        elif kind == 'boolean':
            if not isinstance(value, bool):
                self.fail(path, '应为布尔')
        elif kind in ('integer', 'number'):
            if not isinstance(value, (int, float)) or isinstance(value, bool):
                self.fail(path, '应为数字')
        elif kind == 'null':
            if value is not None:
                self.fail(path, '应为 null')
        if 'enum' in schema and value not in schema['enum']:
            self.fail(path, '不在枚举 %s 内（值: %s）' % (schema['enum'], value))
        if 'const' in schema and value != schema['const']:
            self.fail(path, '应恒为 %r（值: %r）' % (schema['const'], value))


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--labels', default=os.path.join(ROOT, 'labels.json'))
    parser.add_argument('--schema', default=os.path.join(ROOT, 'labels.schema.v2.1.json'))
    args = parser.parse_args()
    labels = json.load(io.open(args.labels, encoding='utf-8'))
    schema = json.load(io.open(args.schema, encoding='utf-8'))
    validator = Validator(schema)
    validator.validate(labels, schema, '$')

    ids = [l['sampleId'] for l in labels]
    if len(set(ids)) != len(ids):
        validator.fail('$.sampleId', 'sampleId 不唯一')
    cells = collections.Counter((l['group'], l['subtype'], l['complexity']) for l in labels)
    for cell, count in sorted(cells.items()):
        if count > 1:
            validator.fail('$.labels', '能力格重复 %s ×%d（每格唯一）' % (cell, count))
    subtypes = collections.Counter((l['group'], l['subtype']) for l in labels)
    for key, count in subtypes.items():
        if count > 3:
            validator.fail('$.labels', '子类超过 3 例: %s ×%d' % (key, count))
    vulnerable = [l for l in labels if l['vulnerable']]
    safe = [l for l in labels if not l['vulnerable']]
    groups = collections.Counter(l['group'] for l in vulnerable)
    if dict(groups) != {'authz-bypass': 16, 'idor': 17, 'logic': 17}:
        validator.fail('$.groups', '漏洞配额漂移: %s' % dict(groups))
    safe_groups = collections.Counter(l['group'] for l in safe)
    if dict(safe_groups) != {'authz-bypass': 5, 'idor': 5, 'logic': 5}:
        validator.fail('$.groups', 'safe 配额漂移: %s' % dict(safe_groups))
    tiers = collections.Counter(l['complexity'] for l in vulnerable)
    if dict(tiers) != {'L1': 15, 'L2': 20, 'L3': 15}:
        validator.fail('$.complexity', '复杂度配额漂移: %s' % dict(tiers))
    if sum(1 for l in vulnerable if l['groundTruth'].get('decoy')) < 6:
        validator.fail('$.decoy', '含诱饵的 L3 不足 6 个')
    distinct = collections.Counter(l['group'] for l in vulnerable)
    for group in distinct:
        if len({l['subtype'] for l in vulnerable if l['group'] == group}) < 10:
            validator.fail('$.subtypes', '%s 子类数不足 10' % group)
    for label in labels:
        for method in label.get('entryMethods') or []:
            if not re.search(r'\b' + re.escape(method) + r'\s*\(', io.open(os.path.join(ROOT, 'project', label['entryFile']), encoding='utf-8').read()):
                validator.fail('$.%s' % label['sampleId'], '入口文件中不存在方法 %s' % method)
        text = label.get('rootCauseMarkers') or []
        if label['vulnerable'] and not (text or label.get('rootCauseMarkerPatterns')):
            validator.fail('$.%s' % label['sampleId'], '缺根因标记')

    for error in validator.errors:
        print('✗ ' + error)
    print('labels: %d（漏洞 %d / safe %d）；子类 %d 个能力格；错误 %d'
          % (len(labels), len(vulnerable), len(safe), len(cells), len(validator.errors)))
    return 1 if validator.errors else 0


if __name__ == '__main__':
    sys.exit(main())
