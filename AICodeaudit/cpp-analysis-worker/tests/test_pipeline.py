"""CPP_SAST worker 单测：fixtures 正例全报 + safe 反例全免报 + facts 信封结构。

运行：python3 -m unittest discover -s tests（在 cpp-analysis-worker 目录）。
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.pipeline import analyze_project  # noqa: E402
from src.rules.rulepack import RULES  # noqa: E402

FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'fixtures', 'vuln_app')


def analyze_fixture():
    return analyze_project(FIXTURES, {})


def by_rule(facts, rule_code, files=None):
    return [f for f in facts['findings']
            if f['ruleCode'] == rule_code and (files is None or f['file'] in files)]


class TaintEngineCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.facts = analyze_fixture()

    def test_every_rule_has_a_hit(self):
        """14 条基线规则在 fixtures 中各至少命中一次（全规则覆盖门禁）。"""
        hit_rules = {f['ruleCode'] for f in self.facts['findings']}
        missing = sorted(set(RULES) - hit_rules)
        self.assertEqual(missing, [], '未覆盖规则: %s' % missing)

    def test_no_false_positive_on_safe_module(self):
        """safe.c（常量命令/字面量格式串/snprintf 上限/宽度 %s/参数化 SQL/rand 非安全场景）必须零报告。"""
        violations = [f for f in self.facts['findings'] if f['file'] == 'safe.c']
        self.assertEqual(violations, [],
                         'safe.c 误报: %s' % [(f['ruleCode'], f['line']) for f in violations])

    def test_proven_verdict_for_direct_taint_chains(self):
        """直接污点链必须 PROVEN 且 confidence=1.0、trace 以 source 帧开始 sink 帧结束。"""
        proven = {(f['ruleCode'], f['file']): f for f in self.facts['findings']
                  if f['verdict'] == 'PROVEN'}
        self.assertIn(('cpp-command-injection', 'cmd_inject.c'), proven)
        self.assertIn(('cpp-format-string', 'fmt_string.c'), proven)
        self.assertIn(('cpp-buffer-overflow', 'buf_overflow.c'), proven)
        self.assertIn(('cpp-memory-copy-tainted-size', 'memcpy_size.c'), proven)
        self.assertIn(('cpp-path-traversal', 'path_traversal.c'), proven)
        self.assertIn(('cpp-sql-injection', 'sql_inject.c'), proven)
        self.assertIn(('cpp-integer-truncation-alloc', 'alloc_trunc.c'), proven)
        # 污点链规则（非模式规则）trace 必须以 source 帧开始、sink 帧结束
        pattern_rules = {'cpp-hardcoded-secret', 'cpp-weak-crypto',
                         'cpp-insecure-temp-file', 'cpp-dangerous-api'}
        for finding in proven.values():
            self.assertEqual(finding['confidence'], 1.0)
            self.assertTrue(finding['scoreBreakdown']['sinkConfirmed'])
            if finding['ruleCode'] in pattern_rules:
                continue
            kinds = [step['kind'] for step in finding['trace']]
            self.assertEqual(kinds[0], 'source', finding['ruleCode'])
            self.assertEqual(kinds[-1], 'sink', finding['ruleCode'])

    def test_interprocedural_chain_via_helper(self):
        """main(argv) → run_cmd(user) → system：同文件过程间链 PROVEN + chain 边非空。"""
        hits = by_rule(self.facts, 'cpp-command-injection', {'interproc.c'})
        self.assertTrue(hits, 'interproc.c 过程间链未报')
        finding = hits[0]
        self.assertEqual(finding['verdict'], 'PROVEN')
        kinds = [step['kind'] for step in finding['trace']]
        self.assertEqual(kinds, ['source', 'propagation', 'sink'])
        chain = (finding.get('chains') or [{}])[0]
        self.assertEqual(len(chain.get('nodes') or []), 2)
        self.assertTrue(chain.get('edges'), '过程间链必须有 call 边')
        edge = chain['edges'][0]
        self.assertEqual(edge['kind'], 'call')
        self.assertTrue(edge['from'].endswith('#main'))
        self.assertTrue(edge['to'].endswith('#static:run_cmd'))

    def test_cpp_dialect_class_method_chain(self):
        """C++ 方言：std::cin 源 → CommandRunner::run → std::system 跨方法链。"""
        hits = by_rule(self.facts, 'cpp-command-injection', {'handler.cpp'})
        self.assertTrue(hits, 'handler.cpp C++ 链未报')
        quals = [s['name'] for s in self.facts['symbols'] if s['file'] == 'handler.cpp']
        self.assertIn('web::CommandRunner::run', quals)

    def test_cgi_env_web_request_grading(self):
        """getenv(QUERY_STRING) 必须升格 WEB_REQUEST（50 基分，CGI 模型）。"""
        finding = by_rule(self.facts, 'cpp-buffer-overflow', {'buf_overflow.c'})[0]
        self.assertEqual(finding['sourceKind'], 'WEB_REQUEST')
        self.assertEqual(finding['scoreBreakdown']['basePercent'], 50)

    def test_cli_arg_grading_falls_to_unknown_scale(self):
        """argv 源按契约映射 UNKNOWN(20) 基分（CLI_ARG 方言粗档）。"""
        finding = by_rule(self.facts, 'cpp-command-injection', {'cmd_inject.c'})[0]
        self.assertEqual(finding['sourceKind'], 'CLI_ARG')
        self.assertEqual(finding['scoreBreakdown']['basePercent'], 20)

    def test_candidate_for_no_taint_forms(self):
        """无污形态（无界 %s / UAF / gets / 弱哈希 / 硬编码 / rand 令牌）降级 CANDIDATE 0.45。"""
        candidate_rules = {
            'cpp-scanf-unbounded': 'scanf_unbounded.c',
            'cpp-use-after-free': 'uaf.c',
            'cpp-dangerous-api': 'dangerous_api.c',
            'cpp-weak-crypto': 'weak_crypto.c',
            'cpp-hardcoded-secret': 'hardcoded_secret.c',
            'cpp-insecure-random': 'insecure_rand.c',
        }
        for rule_code, file_name in candidate_rules.items():
            hits = by_rule(self.facts, rule_code, {file_name})
            self.assertTrue(hits, '%s 未在 %s 命中' % (rule_code, file_name))
            for finding in hits:
                self.assertEqual(finding['verdict'], 'CANDIDATE', rule_code)
                self.assertEqual(finding['confidence'], 0.45, rule_code)

    def test_insecure_temp_file_is_proven_pattern(self):
        """mktemp API 已废除：模式规则直接 PROVEN。"""
        hits = by_rule(self.facts, 'cpp-insecure-temp-file', {'temp_file.c'})
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]['verdict'], 'PROVEN')

    def test_rule_pack_filter(self):
        """rulePack.enabledRules 过滤生效。"""
        facts = analyze_project(FIXTURES, {'rulePack': {'enabledRules': ['cpp-command-injection']}})
        rules = {f['ruleCode'] for f in facts['findings']}
        self.assertEqual(rules, {'cpp-command-injection'})

    def test_changed_files_filter(self):
        """changedFiles 限定 findings 输出面。"""
        facts = analyze_project(FIXTURES, {'changedFiles': ['sql_inject.c']})
        files = {f['file'] for f in facts['findings']}
        self.assertEqual(files, {'sql_inject.c'})

    def test_facts_envelope(self):
        """facts 信封结构与 logicalId 前缀。"""
        facts = self.facts
        self.assertEqual(facts['schemaVersion'], 'cpp-facts-v1')
        self.assertEqual(facts['project']['language'], 'cpp')
        self.assertEqual(facts['project']['parser'], 'tree-sitter')
        self.assertIn('c', facts['project']['dialectMix'])
        self.assertIn('cpp', facts['project']['dialectMix'])
        self.assertEqual(facts['project']['framework'], 'CGI')
        self.assertEqual(facts['routes'], [])
        for symbol in facts['symbols']:
            self.assertTrue(symbol['logicalId'].startswith('cpp:'), symbol['logicalId'])
        for call in facts['calls']:
            self.assertTrue(call['callerLogicalId'].startswith('cpp:'))
            self.assertEqual(call['kind'], 'call')
        # interproc 调用图：main → static:run_cmd 边可解析
        resolved = [c for c in facts['calls']
                    if c['calleeLogicalId'] and c['calleeLogicalId'].endswith('#static:run_cmd')]
        self.assertTrue(resolved, '同文件调用边必须解析出 calleeLogicalId')

    def test_no_crash_on_broken_source(self):
        """容错解析：残缺源码不抛异常，进 parseErrors。"""
        from src.taint.engine import analyze_file
        analysis, errors = analyze_file('broken.c', 'int main( { "unterminated', {}, 'c')
        self.assertIsInstance(analysis.findings, list)
        self.assertTrue(errors, '残缺源码必须进 parseErrors')


if __name__ == '__main__':
    unittest.main()
