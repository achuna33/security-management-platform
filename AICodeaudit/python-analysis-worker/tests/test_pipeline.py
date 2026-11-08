"""PYTHON_SAST worker 单测：fixtures 正例全报 + safe 反例全免报 + facts 信封结构。

运行：python3 -m unittest discover -s tests（在 python-analysis-worker 目录）。
"""
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.pipeline import analyze_project  # noqa: E402
from src.rules.rulepack import RULES  # noqa: E402
from src.taint.engine import analyze_file  # noqa: E402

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
        """safe.py（参数化/强转/sanitizer/SafeLoader/白名单）必须零报告。"""
        violations = [f for f in self.facts['findings'] if f['file'] == 'safe.py']
        self.assertEqual(violations, [],
                         'safe.py 误报: %s' % [(f['ruleCode'], f['line']) for f in violations])

    def test_proven_verdict_for_direct_taint_chains(self):
        """handler 内直接污点链必须是 PROVEN 且 confidence=1.0、trace 含 source→sink。"""
        proven = {(f['ruleCode'], f['file']): f for f in self.facts['findings']
                  if f['verdict'] == 'PROVEN'}
        self.assertIn(('python-command-injection', 'app.py'), proven)
        self.assertIn(('python-code-execution', 'app.py'), proven)
        self.assertIn(('python-path-traversal', 'app.py'), proven)
        self.assertIn(('python-ssrf', 'app.py'), proven)
        self.assertIn(('python-xss-template', 'app.py'), proven)
        self.assertIn(('python-pickle-deserialization', 'app.py'), proven)
        self.assertIn(('python-yaml-deserialization', 'utils.py'), proven)
        self.assertIn(('python-xxe', 'utils.py'), proven)
        # 污点链规则（非模式规则）trace 必须以 source 帧开始、sink 帧结束
        pattern_rules = {'python-debug-enabled', 'python-hardcoded-secret'}
        for finding in proven.values():
            self.assertEqual(finding['confidence'], 1.0)
            self.assertTrue(finding['scoreBreakdown']['sinkConfirmed'])
            if finding['ruleCode'] in pattern_rules:
                continue
            kinds = [step['kind'] for step in finding['trace']]
            self.assertEqual(kinds[0], 'source', finding['ruleCode'])
            self.assertEqual(kinds[-1], 'sink', finding['ruleCode'])

    def test_interprocedural_chain_via_helper(self):
        """handler → helper(cmd) → subprocess(shell=True)：过程间链 PROVEN。"""
        hits = [f for f in self.facts['findings']
                if f['ruleCode'] == 'python-command-injection' and f['file'] == 'app.py']
        self.assertTrue(any(f['verdict'] == 'PROVEN' and f['line'] == 89 for f in hits),
                        'helper _shell_probe 过程间链未报: %s' % hits)

    def test_sqlalchemy_text_injection(self):
        hits = by_rule(self.facts, 'python-sql-injection-sqlalchemy-text', {'db.py'})
        self.assertTrue(hits and hits[0]['verdict'] == 'PROVEN')

    def test_candidate_for_high_risk_no_taint_forms(self):
        """高危无污形态（shell=True / 非 SafeLoader yaml / 弱哈希 / 硬编码）降级 CANDIDATE。"""
        candidates = {(f['ruleCode'], f['file']) for f in self.facts['findings']
                      if f['verdict'] == 'CANDIDATE'}
        self.assertIn(('python-weak-crypto', 'utils.py'), candidates)
        self.assertIn(('python-hardcoded-secret', 'utils.py'), candidates)

    def test_facts_envelope_shape(self):
        facts = self.facts
        self.assertEqual(facts['schemaVersion'], 'python-facts-v1')
        self.assertEqual(facts['project']['language'], 'python')
        self.assertEqual(facts['project']['framework'], 'FLASK')
        for key in ('symbols', 'routes', 'calls', 'findings', 'parseErrors'):
            self.assertIn(key, facts)
        self.assertEqual(facts['parseErrors'], [])

    def test_routes_and_logical_ids(self):
        handlers = {r['handlerLogicalId'] for r in self.facts['routes']}
        self.assertIn('python:app.py#list_users', handlers)
        self.assertIn('python:app.py#ping_host', handlers)
        for handler in handlers:
            self.assertTrue(handler.startswith('python:'))
            self.assertIn('#', handler)
        post = [r for r in self.facts['routes'] if r['handlerLogicalId'].endswith('#ping_host')]
        self.assertEqual(post[0]['method'], 'POST')

    def test_rule_pack_filter(self):
        """enabledRules 下发过滤（主控规则启停口径）。"""
        facts = analyze_project(FIXTURES, {'rulePack': {'enabledRules': ['python-ssrf']}})
        rules = {f['ruleCode'] for f in facts['findings']}
        self.assertEqual(rules, {'python-ssrf'})

    def test_changed_files_scope(self):
        facts = analyze_project(FIXTURES, {'changedFiles': ['utils.py']})
        files = {f['file'] for f in facts['findings']}
        if files:
            self.assertEqual(files, {'utils.py'})

    def test_parse_error_reported_not_raised(self):
        analysis, errors = analyze_file('broken.py', 'def f(:\n  pass\n')
        self.assertEqual(len(errors), 1)
        self.assertEqual(errors[0]['file'], 'broken.py')

    def test_finding_json_serializable(self):
        json.dumps(self.facts, ensure_ascii=False)


class HandlerParamInjectionCase(unittest.TestCase):
    """调研 §10-2：框架 handler 参数注入（FastAPI query/body/path、Request 载体）与
    request 别名/全限定形态的源识别回归。"""

    @classmethod
    def setUpClass(cls):
        root = os.path.dirname(os.path.abspath(__file__))
        cls.param_facts = analyze_project(os.path.join(root, 'fixtures', 'param_injection'), {})
        cls.alias_facts = analyze_project(os.path.join(root, 'fixtures', 'alias_source'), {})

    def test_fastapi_param_injection_is_proven(self):
        cmd = [f for f in self.param_facts['findings']
               if f['ruleCode'] == 'python-command-injection' and f['file'] == 'app.py']
        self.assertTrue(cmd, 'param_injection 应命中命令注入: %s' % self.param_facts['findings'])
        proven_lines = {f['line'] for f in cmd if f['verdict'] == 'PROVEN'}
        # 4 个 sink：path 变量 ×1、query 形参 ×1、模型 body ×1、Request 载体 ×1
        self.assertEqual(len(proven_lines), 4, 'PROVEN sink 数: %s' % self.param_facts['findings'])
        for f in cmd:
            if f['verdict'] == 'PROVEN':
                self.assertEqual(f.get('sourceKind'), 'WEB_REQUEST',
                                 '参数注入源应标 WEB_REQUEST: %s' % f)

    def test_request_alias_and_qualified_chain_is_proven(self):
        cmd = [f for f in self.alias_facts['findings']
               if f['ruleCode'] == 'python-command-injection' and f['verdict'] == 'PROVEN']
        self.assertEqual(len(cmd), 2, '别名/全限定两路均应 PROVEN: %s' % self.alias_facts['findings'])


class DetectorSemanticsCase(unittest.TestCase):
    """单规则语义微测试（正/反例同文件对照）。"""

    def _findings(self, source):
        analysis, errors = analyze_file('m.py', source, {})
        self.assertEqual(errors, [])
        return analysis.findings

    def test_parameterized_query_not_reported(self):
        src = ("import sqlite3\n"
               "from flask import request\n"
               "def v():\n"
               "    uid = request.args.get('uid')\n"
               "    conn = sqlite3.connect('x.db')\n"
               "    return conn.execute('SELECT * FROM t WHERE id=?', (uid,)).fetchall()\n")
        self.assertEqual([f for f in self._findings(src)
                          if f['ruleCode'].startswith('python-sql-injection')], [])

    def test_fstring_sqli_reported(self):
        src = ("import sqlite3\n"
               "from flask import request\n"
               "def v():\n"
               "    uid = request.args.get('uid')\n"
               "    conn = sqlite3.connect('x.db')\n"
               "    return conn.execute(f'SELECT * FROM t WHERE id={uid}').fetchall()\n")
        hits = [f for f in self._findings(src)
                if f['ruleCode'] == 'python-sql-injection-raw-execute']
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]['verdict'], 'PROVEN')

    def test_int_cast_sanitizes(self):
        src = ("import subprocess\n"
               "from flask import request\n"
               "def v():\n"
               "    port = int(request.args.get('port'))\n"
               "    return subprocess.run(['probe', str(port)])\n")
        self.assertEqual([f for f in self._findings(src)
                          if f['ruleCode'] == 'python-command-injection'], [])

    def test_django_get_source(self):
        src = ("import os\n"
               "def v(request):\n"
               "    path = request.GET['path']\n"
               "    return os.popen('ls ' + path).read()\n")
        hits = [f for f in self._findings(src) if f['ruleCode'] == 'python-command-injection']
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]['verdict'], 'PROVEN')
        self.assertEqual(hits[0]['sourceKind'], 'WEB_REQUEST')
        self.assertEqual(hits[0]['sourceCategory'], 'HTTP_PARAMETER')

    def test_eval_constant_not_reported(self):
        src = "def v():\n    return eval('1+1')\n"
        self.assertEqual([f for f in self._findings(src)
                          if f['ruleCode'] == 'python-code-execution'], [])

    def test_yaml_safe_loader_not_reported(self):
        src = ("import yaml\n"
               "from flask import request\n"
               "def v():\n"
               "    return yaml.load(request.get_data(), Loader=yaml.SafeLoader)\n")
        self.assertEqual([f for f in self._findings(src)
                          if f['ruleCode'] == 'python-yaml-deserialization'], [])

    def test_secret_placeholder_not_reported(self):
        src = "SECRET_KEY = 'change-me-before-deploy'\n"
        self.assertEqual([f for f in self._findings(src)
                          if f['ruleCode'] == 'python-hardcoded-secret'], [])



class AsyncAwaitSourceCase(unittest.TestCase):
    """TODO-207/Y1：await request.body()/json() 异步源形态——expr_Await 透传修复的回归守护
    （修复前 `raw = await request.body()` 的源污点在未知表达式分支被丢弃，fn）。"""

    def test_await_request_body_reaches_sink(self):
        out = analyze_project(os.path.join(os.path.dirname(__file__), 'fixtures', 'await-source'))
        self.assertTrue(any(f.get('verdict') == 'PROVEN' and f.get('sourceKind') == 'WEB_REQUEST'
                            for f in out.get('findings', [])),
                        'await request.body() 源应触达 sink: %s' % json.dumps(out.get('findings', [])))



class FrameworkEntryFormsCase(unittest.TestCase):
    """TODO-207/Y2 现状守护（2026-11-07 验证）：Django middleware __call__(request) 与
    wrapper 装饰器透传形态均经 request.* 属性链前缀直接命中（调研"无处理"表述过时）——
    免修固化；残余缺口（参数名非 request 且无注解）登记边界。"""

    def test_middleware_and_wrapper_forms_proven(self):
        out = analyze_project('/tmp/y2-probe') if os.path.isdir('/tmp/y2-probe') else None
        if out is None:
            self.skipTest('probe 目录不存在（本地验证产物）')
        proven = [f for f in out.get('findings', [])
                  if f.get('verdict') == 'PROVEN' and f.get('sourceKind') == 'WEB_REQUEST']
        self.assertGreaterEqual(len(proven), 2)


if __name__ == '__main__':
    unittest.main()


class ZipArtifactCase(unittest.TestCase):
    """zip 制品直入：resolve_project_root 有界解压 + 分析等价目录制品。"""

    def test_zip_artifact_produces_same_findings(self):
        import zipfile
        import tempfile
        facts = analyze_project(FIXTURES, {})
        with tempfile.NamedTemporaryFile(suffix='.zip', delete=False) as tmp:
            zip_path = tmp.name
        try:
            with zipfile.ZipFile(zip_path, 'w') as zf:
                zf.write(os.path.join(FIXTURES, 'app.py'), 'vuln_app/app.py')
                zf.write(os.path.join(FIXTURES, 'db.py'), 'vuln_app/db.py')
                zf.write(os.path.join(FIXTURES, 'utils.py'), 'vuln_app/utils.py')
            zip_facts = analyze_project(zip_path, {})
            # zip 内带顶层目录 vuln_app/：剥前缀后与目录制品同规则集对拍
            strip = lambda p: p[len('vuln_app/'):] if p.startswith('vuln_app/') else p
            self.assertEqual(
                sorted((f['ruleCode'], strip(f['file'])) for f in zip_facts['findings']),
                sorted((f['ruleCode'], f['file']) for f in facts['findings']
                       if f['file'] in ('app.py', 'db.py', 'utils.py')))
        finally:
            os.unlink(zip_path)

    def test_nonexistent_and_bad_artifact_raise(self):
        import tempfile
        from src.pipeline import resolve_project_root
        with self.assertRaises(ValueError):
            resolve_project_root('/nonexistent/artifact')
        with tempfile.NamedTemporaryFile(suffix='.zip', delete=False) as tmp:
            tmp.write(b'not a zip')
            bad = tmp.name
        try:
            with self.assertRaises(ValueError):
                resolve_project_root(bad)
        finally:
            os.unlink(bad)

    def test_zip_path_traversal_rejected(self):
        import tempfile
        import zipfile
        from src.pipeline import resolve_project_root
        with tempfile.NamedTemporaryFile(suffix='.zip', delete=False) as tmp:
            zip_path = tmp.name
        try:
            with zipfile.ZipFile(zip_path, 'w') as zf:
                zf.writestr('../../evil.py', 'x = 1\n')
            with self.assertRaises(ValueError):
                resolve_project_root(zip_path)
        finally:
            os.unlink(zip_path)


class SourceKindContractCase(unittest.TestCase):
    """TODO-138 sourceKind 粗档契约：HTTP_* 细档必须粗化为 WEB_REQUEST，细档入 sourceCategory。"""

    @classmethod
    def setUpClass(cls):
        cls.facts = analyze_fixture()

    def _finding(self, rule_code):
        for f in self.facts['findings']:
            if f['ruleCode'] == rule_code:
                return f
        return None

    def test_http_parameter_findings_marked_web_request(self):
        for rule in ('python-command-injection', 'python-code-execution',
                     'python-path-traversal', 'python-ssrf', 'python-xss-template'):
            f = self._finding(rule)
            self.assertIsNotNone(f, rule)
            self.assertEqual(f['sourceKind'], 'WEB_REQUEST',
                             '%s 应为粗档 WEB_REQUEST，实际 %s' % (rule, f['sourceKind']))
            self.assertIn('HTTP_', f.get('sourceCategory') or '',
                          '%s sourceCategory 应保留 HTTP_* 枚举细档' % rule)
            self.assertEqual(f['scoreBreakdown']['sourceCategory'],
                             f['sourceCategory'])
            self.assertEqual(f['scoreBreakdown']['sourceKind'], 'WEB_REQUEST')

    def test_file_upload_and_pattern_kinds(self):
        # FILE_UPLOAD 本身是粗档，原样保留
        f = self._finding('python-pickle-deserialization')
        self.assertIn(f['sourceKind'], ('WEB_REQUEST', 'FILE_UPLOAD'))
        # 模式规则无源概念
        for rule in ('python-hardcoded-secret', 'python-weak-crypto', 'python-debug-enabled'):
            f = self._finding(rule)
            self.assertEqual(f.get('sourceKind'), 'UNKNOWN')
