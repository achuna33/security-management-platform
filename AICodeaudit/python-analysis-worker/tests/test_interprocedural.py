"""上下文调用链整改（2026-12）单测：A1-A4 / B5-B6 / C7-C10 / D11-D13 逐项正负例。

运行：cd python-analysis-worker && PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests
"""
import hashlib
import json
import os
import shutil
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.collector import collect_python_files, is_third_party_rel  # noqa: E402
from src.pipeline import analyze_project  # noqa: E402
from src.taint import engine as taint_engine  # noqa: E402
from src.taint.engine import analyze_file, analyze_files  # noqa: E402


def write_project(files):
    root = tempfile.mkdtemp(prefix='pyctx-test-')
    for rel, source in files.items():
        path = os.path.join(root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, 'w') as handle:
            handle.write(source)
    return root


class ProjectCase(unittest.TestCase):
    """多文件用例基类：临时项目目录 + facts。"""

    FILES = {}

    @classmethod
    def project_facts(cls, options=None, files=None):
        root = write_project(files or cls.FILES)
        try:
            return analyze_project(root, options or {})
        finally:
            shutil.rmtree(root, ignore_errors=True)


# ---- A1：符号索引 Class::m 键；同名函数/方法不再互相覆盖 ----------------------

class SymbolIndexCase(ProjectCase):
    SAME_NAME = {
        'm.py': (
            'import os\n'
            'class Svc:\n'
            '    def load(self, v):\n'
            '        return os.popen(v).read()\n'
            '\n'
            'def load(v):\n'
            '    return v\n'
            '\n'
            'def use_fn(v):\n'
            '    return load(v)\n'          # 裸名调用必须命中模块级函数（不是方法）
            '\n'
            'def use_method(v):\n'
            '    s = Svc()\n'
            '    return s.load(v)\n'        # 实例方法调用必须命中 Svc::load
        ),
    }

    def test_bare_call_resolves_function_not_same_name_method(self):
        facts = self.project_facts(files=self.SAME_NAME)
        calls = {(c['callerLogicalId'], c['calleeLogicalId']) for c in facts['calls']}
        self.assertIn(('python:m.py#use_fn', 'python:m.py#load'), calls)

    def test_method_call_resolves_class_method(self):
        facts = self.project_facts(files=self.SAME_NAME)
        calls = {(c['callerLogicalId'], c['calleeLogicalId']) for c in facts['calls']}
        self.assertIn(('python:m.py#use_method', 'python:m.py#Svc.load'), calls)

    def test_methods_indexed_under_class_key(self):
        analysis, errors = analyze_file('m.py', self.SAME_NAME['m.py'], {})
        self.assertEqual(errors, [])
        self.assertIn('Svc::load', analysis.functions)
        self.assertIn('load', analysis.functions)
        # 负例：方法不再以裸名覆盖函数（两键并存，互不覆盖）
        self.assertIsNot(analysis.functions['load'], analysis.functions['Svc::load'])

    def test_symbols_keep_dot_qualname(self):
        facts = self.project_facts(files=self.SAME_NAME)
        names = {s['name'] for s in facts['symbols']}
        self.assertIn('Svc.load', names)  # 输出契约：qualifiedName 用点分
        self.assertIn('load', names)


# ---- A2/A3：跨文件、实例/继承方法、真实多跳链帧 ------------------------------

class CrossFileChainCase(ProjectCase):
    FILES = {
        'handlers.py': (
            'import os\n'
            'from flask import request\n'
            'from store import UserStore\n'
            '\n'
            'def handler():\n'
            "    name = request.args.get('name')\n"
            '    store = UserStore()\n'
            '    return store.save(name)\n'
        ),
        'store.py': (
            'import os\n'
            '\n'
            'class BaseStore:\n'
            '    def save(self, value):\n'
            '        return self._persist(value)\n'
            '\n'
            'class UserStore(BaseStore):\n'
            '    def _persist(self, value):\n'
            "        return os.popen('echo ' + value).read()\n"
        ),
    }

    def test_cross_file_chain_frames_are_real_and_ordered(self):
        facts = self.project_facts()
        hits = [f for f in facts['findings'] if f['ruleCode'] == 'python-command-injection']
        self.assertTrue(hits, '跨文件链未产出 finding')
        finding = hits[0]
        self.assertEqual(finding['verdict'], 'CANDIDATE')  # self._persist 为动态分派按名解析
        self.assertEqual(finding['file'], 'store.py')
        self.assertEqual(finding['line'], 9)  # sink 帧行 = sink 调用所在行
        chain = finding['chains'][0]
        nodes = chain['nodes']
        # 入口 → 中间 → sink，帧序 = 调用序
        self.assertEqual([n['methodName'] for n in nodes], ['handler', 'BaseStore.save', 'UserStore._persist'])
        self.assertEqual([n['file'] for n in nodes], ['handlers.py', 'store.py', 'store.py'])
        self.assertEqual([n['line'] for n in nodes], [8, 5, 9])
        for node in nodes:
            self.assertEqual(node['logicalId'], 'python:%s#%s' % (node['file'], node['methodName']))
            self.assertTrue(node.get('methodName'))
        edges = chain['edges']
        self.assertEqual(len(edges), 2)
        self.assertEqual(edges[0]['line'], 8)   # 帧的行 = 该帧调用下一帧的行
        self.assertEqual(edges[1]['line'], 5)
        # trace：source → … → sink，帧 logicalId 各归其主
        self.assertEqual(finding['trace'][0]['kind'], 'source')
        self.assertEqual(finding['trace'][-1]['kind'], 'sink')
        self.assertEqual(finding['trace'][-1]['logicalId'], 'python:store.py#UserStore._persist')

    def test_calls_facts_carry_cross_file_resolution(self):
        facts = self.project_facts()
        calls = {(c['callerLogicalId'], c['calleeLogicalId'], c.get('resolution'))
                 for c in facts['calls']}
        # receiver 类型推断（store = UserStore()）→ save 精确解析（沿基类上溯）
        self.assertIn(('python:handlers.py#handler', 'python:store.py#BaseStore.save', 'EXACT'), calls)


class ExactVsByNameCase(ProjectCase):
    FILES = {
        'a.py': (
            'import os\n'
            'from helpers import helper\n'
            '\n'
            'def via_import():\n'
            "    return helper(_request())\n"
            '\n'
            'def _request():\n'
            "    from flask import request\n"
            "    return request.args.get('x')\n"
        ),
        'helpers.py': (
            'import os\n'
            '\n'
            'def helper(v):\n'
            "    return os.popen('echo ' + v).read()\n"
        ),
        'loose.py': (
            'import os\n'
            '\n'
            'def runner(v):\n'
            "    return os.popen('echo ' + v).read()\n"
        ),
        'caller.py': (
            'def via_unknown(obj):\n'
            '    return obj.runner(_input())\n'   # receiver 类型不可判定 → 按名兜底
            '\n'
            'def _input():\n'
            "    from flask import request\n"
            "    return request.args.get('y')\n"
        ),
    }

    def test_from_import_is_exact_proven(self):
        facts = self.project_facts()
        hits = {(f['file'], f['line']): f for f in facts['findings']}
        imported = hits.get(('helpers.py', 4))
        self.assertIsNotNone(imported, 'from-import 跨文件链未检出: %s' % sorted(hits))
        self.assertEqual(imported['verdict'], 'PROVEN')

    def test_unknown_receiver_by_name_is_candidate(self):
        facts = self.project_facts()
        hits = [f for f in facts['findings'] if f['file'] == 'loose.py']
        self.assertTrue(hits, '按名兜底链未检出')
        self.assertEqual(hits[0]['verdict'], 'CANDIDATE')  # 猜测解析不冒充 PROVEN
        self.assertEqual(hits[0]['chains'][0]['resolution'], 'BY_NAME')

    def test_by_name_fallback_never_fires_on_ambiguous_name(self):
        facts = self.project_facts(files={
            'dup1.py': 'def work(v):\n    return v\n',
            'dup2.py': 'def work(v):\n    return v\n',
            'c.py': ('def go(o):\n    return o.work(1)\n'),
        })
        calls = [c for c in facts['calls'] if c['callerLogicalId'] == 'python:c.py#go']
        self.assertTrue(calls)
        self.assertIsNone(calls[0]['calleeLogicalId'])  # 多候选宁缺勿错


# ---- A4/D13：多跳深度、maxCallDepth 真实上限、递归终止性 ---------------------

class DepthCase(ProjectCase):
    def _files(self, hops):
        files = {}
        chain = ['def f1(v):\n    return f2(v + "x")\n']
        for i in range(2, hops + 1):
            chain.append('def f%d(v):\n    return f%d(v + "x")\n' % (i, i + 1))
        chain.append('def f%d(v):\n    return os.popen(v).read()\n' % (hops + 1))
        files['deep.py'] = 'import os\nfrom flask import request\n\n' + '\n'.join(chain) + \
            '\ndef entry():\n    return f1(request.args.get("d"))\n'
        return files

    def test_chain_within_depth_is_detected(self):
        facts = self.project_facts(files=self._files(4))  # entry→f5 共 5 跳 ≤ 8
        hits = [f for f in facts['findings'] if f['file'] == 'deep.py']
        self.assertTrue(hits, '深度内链未检出')
        self.assertEqual(len(hits[0]['chains'][0]['nodes']), 6)  # entry + f1..f5（sink 帧）

    def test_max_call_depth_is_real_hop_cap(self):
        facts = self.project_facts({'maxCallDepth': 2}, files=self._files(6))
        hits = [f for f in facts['findings'] if f['file'] == 'deep.py']
        self.assertEqual(hits, [], '超过 maxCallDepth 的链不得产出 finding')

    def test_mutual_recursion_terminates(self):
        files = {
            'rec.py': (
                'import os\n'
                'from flask import request\n'
                '\n'
                'def ping(v):\n'
                '    return pong(v)\n'
                '\n'
                'def pong(v):\n'
                '    return ping(v)\n'
                '\n'
                'def entry():\n'
                '    return ping(request.args.get("n"))\n'
            ),
        }
        started = time.time()
        facts = self.project_facts(files=files)
        elapsed = time.time() - started
        self.assertLess(elapsed, 10, '递归未在时限内终止')
        self.assertTrue(all(f['file'] != 'rec.py' for f in facts['findings']))

    def test_deep_chain_beyond_depth_leaves_explicit_debt(self):
        facts = self.project_facts(files=self._files(12))
        joined = ' '.join(facts.get('debts') or [])
        self.assertIn('CALL_DEPTH_LIMIT', joined)


# ---- B5：fastapi 场景不再把 self 当请求参数播种 ------------------------------

class SelfSeedingCase(ProjectCase):
    FILES = {
        'routes.py': (
            'import os\n'
            'from fastapi import FastAPI\n'
            '\n'
            'app = FastAPI()\n'
            '\n'
            'class Api:\n'
            '    @app.get("/run")\n'
            '    def run(self, cmd: str):\n'
            "        return os.popen('run ' + cmd).read()\n"
            '\n'
            '    @app.get("/state")\n'
            '    def state(self):\n'
            "        return os.popen('run ' + self.label).read()\n"  # self 不得成为污点源
        ),
    }

    def test_query_param_seeded_and_self_not_seeded(self):
        facts = self.project_facts()
        hits = {(f['file'], f['line']): f for f in facts['findings']}
        seeded = hits.get(('routes.py', 9))
        self.assertIsNotNone(seeded, 'query 形参未播种: %s' % sorted(hits))
        self.assertEqual(seeded['verdict'], 'PROVEN')
        self.assertNotIn(('routes.py', 13), hits, 'self 被误当请求参数播种（B5 回归）')


# ---- B6：websocket / gRPC / GraphQL / Celery 入口 + django 收窄 --------------

class EntryFormsCase(ProjectCase):
    WEBSOCKET = {
        'ws_app.py': (
            'from fastapi import FastAPI, WebSocket\n'
            'import sqlite3\n'
            '\n'
            'app = FastAPI()\n'
            'conn = sqlite3.connect(":memory:")\n'
            'cursor = conn.cursor()\n'
            '\n'
            '@app.websocket("/ws")\n'
            'async def ws(websocket: WebSocket):\n'
            '    await websocket.accept()\n'
            '    data = await websocket.receive_text()\n'
            "    cursor.execute('SELECT * FROM users WHERE name=' + data)\n"
        ),
    }

    def test_fastapi_websocket_message_reaches_sink(self):
        facts = self.project_facts(files=self.WEBSOCKET)
        hits = [f for f in facts['findings'] if f['verdict'] == 'PROVEN']
        self.assertTrue(hits, 'websocket 消息源未检出')
        self.assertEqual(hits[0]['sourceKind'], 'WEB_REQUEST')
        entry = hits[0]['chains'][0]['entry']
        self.assertEqual(entry['type'], 'WEBSOCKET')

    def test_flask_sock_websocket_reaches_sink(self):
        facts = self.project_facts(files={
            'sock_app.py': (
                'from flask import Flask\n'
                'from flask_sock import Sock\n'
                'import sqlite3\n'
                '\n'
                'app = Flask(__name__)\n'
                'sock = Sock(app)\n'
                'conn = sqlite3.connect(":memory:")\n'
                'cursor = conn.cursor()\n'
                '\n'
                '@sock.route("/ws")\n'
                'def ws(ws):\n'
                '    data = ws.receive()\n'
                "    cursor.execute('SELECT * FROM users WHERE name=' + data)\n"
            ),
        })
        hits = [f for f in facts['findings'] if f['verdict'] == 'PROVEN']
        self.assertTrue(hits, 'flask-sock 消息源未检出')

    def test_websocket_safe_int_is_not_reported(self):
        facts = self.project_facts(files={
            'ws_safe.py': (
                'from fastapi import FastAPI, WebSocket\n'
                'import sqlite3\n'
                '\n'
                'app = FastAPI()\n'
                'conn = sqlite3.connect(":memory:")\n'
                'cursor = conn.cursor()\n'
                '\n'
                '@app.websocket("/ws")\n'
                'async def ws(websocket: WebSocket):\n'
                '    await websocket.accept()\n'
                '    data = await websocket.receive_text()\n'
                "    cursor.execute('SELECT * FROM users WHERE id=%d' % int(data))\n"
            ),
        })
        self.assertEqual([f for f in facts['findings'] if f['verdict'] in ('PROVEN', 'CANDIDATE')], [])

    def test_grpc_servicer_request_reaches_sink(self):
        facts = self.project_facts(files={
            'svc.py': (
                'import sqlite3\n'
                'import item_pb2_grpc\n'
                '\n'
                'conn = sqlite3.connect(":memory:")\n'
                'cursor = conn.cursor()\n'
                '\n'
                'class ItemServicer(item_pb2_grpc.ItemServicer):\n'
                '    def GetItem(self, request, context):\n'
                "        cursor.execute('SELECT * FROM items WHERE id=' + request.item_id)\n"
                '        return context\n'
            ),
        })
        hits = [f for f in facts['findings'] if f['verdict'] == 'PROVEN']
        self.assertTrue(hits, 'gRPC request 源未检出')
        self.assertEqual(hits[0]['chains'][0]['entry']['type'], 'GRPC')

    def test_graphene_resolver_argument_reaches_sink(self):
        facts = self.project_facts(files={
            'gql.py': (
                'import graphene\n'
                'import sqlite3\n'
                '\n'
                'conn = sqlite3.connect(":memory:")\n'
                'cursor = conn.cursor()\n'
                '\n'
                'class Query(graphene.ObjectType):\n'
                '    user = graphene.String(name=graphene.String())\n'
                '\n'
                '    def resolve_user(self, info, name):\n'
                "        cursor.execute('SELECT * FROM users WHERE name=' + name)\n"
                '        return "ok"\n'
            ),
        })
        hits = [f for f in facts['findings'] if f['verdict'] == 'PROVEN']
        self.assertTrue(hits, 'graphene resolver 参数未检出')
        self.assertEqual(hits[0]['chains'][0]['entry']['type'], 'GRAPHQL')

    def test_strawberry_field_argument_reaches_sink(self):
        facts = self.project_facts(files={
            'gql2.py': (
                'import strawberry\n'
                'import sqlite3\n'
                '\n'
                'conn = sqlite3.connect(":memory:")\n'
                'cursor = conn.cursor()\n'
                '\n'
                '@strawberry.type\n'
                'class Query:\n'
                '    @strawberry.field\n'
                '    def user(self, info: strawberry.Info, name: str) -> str:\n'
                "        cursor.execute('SELECT * FROM users WHERE name=' + name)\n"
                "        return 'ok'\n"
            ),
        })
        hits = [f for f in facts['findings'] if f['verdict'] == 'PROVEN']
        self.assertTrue(hits, 'strawberry field 参数未检出')

    def test_celery_task_payload_reaches_sink(self):
        facts = self.project_facts(files={
            'tasks.py': (
                'import os\n'
                'from celery import Celery\n'
                '\n'
                'app = Celery(__name__)\n'
                '\n'
                '@app.task\n'
                'def render(path):\n'
                "    return os.popen('cat ' + path).read()\n"
            ),
        })
        hits = [f for f in facts['findings'] if f['verdict'] == 'PROVEN']
        self.assertTrue(hits, 'celery 任务载荷未检出')
        self.assertEqual(hits[0]['chains'][0]['entry']['type'], 'CELERY_TASK')

    def test_non_celery_task_decorator_is_not_entry(self):
        facts = self.project_facts(files={
            'fake.py': (
                'import os\n'
                '\n'
                'def task(fn):\n'
                '    return fn\n'
                '\n'
                '@task\n'
                'def render(path):\n'
                "    return os.popen('cat ' + path).read()\n"
            ),
        })
        hits = [f for f in facts['findings'] if f['verdict'] in ('PROVEN', 'CANDIDATE')]
        self.assertEqual(hits, [], '无 celery 信号时 task 装饰器不得当任务入口')

    def test_django_view_marking_narrowed(self):
        facts = self.project_facts(files={
            'views.py': (
                'import os\n'
                'from django.http import HttpResponse\n'
                '\n'
                'def view_ok(request):\n'
                "    return HttpResponse(os.popen('echo ' + request.GET['q']).read())\n"
                '\n'
                'def _helper(request, name):\n'
                '    return name\n'
            ),
        })
        paths = {(r['method'], r['path'], r['handlerLogicalId']) for r in facts['routes']}
        self.assertIn(('ANY', '/', 'python:views.py#view_ok'), paths)
        # 负例：helper（下划线开头）不再被登记为 '/' 入口
        self.assertNotIn(('ANY', '/', 'python:views.py#_helper'), paths)

    def test_non_django_request_function_is_not_route(self):
        facts = self.project_facts(files={
            'plain.py': (
                'def handle(request):\n'
                '    return request\n'
            ),
        })
        self.assertEqual(facts['routes'], [], '无 django 信号时首参 request 不得登记路由')


# ---- C7：*args / **kwargs 实参绑定 ------------------------------------------

class VarargBindingCase(ProjectCase):
    FILES = {
        'm.py': (
            'import os\n'
            'from flask import request\n'
            '\n'
            'def runner(*cmd):\n'
            "    return os.popen(' '.join(cmd)).read()\n"
            '\n'
            'def opts_runner(**opts):\n'
            "    return os.popen(opts['cmd']).read()\n"
            '\n'
            'def both(*cmd, **opts):\n'
            "    return os.popen(opts.get('tail', cmd[0])).read()\n"
            '\n'
            'def fixed(a, b):\n'
            '    return os.popen(a).read()\n'
            '\n'
            'def h_args():\n'
            "    return runner('echo', request.args.get('x'))\n"
            '\n'
            'def h_kwargs():\n'
            "    return opts_runner(cmd=request.args.get('y'))\n"
            '\n'
            'def h_overflow_kwargs():\n'
            "    return both('echo', tail=request.args.get('z'))\n"
            '\n'
            'def h_no_vararg():\n'
            "    return fixed('ls', request.args.get('w'))\n"
        ),
    }

    def test_extra_positional_reaches_vararg(self):
        facts = self.project_facts()
        lines = {f['line'] for f in facts['findings'] if f['verdict'] == 'PROVEN'}
        self.assertIn(5, lines, '*args 形参未接收溢出位置实参')

    def test_extra_keyword_reaches_kwarg(self):
        facts = self.project_facts()
        lines = {f['line'] for f in facts['findings'] if f['verdict'] == 'PROVEN'}
        self.assertIn(8, lines, '**kwargs 形参未接收关键字实参')
        self.assertIn(11, lines, '**kwargs 未接收未知关键字实参')

    def test_no_vararg_no_binding(self):
        facts = self.project_facts()
        lines = {f['line'] for f in facts['findings']}
        self.assertNotIn(13, lines, '固定形参函数不得接收第 3 个位置实参')


# ---- C8：相对导入 / 星号导入 / 函数级 import --------------------------------

class ImportResolutionCase(ProjectCase):
    FILES = {
        'pkg/__init__.py': '',
        'pkg/helpers.py': (
            'import os\n'
            '\n'
            'def run_cmd(v):\n'
            "    return os.popen('echo ' + v).read()\n"
        ),
        'pkg/runner.py': (
            'from .helpers import run_cmd\n'
            '\n'
            'def via_relative(v):\n'
            '    return run_cmd(v)\n'
        ),
        'pkg/star.py': (
            'import os\n'
            'from .helpers import *\n'
            '\n'
            'def via_star(v):\n'
            '    return run_cmd(v)\n'
        ),
        'app.py': (
            'from flask import request\n'
            'from pkg.runner import via_relative\n'
            'from pkg.star import via_star\n'
            '\n'
            'def h1():\n'
            "    return via_relative(request.args.get('a'))\n"
            '\n'
            'def h2():\n'
            "    return via_star(request.args.get('b'))\n"
        ),
    }

    def test_relative_from_import_resolves(self):
        facts = self.project_facts()
        calls = {c['calleeLogicalId'] for c in facts['calls']}
        self.assertIn('python:pkg/helpers.py#run_cmd', calls)

    def test_star_import_unique_name_resolves(self):
        facts = self.project_facts()
        calls = {c['calleeLogicalId'] for c in facts['calls']}
        self.assertIn('python:pkg/helpers.py#run_cmd', calls)
        hits = [f for f in facts['findings'] if f['verdict'] == 'PROVEN']
        self.assertTrue(hits, '相对/星号导入链未出 finding')

    def test_function_level_import_registered(self):
        analysis, errors = analyze_file('m.py', (
            'def fn():\n'
            "    import os\n"
            "    return os.popen('ls').read()\n"
        ), {})
        self.assertEqual(errors, [])
        self.assertIn('os', analysis.imports)


# ---- C9：属性写 / 下标写 / async for / async with ---------------------------

class HeapWriteReadCase(unittest.TestCase):
    SOURCE = (
        'import os\n'
        'from flask import request\n'
        '\n'
        'class Repo:\n'
        '    def __init__(self):\n'
        '        self.cached = None\n'
        '\n'
        '    def attr_flow(self):\n'
        "        self.cached = request.args.get('q')\n"
        "        return os.popen('echo ' + self.cached).read()\n"
        '\n'
        '    def dict_flow(self):\n'
        "        self.parts['k'] = request.args.get('k')\n"
        "        return os.popen('cat ' + self.parts['k']).read()\n"
        '\n'
        'async def loop_flow(resp):\n'
        '    async for chunk in request.args.getlist("s"):\n'
        '        os.popen(chunk)\n'
        '\n'
        'def with_flow():\n'
        "    with request.args.get('f') as fh:\n"
        '        os.popen(fh.read())\n'
        '\n'
        '    async with request.args.get("g") as gh:\n'
        '        os.popen(gh)\n'
    )

    def _findings(self):
        analysis, errors = analyze_file('m.py', self.SOURCE, {})
        self.assertEqual(errors, [])
        return analysis.findings

    def test_attribute_write_then_read_propagates(self):
        lines = {f['line'] for f in self._findings() if f['verdict'] == 'PROVEN'}
        self.assertIn(10, lines, 'self.x 写后读未传播')

    def test_subscript_write_then_read_propagates(self):
        lines = {f['line'] for f in self._findings() if f['verdict'] == 'PROVEN'}
        self.assertIn(14, lines, "d['k'] 写后读未传播")

    def test_async_for_target_bound(self):
        lines = {f['line'] for f in self._findings() if f['verdict'] == 'PROVEN'}
        self.assertIn(18, lines, 'async for 循环目标未绑定')

    def test_with_and_async_with_binding(self):
        lines = {f['line'] for f in self._findings() if f['verdict'] == 'PROVEN'}
        self.assertIn(22, lines, 'with as 目标未绑定')
        self.assertIn(25, lines, 'async with as 目标未绑定')


# ---- C10：sanitizer 证据保留（SANITIZED verdict，不静默丢弃）----------------

class SanitizerEvidenceCase(ProjectCase):
    FILES = {
        'm.py': (
            'import html\n'
            'import os\n'
            'from flask import request\n'
            '\n'
            'def escape_flow():\n'
            "    who = request.args.get('who')\n"
            '    safe = html.escape(who)\n'
            "    return os.popen('echo ' + safe).read()\n"
            '\n'
            'def raw_flow():\n'
            "    return os.popen('echo ' + request.args.get('raw')).read()\n"
        ),
    }

    def test_engine_emits_sanitized_verdict_with_sanitizer_step(self):
        root = write_project(self.FILES)
        try:
            files, _, _ = collect_python_files(root)
            entries = [(rel, open(os.path.join(root, rel)).read(), False) for rel in files]
            analyses, errors = analyze_files(entries, {})
            findings = [f for a in analyses for f in a.findings]
            sanitized = [f for f in findings if f['verdict'] == 'SANITIZED']
            self.assertEqual(len(sanitized), 1, '净化证据未保留: %s' % [(f['verdict'], f['line']) for f in findings])
            self.assertEqual(sanitized[0]['line'], 8)
            self.assertEqual(sanitized[0]['sanitizers'][0]['name'], 'html.escape')
            kinds = [s['kind'] for s in sanitized[0]['trace']]
            self.assertIn('sanitizer', kinds)
            self.assertEqual(kinds[-1], 'sink')
        finally:
            shutil.rmtree(root, ignore_errors=True)

    def test_facts_keep_sanitized_evidence_out_of_findings(self):
        facts = self.project_facts()
        # 平台口径：SANITIZED 不算报告 → facts.findings 不含；证据在 sanitizedEvidence
        self.assertEqual([f for f in facts['findings'] if f['verdict'] == 'SANITIZED'], [])
        evidence = facts.get('sanitizedEvidence') or []
        self.assertEqual(len(evidence), 1)
        self.assertEqual(evidence[0]['verdict'], 'SANITIZED')
        self.assertEqual(evidence[0]['sanitizers'][0]['name'], 'html.escape')
        raw = [f for f in facts['findings'] if f['file'] == 'm.py' and f['line'] == 11]
        self.assertTrue(raw and raw[0]['verdict'] == 'PROVEN', '未净化流必须 PROVEN')


# ---- D11：candidateSinkMethods 仅探索优先级，绝不据此产 finding --------------

class CandidateSinkCase(ProjectCase):
    FILES = {
        'm.py': (
            'import os\n'
            'from flask import request\n'
            '\n'
            'def sink_like_helper(v):\n'
            '    return v\n'                       # 名字像候选 sink，但无危险调用
            '\n'
            'def real_sink(v):\n'
            "    return os.popen(v).read()\n"
            '\n'
            'def handler():\n'
            "    return real_sink(request.args.get('x'))\n"
        ),
    }

    def test_candidates_do_not_fabricate_findings(self):
        base = self.project_facts({})
        with_c = self.project_facts({'candidateSinkMethods': ['sink_like_helper', 'real_sink']})
        base_keys = sorted((f['ruleCode'], f['file'], f['line'], f['verdict'])
                           for f in base['findings'])
        c_keys = sorted((f['ruleCode'], f['file'], f['line'], f['verdict'])
                        for f in with_c['findings'])
        self.assertEqual(base_keys, c_keys, '候选名改变了 findings（只允许探索优先级）')

    def test_candidate_hints_recorded(self):
        facts = self.project_facts({'candidateSinkMethods': ['real_sink']})
        self.assertEqual(facts['hints']['candidateSinkMethods'], 1)
        self.assertEqual(facts['hints']['candidateSinkUse'], 'exploration-priority-only')
        facts_empty = self.project_facts({})
        self.assertEqual(facts_empty['hints']['candidateSinkMethods'], 0)

    def test_candidates_accepted_over_cli_shape(self):
        facts = analyze_project(write_project(self.FILES), {'candidateSinkMethods': ['real_sink']})
        self.assertEqual(facts['hints']['candidateSinkMethods'], 1)


# ---- D12：第三方目录：不产 finding，符号参与解析 ----------------------------

class ThirdPartyCase(unittest.TestCase):
    FILES = {
        'app.py': (
            'import os\n'
            'from flask import request\n'
            'from legitlib import execute_job\n'
            '\n'
            'def handler():\n'
            "    return execute_job(request.args.get('c'))\n"
        ),
        'vendor/lib/site-packages/legitlib.py': (
            'import os\n'
            '\n'
            'def execute_job(cmd):\n'
            '    return os.popen(cmd).read()\n'
        ),
        'tests/test_vuln.py': (
            'import os\n'
            '\n'
            'def test_it():\n'
            "    return os.popen('echo ' + os.environ.get('X')).read()\n"
        ),
    }

    def test_third_party_sink_suppressed_with_debt(self):
        root = write_project(self.FILES)
        try:
            facts = analyze_project(root, {})
            hits = [f for f in facts['findings'] if f['file'].startswith('vendor/')]
            self.assertEqual(hits, [], '第三方目录不得产 finding')
            self.assertIn('THIRD_PARTY_SINK_SUPPRESSED:vendor/lib/site-packages/legitlib.py',
                          facts['debts'])
            # 但符号进了 facts，且跨文件调用解析成功
            symbols = {s['name'] for s in facts['symbols']}
            self.assertIn('execute_job', symbols)
            calls = {c['calleeLogicalId'] for c in facts['calls']}
            self.assertIn('python:vendor/lib/site-packages/legitlib.py#execute_job', calls)
        finally:
            shutil.rmtree(root, ignore_errors=True)

    def test_tests_dir_is_project_code(self):
        root = write_project(self.FILES)
        try:
            files, tp, _ = collect_python_files(root)
            self.assertIn('tests/test_vuln.py', files)
            self.assertFalse(is_third_party_rel('tests/test_vuln.py'))
            facts = analyze_project(root, {})
            # os.environ 不是污点源——这里只验证文件被收集（symbols 存在）
            self.assertIn('test_it', {s['name'] for s in facts['symbols']})
        finally:
            shutil.rmtree(root, ignore_errors=True)

    def test_migrations_dir_is_project_code(self):
        root = write_project({
            'migrations/001_init.py': 'AUTH_TOKEN = "sk_live_51H8xQz2eZvKyLp4fC2yWq9XmTnVbGa"\n',
        })
        try:
            files, _, _ = collect_python_files(root)
            self.assertIn('migrations/001_init.py', files)
            facts = analyze_project(root, {})
            self.assertTrue(any(f['ruleCode'] == 'python-hardcoded-secret' for f in facts['findings']))
        finally:
            shutil.rmtree(root, ignore_errors=True)

    def test_collector_segments(self):
        self.assertTrue(is_third_party_rel('.venv/lib/python3.14/site-packages/x.py'))
        self.assertTrue(is_third_party_rel('venv/x.py'))
        self.assertTrue(is_third_party_rel('__pypackages__/3.14/lib/x.py'))
        self.assertTrue(is_third_party_rel('node_modules/x.py'))
        self.assertFalse(is_third_party_rel('tests/test_x.py'))
        self.assertFalse(is_third_party_rel('migrations/v2.py'))
        self.assertFalse(is_third_party_rel('app.py'))


# ---- D13 预算：步数预算超限显式留债，不静默截断 ------------------------------

class BudgetExhaustedCase(unittest.TestCase):
    SOURCE = (
        'import os\n'
        'from flask import request\n'
        '\n'
        'def a():\n'
        '    return os.popen(request.args.get("x")).read()\n'
    )

    def test_analysis_work_limit_is_explicit(self):
        from unittest.mock import patch

        class TinyBudget(taint_engine.StepBudget):
            def __init__(self, cap=taint_engine.MAX_ANALYSIS_STEPS):
                super().__init__(cap=10)

        with patch.object(taint_engine, 'StepBudget', TinyBudget):
            analyses, errors = analyze_files([('m.py', self.SOURCE, False)], {})
        joined = ' '.join(analyses[0].debts)
        self.assertIn('ANALYSIS_WORK_LIMIT', joined)
        self.assertEqual(analyses[0].findings, [])  # 超限后的结果不装作完整

    def test_normal_budget_completes(self):
        analyses, errors = analyze_files([('m.py', self.SOURCE, False)], {})
        self.assertEqual([f['verdict'] for f in analyses[0].findings], ['PROVEN'])
        self.assertEqual(analyses[0].debts, [])


# ---- facts 契约：debts / hints / 新字段的序列化 ------------------------------

class FactsContractCase(ProjectCase):
    FILES = {'m.py': 'import os\nfrom flask import request\n\ndef h():\n    return os.popen(request.args.get("x")).read()\n'}

    def test_facts_serializable_with_new_fields(self):
        facts = self.project_facts()
        json.dumps(facts, ensure_ascii=False)
        for key in ('schemaVersion', 'symbols', 'routes', 'calls', 'findings',
                    'parseErrors', 'businessRelationFacts'):
            self.assertIn(key, facts)  # 既有契约键不变
        self.assertIn('debts', facts)
        self.assertIn('hints', facts)
        self.assertIn('sanitizedEvidence', facts)
        self.assertEqual(facts['schemaVersion'], 'python-facts-v1')


# ---- 2026-12 残留收口：嵌套函数 / 过程间净化链 / 基类解析 / 摘要工作表 ----------------

class NestedFunctionCase(ProjectCase):
    """函数体内的嵌套 def：入符号表（带边界事实）、可作调用边终点，函数体在调用点内联展开。

    此前嵌套函数不进符号表，函数体只在定义点按当时环境走一遍：定义之后才拿到污点的闭包变量、
    以污点实参调用的嵌套函数，其中的 sink 直接漏报。
    """

    HEADER = 'import sqlite3\nfrom flask import request\nconn = sqlite3.connect("/tmp/x.db")\n'

    def test_nested_def_is_a_symbol_with_boundary_and_call_edge(self):
        files = {'app.py': self.HEADER + (
            '\n'
            'def handler():\n'                                           # 5
            '    name = request.args.get("name")\n'                      # 6
            '\n'
            '    def run():\n'                                           # 8
            '        return conn.execute("SELECT * FROM t WHERE a = \'" + name + "\'")\n'  # 9
            '\n'
            '    return run()\n'                                         # 11
        )}
        facts = self.project_facts(files=files)
        symbols = {s['logicalId']: s for s in facts['symbols']}
        self.assertIn('python:app.py#handler.run', symbols, '嵌套函数未入符号表')
        nested = symbols['python:app.py#handler.run']
        self.assertEqual('handler.run', nested['name'])
        encoded = files['app.py'].encode('utf-8')
        boundary = nested['sourceBoundary']
        self.assertEqual(
            'def run():\n        return conn.execute("SELECT * FROM t WHERE a = \'" + name + "\'")',
            encoded[boundary['byteStart']:boundary['byteEndExclusive']].decode('utf-8'))
        self.assertEqual(hashlib.sha256(encoded).hexdigest(), boundary['sourceSha256'])
        self.assertEqual('handler.run', boundary['qualifiedName'])
        edges = {(c['callerLogicalId'], c['calleeLogicalId']): c.get('resolution')
                 for c in facts['calls']}
        self.assertEqual('EXACT', edges.get(('python:app.py#handler', 'python:app.py#handler.run')))

    def test_closure_variable_tainted_after_the_def_is_caught_at_the_call(self):
        files = {'app.py': self.HEADER + (
            '\n'
            'def handler():\n'                                           # 5
            '    def run():\n'                                           # 6
            '        return conn.execute("SELECT * FROM t WHERE a = \'" + name + "\'")\n'  # 7
            '\n'
            '    name = request.args.get("name")\n'                      # 9
            '    return run()\n'                                         # 10
        )}
        facts = self.project_facts(files=files)
        hits = [f for f in facts['findings'] if f['line'] == 7]
        self.assertEqual([f['verdict'] for f in hits], ['PROVEN'], '定义时闭包变量还干净、调用时已污点：漏报')

    def test_nested_parameter_bound_from_tainted_argument(self):
        files = {'app.py': self.HEADER + (
            '\n'
            'def with_taint():\n'                                        # 5
            '    def run(q):\n'                                          # 6
            '        return conn.execute(q)\n'                           # 7
            '    return run("SELECT * FROM t WHERE a = \'" + request.args.get("a") + "\'")\n'  # 8
            '\n'
            'def with_constant():\n'                                     # 10
            '    def run(q):\n'                                          # 11
            '        return conn.execute(q)\n'                           # 12
            '    return run("SELECT 1")\n'                               # 13
        )}
        facts = self.project_facts(files=files)
        hits = [f for f in facts['findings'] if f['ruleCode'] == 'python-sql-injection-raw-execute']
        self.assertEqual([(f['line'], f['verdict']) for f in hits], [(7, 'PROVEN')])
        names = {s['logicalId'] for s in facts['symbols']}
        self.assertEqual({'python:app.py#with_taint.run', 'python:app.py#with_constant.run'},
                         {n for n in names if n.endswith('.run')})

    def test_nested_in_method_qualifies_under_the_method_not_the_class(self):
        files = {'app.py': self.HEADER + (
            '\n'
            'class Job:\n'                                               # 5
            '    def run(self, name):\n'                                 # 6
            '        def build():\n'                                     # 7
            '            return "SELECT * FROM t WHERE a = \'" + name + "\'"\n'  # 8
            '        return conn.execute(build())\n'                     # 9
            '\n'
            'def handler():\n'                                           # 11
            '    job = Job()\n'                                          # 12
            '    return job.run(request.args.get("a"))\n'                # 13
        )}
        facts = self.project_facts(files=files)
        symbols = {s['logicalId']: s for s in facts['symbols']}
        self.assertIn('python:app.py#Job.run.build', symbols)
        self.assertEqual('Job.run.build', symbols['python:app.py#Job.run.build']['name'])
        hits = [f for f in facts['findings'] if f['line'] == 9]
        self.assertEqual([f['verdict'] for f in hits], ['PROVEN'])
        self.assertEqual([n['logicalId'] for n in hits[0]['chains'][0]['nodes']],
                         ['python:app.py#handler', 'python:app.py#Job.run'])
        # 嵌套函数不是类成员：类的方法表里只有 run
        edges = {(c['callerLogicalId'], c['calleeLogicalId']) for c in facts['calls']}
        self.assertIn(('python:app.py#Job.run', 'python:app.py#Job.run.build'), edges)

    def test_never_called_nested_function_keeps_definition_point_analysis(self):
        files = {'app.py': self.HEADER + (
            '\n'
            'def factory():\n'                                           # 5
            '    name = request.args.get("name")\n'                      # 6
            '    def make():\n'                                          # 7
            '        return conn.execute("SELECT * FROM t WHERE a = \'" + name + "\'")\n'  # 8
            '    return make\n'                                          # 9
        )}
        facts = self.project_facts(files=files)
        hits = [f for f in facts['findings'] if f['line'] == 8]
        self.assertEqual([f['verdict'] for f in hits], ['PROVEN'],
                         '工厂返回的嵌套函数没有调用点，仍应按定义时环境分析（整改前已有，不得回退）')

    def test_recursive_nested_functions_terminate(self):
        files = {'app.py': (
            'from flask import request\n'
            '\n'
            'def handler():\n'                                           # 3
            '    def walk(parts):\n'                                     # 4
            '        if not parts:\n'                                    # 5
            '            return None\n'                                  # 6
            '        return walk(parts[1:])\n'                           # 7
            '    def even(n):\n'                                         # 8
            '        if n == 0:\n'                                       # 9
            '            return True\n'                                  # 10
            '        return odd(n - 1)\n'                                # 11
            '    def odd(n):\n'                                          # 12
            '        if n == 0:\n'                                       # 13
            '            return False\n'                                 # 14
            '        return even(n - 1)\n'                               # 15
            '    return walk([request.args.get("a")]), even(4)\n'       # 16
        )}
        started = time.time()
        facts = self.project_facts(files=files)
        self.assertLess(time.time() - started, 10, '嵌套递归未在时限内终止')
        self.assertEqual(facts['findings'], [])

    def test_local_def_shadows_module_level_function(self):
        files = {'app.py': (
            'import os\n'
            'from flask import request\n'
            '\n'
            'def run(cmd):\n'                                            # 4
            '    return os.popen(cmd).read()\n'                          # 5
            '\n'
            'def handler():\n'                                           # 7
            '    def run(cmd):\n'                                        # 8
            '        return cmd.strip()\n'                               # 9
            '    return run(request.args.get("c"))\n'                    # 10
        )}
        facts = self.project_facts(files=files)
        callees = {c['calleeLogicalId'] for c in facts['calls']
                   if c['callerLogicalId'] == 'python:app.py#handler' and c['calleeLogicalId']}
        self.assertEqual({'python:app.py#handler.run'}, callees, '局部 def 遮蔽模块级同名函数')
        self.assertEqual(facts['findings'], [], '污点没有流进模块级 run 的 sink')

    def test_nested_body_assignment_does_not_leak_into_enclosing_scope(self):
        files = {'app.py': self.HEADER + (
            '\n'
            'def handler():\n'                                           # 5
            '    def dirty():\n'                                         # 6
            '        name = request.args.get("name")\n'                  # 7
            '    dirty()\n'                                              # 8
            '    return conn.execute("SELECT * FROM t WHERE a = \'" + name + "\'")\n'  # 9
        )}
        facts = self.project_facts(files=files)
        self.assertEqual(facts['findings'], [], '嵌套函数体里的局部赋值不外泄到外层同名变量')


class InterproceduralSanitizerCase(ProjectCase):
    """被调方把形参净化后返回：调用方拿到净化标记，sink 处出 SANITIZED 证据。"""

    HEADER = 'import html\nimport os\nfrom flask import request\n\n'

    def test_sanitizing_helper_yields_sanitized_evidence(self):
        files = {'app.py': self.HEADER + (
            'def clean(value):\n'                                         # 5
            '    return html.escape(value)\n'                            # 6
            '\n'
            'def handler():\n'                                           # 8
            "    safe = clean(request.args.get('q'))\n"                  # 9
            "    return os.popen('echo ' + safe).read()\n"               # 10
        )}
        facts = self.project_facts(files=files)
        self.assertEqual(facts['findings'], [], '净化后的值不得报漏洞')
        evidence = facts['sanitizedEvidence']
        self.assertEqual([(e['line'], e['verdict']) for e in evidence], [(10, 'SANITIZED')],
                         '过程间净化链的证据丢失: %s' % evidence)
        self.assertEqual('clean -> html.escape', evidence[0]['sanitizers'][0]['name'])
        kinds = [step['kind'] for step in evidence[0]['trace']]
        self.assertIn('sanitizer', kinds)
        self.assertEqual('sink', kinds[-1])

    def test_helper_with_an_unsanitized_return_path_stays_tainted(self):
        files = {'app.py': self.HEADER + (
            'def maybe_clean(value, strict):\n'                           # 5
            '    if strict:\n'                                           # 6
            '        return html.escape(value)\n'                        # 7
            '    return value\n'                                         # 8
            '\n'
            'def handler():\n'                                           # 10
            "    out = maybe_clean(request.args.get('q'), False)\n"      # 11
            "    return os.popen('echo ' + out).read()\n"                # 12
        )}
        facts = self.project_facts(files=files)
        hits = [f for f in facts['findings'] if f['line'] == 12]
        self.assertEqual([f['verdict'] for f in hits], ['PROVEN'], '有未净化的返回路径就不能洗白')
        self.assertEqual(facts['sanitizedEvidence'], [])


class BaseClassResolutionCase(ProjectCase):
    """基类解析按派生类定义文件的 import 表还原真实类，不再只拿叶子名全项目按名猜。"""

    APP = (
        'from flask import request\n'
        '%s\n'                                                            # 2：import 行
        '\n'
        '\n'
        'class UserRepo(%s):\n'                                           # 5
        '    def save(self, name):\n'                                    # 6
        '        return self.execute("UPDATE users SET name = \'" + name + "\'")\n'  # 7
        '\n'
        '\n'
        'def update_profile():\n'                                        # 10
        '    repo = UserRepo()\n'                                        # 11
        '    return repo.save(request.args.get("name"))\n'               # 12
    )
    BASE = (
        'import sqlite3\n'
        '\n'
        'cursor = sqlite3.connect("/tmp/users.db").cursor()\n'
        '\n'
        '\n'
        'class %s:\n'                                                    # 6
        '    def execute(self, sql):\n'                                  # 7
        '        cursor.execute(sql)\n'                                  # 8
        '        return True\n'
    )

    def _assert_exact_chain(self, facts, base_file):
        hits = [f for f in facts['findings'] if f['file'] == base_file]
        self.assertEqual([(f['line'], f['verdict']) for f in hits], [(8, 'PROVEN')])
        chain = hits[0]['chains'][0]
        self.assertEqual('EXACT', chain['resolution'])
        self.assertEqual(
            ['python:app.py#update_profile', 'python:app.py#UserRepo.save',
             'python:%s#BaseRepo.execute' % base_file],
            [n['logicalId'] for n in chain['nodes']])
        edges = {(c['callerLogicalId'], c['calleeLogicalId']): c.get('resolution')
                 for c in facts['calls']}
        self.assertEqual('EXACT', edges.get(('python:app.py#UserRepo.save',
                                             'python:%s#BaseRepo.execute' % base_file)))
        # 库调用 cursor.execute 不会被「全项目唯一同名方法」兜底解析回项目方法自己：没有自环边、没有假的深度留债
        self.assertFalse(any(c['callerLogicalId'] == c['calleeLogicalId'] for c in facts['calls']),
                         [c for c in facts['calls'] if c['callerLogicalId'] == c['calleeLogicalId']])
        self.assertNotIn('CALL_DEPTH_LIMIT', ' '.join(facts.get('debts') or []))

    def test_aliased_base_import_resolves_exact(self):
        files = {'app.py': self.APP % ('from base import BaseRepo as Base', 'Base'),
                 'base.py': self.BASE % 'BaseRepo'}
        self._assert_exact_chain(self.project_facts(files=files), 'base.py')

    def test_duplicate_class_leaf_names_resolve_through_the_import(self):
        files = {'app.py': self.APP % ('from common import BaseRepo', 'BaseRepo'),
                 'common.py': self.BASE % 'BaseRepo',
                 'legacy.py': self.BASE.replace('cursor.execute(sql)', 'cursor.execute(sql, ())') % 'BaseRepo'}
        self._assert_exact_chain(self.project_facts(files=files), 'common.py')

    def test_dotted_base_expression_resolves_exact(self):
        files = {'app.py': self.APP % ('import base as base_mod', 'base_mod.BaseRepo'),
                 'base.py': self.BASE % 'BaseRepo'}
        self._assert_exact_chain(self.project_facts(files=files), 'base.py')

    def test_receiver_type_from_imported_class_is_not_confused_by_same_name(self):
        files = {
            'store_a.py': ('import os\n\nclass Repo:\n'
                           '    def save(self, v):\n'
                           "        return os.popen(v).read()\n"),     # sink 第 5 行
            'store_b.py': 'class Repo:\n    def save(self, v):\n        return v.strip()\n',
            'app.py': ('from flask import request\nfrom store_a import Repo\n\n'
                       'def handler():\n'                               # 4
                       '    repo = Repo()\n'                             # 5
                       "    return repo.save(request.args.get('x'))\n"),  # 6
        }
        facts = self.project_facts(files=files)
        edges = {(c['callerLogicalId'], c['calleeLogicalId']): c.get('resolution')
                 for c in facts['calls']}
        self.assertEqual('EXACT', edges.get(('python:app.py#handler', 'python:store_a.py#Repo.save')))
        hits = [f for f in facts['findings'] if f['file'] == 'store_a.py']
        self.assertEqual([(f['line'], f['verdict']) for f in hits], [(5, 'PROVEN')])


class TupleReturnCase(ProjectCase):
    """多值返回逐元素传播：`opts, args = getopt(sys.argv[1:])` 里 args 的污点不再断在被调方。

    此前 `return opts, args` 整体被当成无返回污点——调用被精确解析到项目内函数时，解包出来的
    目标全干净；未知函数反而按「污点入 → 污点出」保守传播。
    """

    def test_each_element_keeps_its_own_origin(self):
        files = {
            'getopt.py': (
                'def getopt(args, shortopts, longopts=[]):\n'      # 1
                '    opts = []\n'                                  # 2
                '    while args and args[0].startswith("-"):\n'    # 3
                '        args = args[1:]\n'                        # 4
                '    return opts, args\n'                          # 5
            ),
            'app.py': (
                'import getopt\n'
                'import sys\n'
                '\n'
                'def main():\n'                                    # 4
                "    opts, args = getopt.getopt(sys.argv[1:], 'e')\n"  # 5
                '    if not args:\n'                               # 6
                '        return\n'                                 # 7
                "    with open(args[0], 'rb') as handle:\n"        # 8
                '        return handle.read()\n'                   # 9
            ),
        }
        facts = self.project_facts(files=files)
        hits = [f for f in facts['findings'] if f['file'] == 'app.py']
        self.assertEqual([(f['line'], f['ruleCode'], f['verdict']) for f in hits],
                         [(8, 'python-path-traversal', 'PROVEN')],
                         '多值返回的第二个元素携带的污点丢了: %s' % [(f['file'], f['line']) for f in facts['findings']])

    def test_element_from_later_param_is_not_shadowed_by_first_element(self):
        files = {'app.py': (
            'import os\n'
            'from flask import request\n'
            '\n'
            'def split(head, tail):\n'                            # 4
            '    return head, tail\n'                             # 5
            '\n'
            'def main():\n'                                       # 7
            "    name, rest = split('x', request.args.get('q'))\n"  # 8
            "    return os.popen('echo ' + rest).read()\n"         # 9
        )}
        facts = self.project_facts(files=files)
        hits = [f for f in facts['findings'] if f['line'] == 9]
        self.assertEqual([f['verdict'] for f in hits], ['PROVEN'])

    def test_list_literal_argument_is_not_tainted_as_a_whole(self):
        files = {'app.py': (
            'import subprocess\n'
            'from flask import request\n'
            '\n'
            'def run():\n'                                        # 4
            "    host = request.args.get('host')\n"               # 5
            "    return subprocess.run(['ping', '-c', '1', host], capture_output=True)\n"  # 6
        )}
        facts = self.project_facts(files=files)
        self.assertEqual(facts['findings'], [], '列表实参里的单个 argv 元素带污点不是命令注入')


class SummaryWorklistCase(ProjectCase):
    """摘要不动点按工作表推进：调用方在调用链上同轮传播，线性长链不再因排序触顶 16 轮。"""

    def _files(self, hops):
        chain = ['def f1(v):\n    return f2(v + "x")\n']
        for i in range(2, hops + 1):
            chain.append('def f%d(v):\n    return f%d(v + "x")\n' % (i, i + 1))
        chain.append('def f%d(v):\n    return os.popen(v).read()\n' % (hops + 1))
        return {'deep.py': 'import os\nfrom flask import request\n\n' + '\n'.join(chain) +
                '\ndef entry():\n    return f1(request.args.get("d"))\n'}

    def test_long_linear_chain_converges_without_fixed_point_debt(self):
        facts = self.project_facts(files=self._files(30))
        debts = ' '.join(facts.get('debts') or [])
        self.assertNotIn('SUMMARY_FIXED_POINT_LIMIT', debts, '排序造成的假触顶: %s' % debts)
        self.assertIn('CALL_DEPTH_LIMIT', debts)   # 30 跳确实超过 maxCallDepth：真实跳数上限照旧留债
        self.assertEqual(facts['findings'], [])

    def test_chain_within_depth_is_found_end_to_end(self):
        facts = self.project_facts(files=self._files(7))   # entry→f1…→f8 共 8 跳
        hits = [f for f in facts['findings'] if f['file'] == 'deep.py']
        self.assertEqual([f['verdict'] for f in hits], ['PROVEN'])
        self.assertEqual(len(hits[0]['chains'][0]['nodes']), 9)
        self.assertEqual(facts.get('debts'), [])


if __name__ == '__main__':
    unittest.main()
