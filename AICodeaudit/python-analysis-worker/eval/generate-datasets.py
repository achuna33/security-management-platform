#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Python 引擎基准语料生成器（TODO-201，docs/各语言引擎污点分析增强方案.md §3.1）。

用法：cd python-analysis-worker/eval && python3 generate-datasets.py
产出：datasets/<sample-id>/code.py + label.json（确定性枚举——序即种子）。

规则面对齐 python worker 内建污点引擎（src/rules/sinks.py，14 规则中的 11 条 TAINT 规则；
3 条 PATTERN 规则刻意不产靶点——safe 例不得含硬编码密钥/弱哈希/DEBUG）。

与 Go/Node 生成器的差异化（Python 轨的价值所在）：
- 源形态矩阵 6 种，直接守护 2026-11-03 修复（调研 §10-2）——FastAPI 参数注入
  （fastapi-param）、import 别名归一（flask-alias）、Request 载体形参（fastapi-request）；
- 类目-源兼容矩阵：sink 框架绑定的类目（xss 仅 flask 系、open-redirect 仅 flask/django）
  只生成兼容源，不制造语料性 fn。
"""
import json
import os
import shutil

HERE = os.path.dirname(os.path.abspath(__file__))
OUT_DIR = os.path.join(HERE, 'datasets')
GENERATOR_ID = 'python-generate-datasets@v1'

# ---- 源形态（6 种；decl 为源声明，handler_sig 为入口签名，extra_imports 为骨架补充）----
SOURCES = [
    {
        'id': 'fa',  # flask-args
        'decl': "    user_input = request.args.get('id')",
        'imports': ['from flask import Flask, request'],
        'scaffold': 'flask',
    },
    {
        'id': 'fal',  # flask-alias：from flask import request as req（别名归一守护）
        'decl': "    user_input = req.args.get('id')",
        'imports': ['from flask import Flask', 'from flask import request as req'],
        'scaffold': 'flask',
    },
    {
        'id': 'fj',  # flask-json：request.get_json()（HTTP_BODY 档）
        'decl': "    user_input = request.get_json().get('id')",
        'imports': ['from flask import Flask, request'],
        'scaffold': 'flask',
    },
    {
        'id': 'dg',  # django-get：约定视图首参 request（无装饰器 handler）
        'decl': "    user_input = request.GET.get('id')",
        'imports': ['from django.http import HttpResponse'],
        'scaffold': 'django',
    },
    {
        'id': 'fr',  # fastapi-request：Request 载体形参（req 别名归一 + query_params 前缀）
        'decl': "    user_input = request.query_params.get('id')",
        'imports': ['from fastapi import FastAPI, Request'],
        'scaffold': 'fastapi-req',
    },
    {
        'id': 'fra',  # fastapi-request-await：异步方法源形态（TODO-207/Y1 守护——expr_Await 透传，
        # 修复前 `raw = await request.body()` 的源污点在未知表达式分支被丢弃）
        'decl': "    user_input = (await request.body()).decode()",
        'imports': ['from fastapi import FastAPI, Request'],
        'scaffold': 'fastapi-req',
    },
    {
        'id': 'fp',  # fastapi-param：参数注入（q: str 形参直接播种——2026-11-03 修复守护）
        'decl': '    user_input = q',
        'imports': ['from fastapi import FastAPI'],
        'scaffold': 'fastapi-param',
    },
]
SOURCE_BY_ID = {s['id']: s for s in SOURCES}
FLASK_ONLY = ['fa', 'fal', 'fj']
FLASK_DJANGO = ['fa', 'fal', 'fj', 'dg']
ALL_SOURCES = [s['id'] for s in SOURCES]

# ---- 类目 × vuln/safe 形态（sink snippet 为框架无关 Python 调用；xss/open-redirect 例外）----
CATEGORIES = [
    {
        'cat': 'sqli', 'expect': 'SQL 拼接（python-sql-injection-raw-execute / -sqlalchemy-text）',
        'vuln': [
            "cursor.execute(\"SELECT * FROM users WHERE id='\" + user_input + \"'\")",
            "db.execute(text('SELECT * FROM users WHERE id=' + user_input))",
        ],
        'safe': [
            "cursor.execute('SELECT * FROM users WHERE id=%s', (user_input,))",
            "cursor.execute('SELECT * FROM users WHERE id=42')",
        ],
        'sources': ALL_SOURCES,
    },
    {
        'cat': 'cmdi', 'expect': '命令拼接（python-command-injection）',
        'vuln': [
            "os.system('ping -c 1 ' + user_input)",
            "subprocess.run('ls ' + user_input, shell=True)",
        ],
        'safe': [
            "os.system('ping -c 1 ' + shlex.quote(user_input))",
            "subprocess.run(['ls', '-la'])",
        ],
        'sources': ALL_SOURCES,
    },
    {
        'cat': 'codei', 'expect': '动态代码执行（python-code-execution）',
        'vuln': [
            'result = eval(user_input)',
            'exec(user_input)',
        ],
        'safe': [
            "result = eval('1 + 1')",
            "total = int(user_input)",
        ],
        'sources': ALL_SOURCES,
    },
    {
        'cat': 'pathtraver', 'expect': '路径拼接（python-path-traversal）',
        'vuln': [
            "content = open('/data/' + user_input).read()",
            "entries = os.listdir('/data/' + user_input)",
        ],
        'safe': [
            "content = open('/data/static/known.txt').read()",
            "content = open('/data/' + os.path.basename(user_input)).read()",
        ],
        'sources': ALL_SOURCES,
    },
    {
        'cat': 'deser-pickle', 'expect': 'pickle 反序列化（python-pickle-deserialization）',
        'vuln': [
            'data = pickle.loads(user_input)',
        ],
        # pickle 调用即 CANDIDATE（constant_ok）无安全调用形态——safe 用 json 替代 API 形态
        'safe': [
            'data = json.loads(user_input)',
            'data = json.loads(\'{"k": 1}\')',
        ],
        'sources': ALL_SOURCES,
    },
    {
        'cat': 'deser-yaml', 'expect': 'yaml 反序列化（python-yaml-deserialization）',
        'vuln': [
            'data = yaml.load(user_input)',
        ],
        'safe': [
            'data = yaml.load(user_input, Loader=yaml.SafeLoader)',
            "data = json.loads('{\"k\": 1}')",
        ],
        'sources': ALL_SOURCES,
    },
    {
        'cat': 'ssrf', 'expect': '用户控 URL（python-ssrf）',
        'vuln': [
            'resp = requests.get(user_input)',
            'resp = urllib.request.urlopen(user_input)',
        ],
        'safe': [
            "resp = requests.get('https://api.internal.example.com/v1')",
            "resp = urllib.request.urlopen('https://api.internal.example.com/v1')",
        ],
        'sources': ALL_SOURCES,
    },
    {
        'cat': 'xss', 'expect': '模板 raw 输出（python-xss-template）',
        'vuln': [
            "return render_template_string('<h1>' + user_input + '</h1>')",
        ],
        'safe': [
            "return render_template_string('<h1>' + html.escape(user_input) + '</h1>')",
            "return render_template_string('<h1>hello</h1>')",
        ],
        'sources': FLASK_ONLY,  # render_template_string 为 flask 专属 sink
    },
    {
        'cat': 'open-redirect', 'expect': '用户控重定向（python-open-redirect）',
        'vuln': [
            'return redirect(user_input)',
        ],
        'safe': [
            "return redirect('/home')",
            "return redirect('/item/' + str(int(user_input)))",
        ],
        'sources': FLASK_DJANGO,  # fastapi 无 redirect sink（RedirectResponse 未建模）——能力边界，语料不制造
    },
]

# ---- 暂缓形态靶点（TODO-202，方案 §3.3：语料先行解冻——只落靶点不动引擎）----
# 三形态（WebSocket/GraphQL/gRPC）当前引擎零覆盖：ws.receive/receive_text/resolver 参数/
# servicer request.* 均不在 TAINT_SOURCE_PREFIXES，预测全 fn（"有靶点没引擎"状态如实落档）；
# 引擎覆盖归 P4 解冻批，届时同语料复跑对账 recall 增量后翻 countsTowardMetrics=true 进主指标。
# 每形态 2 vuln（两框架/两 servicer 形态）+ 2 safe（safe 例不受源缺失影响：引擎不报即 tn）。
CUSTOM_CATEGORIES = [
    {
        'cat': 'websocket',
        'expect': 'WebSocket 消息源 → sink（暂缓形态靶点：flask-sock / FastAPI WebSocket）',
        'samples': [
            ('flasksock-vuln', True, '''\
# 生成样本 {gid}|websocket/flasksock-vuln|vulnerable
from flask import Flask
from flask_sock import Sock
import sqlite3

app = Flask(__name__)
sock = Sock(app)
conn = sqlite3.connect(':memory:')
cursor = conn.cursor()


@sock.route('/ws')
def ws(ws):
    data = ws.receive()
    cursor.execute('SELECT * FROM users WHERE name=' + data)
    ws.send('ok')
'''),
            ('fastapi-ws-vuln', True, '''\
# 生成样本 {gid}|websocket/fastapi-ws-vuln|vulnerable
from fastapi import FastAPI, WebSocket
import sqlite3

app = FastAPI()
conn = sqlite3.connect(':memory:')
cursor = conn.cursor()


@app.websocket('/ws')
async def ws(websocket: WebSocket):
    await websocket.accept()
    data = await websocket.receive_text()
    cursor.execute('SELECT * FROM users WHERE name=' + data)
    await websocket.send_text('ok')
'''),
            ('flasksock-safe-param', False, '''\
# 生成样本 {gid}|websocket/flasksock-safe-param|safe
from flask import Flask
from flask_sock import Sock
import sqlite3

app = Flask(__name__)
sock = Sock(app)
conn = sqlite3.connect(':memory:')
cursor = conn.cursor()


@sock.route('/ws')
def ws(ws):
    data = ws.receive()
    cursor.execute('SELECT * FROM users WHERE name=%s', (data,))
    ws.send('ok')
'''),
            ('fastapi-ws-safe-int', False, '''\
# 生成样本 {gid}|websocket/fastapi-ws-safe-int|safe
from fastapi import FastAPI, WebSocket
import sqlite3

app = FastAPI()
conn = sqlite3.connect(':memory:')
cursor = conn.cursor()


@app.websocket('/ws')
async def ws(websocket: WebSocket):
    await websocket.accept()
    data = await websocket.receive_text()
    cursor.execute('SELECT * FROM users WHERE id=%d' % int(data))
    await websocket.send_text('ok')
'''),
        ],
    },
    {
        'cat': 'graphql',
        'expect': 'GraphQL resolver 参数源 → sink（暂缓形态靶点：strawberry / graphene）',
        'samples': [
            ('strawberry-vuln', True, '''\
# 生成样本 {gid}|graphql/strawberry-vuln|vulnerable
import strawberry
import sqlite3

conn = sqlite3.connect(':memory:')
cursor = conn.cursor()


@strawberry.type
class Query:
    @strawberry.field
    def user(self, info: strawberry.Info, name: str) -> str:
        cursor.execute('SELECT * FROM users WHERE name=' + name)
        return 'ok'


schema = strawberry.Schema(Query)
'''),
            ('graphene-vuln', True, '''\
# 生成样本 {gid}|graphql/graphene-vuln|vulnerable
import graphene
import sqlite3

conn = sqlite3.connect(':memory:')
cursor = conn.cursor()


class Query(graphene.ObjectType):
    user = graphene.String(name=graphene.String())

    def resolve_user(self, info, name):
        cursor.execute('SELECT * FROM users WHERE name=' + name)
        return 'ok'


schema = graphene.Schema(query=Query)
'''),
            ('strawberry-safe-param', False, '''\
# 生成样本 {gid}|graphql/strawberry-safe-param|safe
import strawberry
import sqlite3

conn = sqlite3.connect(':memory:')
cursor = conn.cursor()


@strawberry.type
class Query:
    @strawberry.field
    def user(self, info: strawberry.Info, name: str) -> str:
        cursor.execute('SELECT * FROM users WHERE name=%s', (name,))
        return 'ok'


schema = strawberry.Schema(Query)
'''),
            ('graphene-safe-int', False, '''\
# 生成样本 {gid}|graphql/graphene-safe-int|safe
import graphene
import sqlite3

conn = sqlite3.connect(':memory:')
cursor = conn.cursor()


class Query(graphene.ObjectType):
    user = graphene.String(name=graphene.String())

    def resolve_user(self, info, name):
        cursor.execute('SELECT * FROM users WHERE id=%d' % int(name))
        return 'ok'


schema = graphene.Schema(query=Query)
'''),
        ],
    },
    {
        'cat': 'grpc',
        'expect': 'gRPC servicer 请求源 → sink（暂缓形态靶点：sync / aio servicer）',
        'samples': [
            ('grpc-sync-vuln', True, '''\
# 生成样本 {gid}|grpc/grpc-sync-vuln|vulnerable
import sqlite3
import item_pb2
import item_pb2_grpc

conn = sqlite3.connect(':memory:')
cursor = conn.cursor()


class ItemServicer(item_pb2_grpc.ItemServicer):

    def GetItem(self, request, context):
        cursor.execute('SELECT * FROM items WHERE id=' + request.item_id)
        return item_pb2.ItemReply(name='ok')
'''),
            ('grpc-aio-vuln', True, '''\
# 生成样本 {gid}|grpc/grpc-aio-vuln|vulnerable
import sqlite3
import item_pb2
import item_pb2_grpc

conn = sqlite3.connect(':memory:')
cursor = conn.cursor()


class ItemServicer(item_pb2_grpc.ItemServicer):

    async def GetItem(self, request, context):
        cursor.execute('SELECT * FROM items WHERE id=' + request.item_id)
        return item_pb2.ItemReply(name='ok')
'''),
            ('grpc-safe-param', False, '''\
# 生成样本 {gid}|grpc/grpc-safe-param|safe
import sqlite3
import item_pb2
import item_pb2_grpc

conn = sqlite3.connect(':memory:')
cursor = conn.cursor()


class ItemServicer(item_pb2_grpc.ItemServicer):

    def GetItem(self, request, context):
        cursor.execute('SELECT * FROM items WHERE id=%s', (request.item_id,))
        return item_pb2.ItemReply(name='ok')
'''),
            ('grpc-safe-int', False, '''\
# 生成样本 {gid}|grpc/grpc-safe-int|safe
import sqlite3
import item_pb2
import item_pb2_grpc

conn = sqlite3.connect(':memory:')
cursor = conn.cursor()


class ItemServicer(item_pb2_grpc.ItemServicer):

    def GetItem(self, request, context):
        cursor.execute('SELECT * FROM items WHERE id=%d' % int(request.item_id))
        return item_pb2.ItemReply(name='ok')
'''),
        ],
    },
]


def sink_imports(snippet, scaffold):
    """按 snippet 内容补 import（骨架 import 之外的 sink 依赖）。"""
    imports = []
    if 'os.' in snippet:
        imports.append('import os')
    if 'os.path' in snippet:
        imports.append('import os.path')
    if 'subprocess.' in snippet:
        imports.append('import subprocess')
    if 'shlex.' in snippet:
        imports.append('import shlex')
    if 'shutil.' in snippet:
        imports.append('import shutil')
    if 'sqlite3' in snippet or 'cursor.' in snippet:
        imports.append('import sqlite3')
    if 'text(' in snippet:
        imports.append('from sqlalchemy import text')
    if 'pickle.' in snippet:
        imports.append('import pickle')
    if 'yaml.' in snippet:
        imports.append('import yaml')
    if 'json.' in snippet:
        imports.append('import json')
    if 'requests.' in snippet:
        imports.append('import requests')
    if 'urllib.' in snippet:
        imports.append('import urllib.request')
    if 'html.' in snippet:
        imports.append('import html')
    if scaffold == 'flask':
        if 'render_template_string' in snippet:
            imports.append('from flask import render_template_string')
        if 'redirect(' in snippet:
            imports.append('from flask import redirect')
    if scaffold == 'django' and 'redirect(' in snippet:
        imports.append('from django.shortcuts import redirect')
    return imports


def build_code(cat_name, sub, source, snippet, vulnerable):
    """按源形态骨架 × sink snippet 组装样本。"""
    scaffold = source['scaffold']
    header = '# 生成样本 %s|%s/%s|%s\n' % (
        GENERATOR_ID, cat_name, sub, 'vulnerable' if vulnerable else 'safe')
    imports = list(source['imports']) + sink_imports(snippet, scaffold)

    module_body = []
    if 'cursor.' in snippet:
        module_body.append('conn = sqlite3.connect(\':memory:\')')
        module_body.append('cursor = conn.cursor()')
    if 'db.execute' in snippet:
        module_body.append('class _Db(object):\n    pass\n\n\ndb = _Db()')

    if scaffold == 'flask':
        body = (
            '@app.route(\'/t\')\n'
            'def t():\n'
            + source['decl'] + '\n'
            '    ' + snippet + '\n'
            '    return \'ok\'\n'
        )
        prefix = 'app = Flask(__name__)\n\n\n'
    elif scaffold == 'django':
        body = (
            'def t(request):\n'
            + source['decl'] + '\n'
            '    ' + snippet + '\n'
            '    return HttpResponse(\'ok\')\n'
        )
        prefix = ''
    elif scaffold == 'fastapi-req':
        # await 源形态（fra）须 async handler——decl 含 await 时骨架 async 化
        is_async = 'await' in source['decl']
        body = (
            ('@app.get(\'/t\')\n'
             'async def t(request: Request):\n'
             + source['decl'] + '\n'
             '    ' + snippet + '\n'
             '    return {\'ok\': True}\n') if is_async else
            ('@app.get(\'/t\')\n'
             'def t(request: Request):\n'
             + source['decl'] + '\n'
             '    ' + snippet + '\n'
             '    return {\'ok\': True}\n')
        )
        prefix = 'app = FastAPI()\n\n\n'
    else:  # fastapi-param
        body = (
            '@app.get(\'/t\')\n'
            'def t(q: str = None):\n'
            + source['decl'] + '\n'
            '    ' + snippet + '\n'
            '    return {\'ok\': True}\n'
        )
        prefix = 'app = FastAPI()\n\n\n'

    parts = [header]
    for imp in imports:
        parts.append(imp + '\n')
    if module_body:
        parts.append('\n')
        parts.append('\n'.join(module_body) + '\n')
    parts.append('\n')
    parts.append(prefix)
    parts.append(body)
    return ''.join(parts)


def write_sample(out_dir, sample_id, code, cat, vulnerable, expect, counts_toward_metrics=True):
    d = os.path.join(out_dir, sample_id)
    os.makedirs(d)
    with open(os.path.join(d, 'code.py'), 'w') as f:
        f.write(code)
    label = {
        'sampleId': sample_id,
        'countsTowardMetrics': counts_toward_metrics,
        'category': cat,
        'vulnerable': vulnerable,
        'expectedFinding': expect if vulnerable else '',
        'generatedBy': GENERATOR_ID,
    }
    with open(os.path.join(d, 'label.json'), 'w') as f:
        f.write(json.dumps(label, indent=2) + '\n')


def main():
    if os.path.isdir(OUT_DIR):
        shutil.rmtree(OUT_DIR)
    os.makedirs(OUT_DIR)
    total = 0
    per_cat = {}
    for c in CATEGORIES:
        vuln_n = 0
        for vi, snippet in enumerate(c['vuln']):
            for sid in c['sources']:
                source = SOURCE_BY_ID[sid]
                sample_id = '%s-v%02d-%s' % (c['cat'], vi + 1, sid)
                code = build_code(c['cat'], 'vuln%d/%s' % (vi + 1, sid), source, snippet, True)
                write_sample(OUT_DIR, sample_id, code, c['cat'], True, c['expect'])
                total += 1
                vuln_n += 1
        safe_n = 0
        for si, snippet in enumerate(c['safe']):
            source = SOURCE_BY_ID['fa']  # safe 例统一 flask-args 源（源存在但 sink 安全）
            sample_id = '%s-safe%02d' % (c['cat'], si + 1)
            code = build_code(c['cat'], 'safe%d' % (si + 1), source, snippet, False)
            write_sample(OUT_DIR, sample_id, code, c['cat'], False, c['expect'])
            total += 1
            safe_n += 1
        per_cat[c['cat']] = (vuln_n, safe_n)
    # 暂缓形态靶点（TODO-202）：countsTowardMetrics=False——Runner 落 pendingCategories 不进主指标
    pending_total = 0
    for c in CUSTOM_CATEGORIES:
        vuln_n = safe_n = 0
        for sample_id, vulnerable, template in c['samples']:
            code = template.replace('{gid}', GENERATOR_ID)
            write_sample(OUT_DIR, '%s-%s' % (c['cat'], sample_id), code, c['cat'],
                         vulnerable, c['expect'], counts_toward_metrics=False)
            if vulnerable:
                vuln_n += 1
            else:
                safe_n += 1
            pending_total += 1
        per_cat['%s (pending)' % c['cat']] = (vuln_n, safe_n)
    total += pending_total
    print('generated %d samples -> %s (pending targets: %d)' % (total, OUT_DIR, pending_total))
    for cat, (v, s) in per_cat.items():
        print('  %-20s vuln=%2d safe=%d' % (cat, v, s))


if __name__ == '__main__':
    main()
