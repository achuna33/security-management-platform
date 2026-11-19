# PYTHON_SAST worker HTTP 服务：worker-v1 契约（对齐 node-analysis-worker/src/server.js）。
# 并发闸 MAX_CONCURRENT/QUEUE_CAP；run 日志环形缓冲（/logs fail-closed）；X-Worker-Token 鉴权。
# Inspect SPI（ast-dump/symbol-at）对齐 go-analysis-worker：独立并发闸、同步端点。
from __future__ import annotations

import hmac
import json
import os
import re
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .heartbeat import create_heartbeat, ENGINE_CODE
from .inspect import MAX_SOURCE_BYTES as INSPECT_MAX_SOURCE_BYTES, MAX_DUMP_CONCURRENCY, ast_dump, symbol_at
from .pipeline import analyze_project

MAX_CONCURRENT = 2
QUEUE_CAP = 64
MAX_LOG_LINES = 2000
MAX_LOG_BYTES = 256 * 1024
MAX_BODY_BYTES = 10 * 1024 * 1024

RUN_ID_RE = re.compile(r'[^A-Za-z0-9._-]')

TERMINAL_STATES = ('COMPLETED', 'FAILED', 'CANCELLED')


class RunStore(object):
    def __init__(self):
        self.lock = threading.Lock()
        self.runs = {}
        self.logs = {}

    def get(self, run_id):
        with self.lock:
            return self.runs.get(run_id)

    def put(self, run):
        with self.lock:
            self.runs[run['id']] = run

    def set_state(self, run_id, state):
        with self.lock:
            run = self.runs.get(run_id)
            if run:
                run['state'] = state

    def append_log(self, run_id, line):
        stamped = '[%s] %s' % (time.strftime('%H:%M:%S'), line)
        print('[%s] %s' % (run_id, stamped))
        with self.lock:
            ring = self.logs.get(run_id)
            if not ring:
                ring = {'lines': [], 'bytes': 0, 'truncated': False}
                self.logs[run_id] = ring
            encoded = stamped.encode('utf-8', errors='replace')
            ring['lines'].append(stamped)
            ring['bytes'] += len(encoded)
            while (len(ring['lines']) > MAX_LOG_LINES or ring['bytes'] > MAX_LOG_BYTES) \
                    and len(ring['lines']) > 1:
                dropped = ring['lines'].pop(0)
                ring['bytes'] -= len(dropped.encode('utf-8', errors='replace'))
                ring['truncated'] = True

    def tail(self, run_id, count):
        with self.lock:
            ring = self.logs.get(run_id)
            if not ring:
                return [], False
            return list(ring['lines'][-count:]), ring['truncated']


class WorkerQueue(object):
    def __init__(self, store):
        self.store = store
        self.lock = threading.Condition()
        self.queue = []
        self.active = 0

    def load_snapshot(self):
        with self.lock:
            return {'maxConcurrency': MAX_CONCURRENT,
                    'activeRuns': self.active,
                    'queueDepth': len(self.queue)}

    def try_submit(self, job):
        with self.lock:
            if self.active >= MAX_CONCURRENT and len(self.queue) >= QUEUE_CAP:
                return False
            self.queue.append(job)
            self._pump_locked()
            return True

    def _pump_locked(self):
        while self.active < MAX_CONCURRENT and self.queue:
            job = self.queue.pop(0)
            self.active += 1
            threading.Thread(target=self._run_job, args=(job,), daemon=True).start()

    def _run_job(self, job):
        try:
            job()
        finally:
            with self.lock:
                self.active -= 1
                self._pump_locked()


def execute_run(store, run, body):
    run_id = run['id']
    store.set_state(run_id, 'RUNNING')
    store.append_log(run_id, '开始分析 制品=%s' % (body.get('artifactPath')
                                                 or body.get('projectPath') or ''))
    try:
        options = {
            'rulePack': body.get('rulePack') or {},
            'ruleCodes': body.get('ruleCodes'),
            'changedFiles': body.get('changedFiles'),
            'maxCallDepth': body.get('maxCallDepth'),
            'candidateSinkMethods': body.get('candidateSinkMethods'),
        }
        artifact = body.get('artifactPath') or body.get('projectPath')
        # 目录或 zip 制品均可（pipeline.resolve_project_root 负责解压；主控 uploads 卷里
        # 制品就是 zip 本体——node/php worker 同款语义）
        if not artifact or not os.path.exists(artifact):
            raise ValueError('artifactPath 不存在: %r' % artifact)
        facts = analyze_project(artifact, options)
        run['facts'] = facts
        run['state'] = 'COMPLETED'
        run['result'] = {
            'analysisRunId': run_id,
            'state': 'COMPLETED',
            'engine': ENGINE_CODE,
            'facts': facts,
            'businessRelationFacts': facts.get('businessRelationFacts'),
        }
        store.append_log(run_id, '分析完成 findings=%d symbols=%d parseErrors=%d' % (
            len(facts.get('findings') or []), len(facts.get('symbols') or []),
            len(facts.get('parseErrors') or [])))
    except Exception as err:  # noqa: BLE001 - run 内失败以 state=FAILED 带内，不走 HTTP 错误体
        run['state'] = 'FAILED'
        run['result'] = {
            'analysisRunId': run_id,
            'state': 'FAILED',
            'engine': ENGINE_CODE,
            'warnings': [{'message': str(err)}],
        }
        store.append_log(run_id, '分析失败：%s' % err)


def sanitize_run_id(raw):
    if raw is None:
        return None
    return RUN_ID_RE.sub('_', str(raw))


class Handler(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    server_version = 'python-analysis-worker/1'

    # 由 make_server 注入
    store = None
    queue = None
    auth_token = ''
    inspect_slots = None

    def log_message(self, fmt, *args):  # 静默默认访问日志（run 日志已有专门通道）
        pass

    def _authorized(self):
        if not self.auth_token:
            return True
        provided = (self.headers.get('X-Worker-Token') or '').encode('utf-8')
        expected = self.auth_token.encode('utf-8')
        return hmac.compare_digest(provided, expected)

    def _json(self, code, obj):
        payload = json.dumps(obj, ensure_ascii=False).encode('utf-8')
        self.send_response(code)
        self.send_header('Content-Type', 'application/json; charset=utf-8')
        self.send_header('Content-Length', str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def _text(self, code, text):
        payload = text.encode('utf-8')
        self.send_response(code)
        self.send_header('Content-Type', 'text/plain; charset=utf-8')
        self.send_header('Content-Length', str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def _read_json(self):
        length = int(self.headers.get('Content-Length') or 0)
        if length <= 0:
            return {}
        if length > MAX_BODY_BYTES:
            raise ValueError('request body too large')
        raw = self.rfile.read(length)
        return json.loads(raw.decode('utf-8') or '{}')

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        if not self._authorized():
            return self._json(401, {'errorCode': 'UNAUTHORIZED'})
        if path == '/healthz':
            return self._json(200, {'status': 'ok', 'engine': ENGINE_CODE})
        if path == '/metrics':
            snap = self.queue.load_snapshot()
            return self._text(200,
                              'python_worker_queue_depth %d\npython_worker_active %d\n'
                              % (snap['queueDepth'], snap['activeRuns']))
        if path == '/worker/v1/capabilities':
            return self._json(200, {
                'engine': ENGINE_CODE,
                'language': 'python',
                'contractVersion': 'worker-v1',
                'authorizationFacts': {'schemaVersion': 'python-fastapi-sqlalchemy-facts/5',
                                       'adapterVersion': 'python-fastapi-sqlalchemy/5', 'completeness': 'PARTIAL'},
                # auditDialect：机器契约（签名方言/补码围栏），禁止携带 languageSpec 全文
                'auditDialect': {
                    'language': 'python',
                    'engine': ENGINE_CODE,
                    'engineVersion': 'python-analysis-worker/1',
                    'signatureDialect': 'python-logical-v1',
                    'supplementFence': 'python',
                    'logicalIdPrefix': 'python:',
                },
                'capabilities': [
                    {'id': 'analysis.runs'},
                    {'id': 'ast.dump', 'method': 'POST',
                     'path': '/worker/v1/ast-dump', 'sync': True},
                    {'id': 'symbol.at', 'method': 'POST',
                     'path': '/worker/v1/symbol-at', 'sync': True},
                ],
            })
        m = re.match(r'^/worker/v1/analysis-runs/([^/]+)$', path)
        if m:
            run = self.store.get(sanitize_run_id(m.group(1)))
            if not run:
                return self._json(404, {'errorCode': 'NOT_FOUND'})
            return self._json(200, {'analysisRunId': run['id'], 'state': run['state'],
                                    'engine': ENGINE_CODE})
        m = re.match(r'^/worker/v1/analysis-runs/([^/]+)/result$', path)
        if m:
            run = self.store.get(sanitize_run_id(m.group(1)))
            if not run:
                return self._json(404, {'errorCode': 'NOT_FOUND'})
            if run['state'] not in TERMINAL_STATES:
                return self._json(409, {'errorCode': 'WORKER_RESULT_NOT_READY',
                                        'retryable': False})
            return self._json(200, run.get('result') or {
                'analysisRunId': run['id'], 'state': run['state'],
                'engine': ENGINE_CODE, 'facts': run.get('facts'),
            })
        m = re.match(r'^/worker/v1/analysis-runs/([^/]+)/logs$', path)
        if m:
            # fail-closed：未配置 token 时 /logs 一律拒绝（对齐 Node worker ADR）
            if not self.auth_token:
                return self._json(401, {'errorCode': 'UNAUTHORIZED',
                                        'message': 'PYTHON_WORKER_TOKEN 未配置，logs 端点拒绝服务'})
            run = self.store.get(sanitize_run_id(m.group(1)))
            if not run:
                return self._json(404, {'errorCode': 'NOT_FOUND'})
            query = urllib.parse.parse_qs(parsed.query)
            try:
                tail = int((query.get('tail') or ['500'])[0])
            except ValueError:
                tail = 500
            tail = max(1, min(tail, 5000))
            lines, truncated = self.store.tail(run['id'], tail)
            header = ('# 引擎=%s 来源=worker 状态=%s 已截断=%s 行数=%d'
                      % (ENGINE_CODE, run['state'], truncated, len(lines)))
            return self._text(200, header + '\n' + '\n'.join(lines) + ('\n' if lines else ''))
        return self._json(404, {'errorCode': 'NOT_FOUND'})

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        if not self._authorized():
            return self._json(401, {'errorCode': 'UNAUTHORIZED'})
        if path == '/worker/v1/analysis-runs':
            try:
                body = self._read_json()
            except (ValueError, json.JSONDecodeError) as err:
                return self._json(400, {'errorCode': 'VALIDATION_FAILED', 'message': str(err)})
            run_id = sanitize_run_id(body.get('analysisRunId') or ('run-%d' % time.time()))
            run = {'id': run_id, 'state': 'QUEUED', 'engine': ENGINE_CODE}
            self.store.put(run)

            def job():
                execute_run(self.store, run, body)

            if not self.queue.try_submit(job):
                return self._json(409, {'errorCode': 'SCAN_RESOURCE_BUSY', 'retryable': True})
            self.store.append_log(run_id, '运行已受理 制品=%s' % (body.get('artifactPath')
                                                                   or body.get('projectPath') or ''))
            return self._json(202, {'analysisRunId': run_id, 'state': 'QUEUED',
                                    'engine': ENGINE_CODE})
        m = re.match(r'^/worker/v1/analysis-runs/([^/]+)/cancel$', path)
        if m:
            run_id = sanitize_run_id(m.group(1))
            run = self.store.get(run_id)
            state = 'CANCELLED'
            if run:
                with self.store.lock:
                    if run['state'] == 'RUNNING' or run['state'] == 'QUEUED':
                        run['state'] = 'CANCELLED'
                    state = run['state']
                self.store.append_log(run_id, '收到取消请求 状态=%s' % state)
            return self._json(200, {'analysisRunId': m.group(1), 'state': state})
        if path == '/worker/v1/ast-dump':
            return self._inspect_sync(self._handle_ast_dump)
        if path == '/worker/v1/symbol-at':
            return self._inspect_sync(self._handle_symbol_at)
        return self._json(404, {'errorCode': 'NOT_FOUND'})

    # ---- Inspect SPI：同步端点 + 独立并发闸（满时 409，不占 analysis-runs 槽位）----

    def _inspect_sync(self, handler):
        if not self.inspect_slots.acquire(blocking=False):
            return self._json(409, {'errorCode': 'SCAN_RESOURCE_BUSY', 'retryable': True,
                                    'message': 'inspect concurrency limit reached'})
        try:
            try:
                body = self._read_json()
            except (ValueError, json.JSONDecodeError) as err:
                return self._json(400, {'errorCode': 'VALIDATION_FAILED', 'message': str(err)})
            return handler(body)
        finally:
            self.inspect_slots.release()

    def _handle_ast_dump(self, body):
        entry_name = str(body.get('entryName') or '').strip()
        source_text = body.get('sourceText')
        if not entry_name:
            return self._json(400, {'errorCode': 'VALIDATION_FAILED',
                                    'message': 'entryName is required'})
        if not source_text:
            return self._json(400, {'errorCode': 'VALIDATION_FAILED',
                                    'message': 'sourceText is required'})
        if len(source_text.encode('utf-8')) > INSPECT_MAX_SOURCE_BYTES:
            return self._json(400, {'errorCode': 'VALIDATION_FAILED',
                                    'message': 'sourceText exceeds limit: %d bytes'
                                               % INSPECT_MAX_SOURCE_BYTES})
        mode = body.get('mode')
        return self._json(200, ast_dump(entry_name, source_text, mode))

    def _handle_symbol_at(self, body):
        entry_name = str(body.get('entryName') or '').strip()
        source_text = body.get('sourceText')
        if not entry_name:
            return self._json(400, {'errorCode': 'VALIDATION_FAILED',
                                    'message': 'entryName is required'})
        if not source_text:
            return self._json(400, {'errorCode': 'VALIDATION_FAILED',
                                    'message': 'sourceText is required'})
        if len(source_text.encode('utf-8')) > INSPECT_MAX_SOURCE_BYTES:
            return self._json(400, {'errorCode': 'VALIDATION_FAILED',
                                    'message': 'sourceText exceeds limit: %d bytes'
                                               % INSPECT_MAX_SOURCE_BYTES})
        try:
            offset = int(body.get('offset'))
        except (TypeError, ValueError):
            return self._json(400, {'errorCode': 'VALIDATION_FAILED',
                                    'message': 'offset must be an integer'})
        return self._json(200, symbol_at(entry_name, source_text, offset))


def make_server(port, token):
    store = RunStore()
    queue = WorkerQueue(store)
    Handler.store = store
    Handler.queue = queue
    Handler.inspect_slots = threading.BoundedSemaphore(MAX_DUMP_CONCURRENCY)
    Handler.auth_token = (token or os.environ.get('PYTHON_WORKER_TOKEN') or '').strip()
    if not Handler.auth_token:
        print('[PYTHON_WORKER] PYTHON_WORKER_TOKEN 未配置：所有端点无鉴权'
              '（仅建议内网/开发环境）；/logs 端点将拒绝服务', file=os.sys.stderr)
    httpd = ThreadingHTTPServer(('0.0.0.0', port), Handler)
    httpd.store = store
    httpd.queue = queue
    return httpd


def start_server(port, token=None, heartbeat=True):
    httpd = make_server(port, token)
    if heartbeat:
        hb = create_heartbeat(port=port, load=httpd.queue.load_snapshot)
        hb.start()
        original_shutdown = httpd.shutdown

        def shutdown_with_heartbeat(*args, **kwargs):
            try:
                hb.stop()
            finally:
                original_shutdown(*args, **kwargs)

        httpd.shutdown = shutdown_with_heartbeat
    return httpd
