# CPP_SAST 心跳客户端：对齐 heartbeat-v1 契约（与 python heartbeat.py /
# go heartbeat.go / php HeartbeatClient.php / csharp EngineHeartbeatClient 逐字段一致）。
from __future__ import annotations

import json
import os
import socket
import threading
import time
import urllib.error
import urllib.request
import uuid

ENGINE_CODE = 'CPP_SAST'
ENGINE_VERSION = 'cpp-analysis-worker'
CONTRACT_VERSION = 'worker-v1'
DEFAULT_PORT = 18091


class HeartbeatClient(object):
    def __init__(self, server_url, token, interval_seconds, port, load, instance_secret=None):
        self.server_url = (server_url or '').strip()
        self.token = token or ''
        # 安装命令接入的实例密钥（ADR-8）：服务端绑定后必须随心跳携带
        self.instance_secret = (instance_secret or '').strip()
        try:
            self.interval = max(5, int(interval_seconds or 15))
        except (TypeError, ValueError):
            self.interval = 15
        self.port = int(port or DEFAULT_PORT)
        self.load = load or (lambda: {'maxConcurrency': 2, 'activeRuns': 0, 'queueDepth': 0})
        self.boot_id = str(uuid.uuid4())
        self.hostname = socket.gethostname() or 'cpp-analysis-worker'
        self.fails = 0
        self.total_fails = 0
        self.last_ok_ms = 0
        self.stopped = threading.Event()
        self.thread = None
        self.lock = threading.Lock()

    def build_payload(self, shutting_down):
        snap = self.load() or {}
        return {
            'engineCode': ENGINE_CODE,
            'instanceKey': '%s:%d' % (self.hostname, self.port),
            'bootId': self.boot_id,
            'hostname': self.hostname,
            'port': self.port,
            'engineVersion': ENGINE_VERSION,
            'contractVersion': CONTRACT_VERSION,
            'advertisedUrl': 'http://%s:%d' % (self.hostname, self.port),
            'maxConcurrency': snap.get('maxConcurrency', 0),
            'activeRuns': snap.get('activeRuns', 0),
            'queueDepth': snap.get('queueDepth', 0),
            'shuttingDown': bool(shutting_down),
            'meta': {
                'hbFailsStreak': self.fails,
                'hbFailsTotal': self.total_fails,
                'hbLastOkEpochMs': self.last_ok_ms,
            },
        }

    def send_once(self, shutting_down):
        if not self.server_url:
            return False
        body = json.dumps(self.build_payload(shutting_down)).encode('utf-8')
        headers = {'Content-Type': 'application/json',
                   'X-Heartbeat-Token': self.token}
        if self.instance_secret:
            headers['X-Heartbeat-Instance-Secret'] = self.instance_secret
        req = urllib.request.Request(
            self.server_url.rstrip('/') + '/internal/engine-heartbeat',
            data=body,
            headers=headers,
            method='POST')
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                if 200 <= resp.status < 300:
                    with self.lock:
                        self.fails = 0
                        self.last_ok_ms = int(time.time() * 1000)
                    return True
                self._record_fail('HTTP %d' % resp.status)
                return False
        except (urllib.error.URLError, OSError, ValueError) as err:
            self._record_fail(str(err))
            return False

    def _record_fail(self, message):
        with self.lock:
            self.fails += 1
            self.total_fails += 1
            fails, total = self.fails, self.total_fails
            last_ok = self.last_ok_ms
        if fails == 1 or fails % 10 == 0:
            ago = ('%ds ago' % int((time.time() * 1000 - last_ok) / 1000)) if last_ok else 'never'
            print('[heartbeat] failed (streak=%d total=%d lastOk=%s) %s'
                  % (fails, total, ago, message), file=os.sys.stderr)

    def next_delay(self):
        base = self.interval * 1000
        with self.lock:
            fails = self.fails
        if fails > 0:
            return min(60000, base * (2 ** min(fails, 3)))
        return int(base * (0.8 + (uuid.uuid4().int % 1000) / 1000.0 * 0.4))

    def _run(self):
        while not self.stopped.is_set():
            self.send_once(False)
            self.stopped.wait(self.next_delay() / 1000.0)

    def start(self):
        if not self.server_url:
            print('[heartbeat] ENGINE_HEARTBEAT_SERVER_URL empty; '
                  'heartbeat client not started', file=os.sys.stderr)
            return
        self.thread = threading.Thread(target=self._run, name='heartbeat', daemon=True)
        self.thread.start()

    def stop(self):
        self.stopped.set()
        if self.thread:
            self.thread.join(timeout=6)
        return self.send_once(True)


def create_heartbeat(server_url=None, token=None, interval_seconds=None, port=None, load=None,
                     instance_secret=None):
    return HeartbeatClient(
        server_url if server_url is not None else os.environ.get('ENGINE_HEARTBEAT_SERVER_URL', ''),
        token if token is not None else os.environ.get('ENGINE_HEARTBEAT_TOKEN', ''),
        interval_seconds if interval_seconds is not None
        else os.environ.get('ENGINE_HEARTBEAT_INTERVAL_SECONDS'),
        port if port is not None else DEFAULT_PORT,
        load,
        instance_secret if instance_secret is not None
        else os.environ.get('ENGINE_HEARTBEAT_INSTANCE_SECRET', ''),
    )
