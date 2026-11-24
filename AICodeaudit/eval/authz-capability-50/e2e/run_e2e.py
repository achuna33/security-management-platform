#!/usr/bin/env python3
"""端到端评测 runner（TODO-231 / W8）：上传制品 → 等扫描 → 等巡检 → 导出默认视图 / 巡检结果 / 作业摘要 / 台账。

仅用 Python 标准库。三种模式：

    # 全流程（新建系统 / 项目 → 上传 → 配置 → 扫描 → 巡检）；每次采样建一个独立项目，台账互不污染
    python3 e2e/run_e2e.py --base-url http://127.0.0.1:8082 \
        --artifact dist/authz-capability-50-java-20261123.zip --out /tmp/e2e-remediation-1.json \
        [--system-id 334]   # 复用既有系统，在其下新建采样项目

    # 复用既有项目重新送审（重新上传 / 配置 / 扫描 → 巡检）
    python3 e2e/run_e2e.py --base-url http://127.0.0.1:8082 --project-id 228 \
        --artifact dist/authz-capability-50-java-20261123.zip --out /tmp/e2e-remediation-1.json

    # 复用既有项目只巡检（跳过上传 / 扫描）
    python3 e2e/run_e2e.py --base-url http://127.0.0.1:8082 --project-id 226 \
        --out /tmp/e2e-remediation-1.json [--full]

凭据经 --username / --password（或环境变量 E2E_PASSWORD）；输出 JSON 不含凭据。
"""
import argparse
import hashlib
import json
import mimetypes
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

# 直连平台，不走系统代理：urllib 默认读取系统代理设置（如 macOS 的 127.0.0.1:7890），
# 本地地址经代理转发会得到 502
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))

TERMINAL_SCAN = {'success', 'failed', 'cancelled', 'error', 'canceled'}
TERMINAL_PATROL = {'success', 'partial', 'paused', 'failed', 'cancelled'}


class Client:
    def __init__(self, base_url, username, password):
        self.base_url = base_url.rstrip('/')
        self.token = self._login(username, password)

    def _login(self, username, password):
        body = json.dumps({'username': username, 'password': password}).encode('utf-8')
        req = urllib.request.Request(self.base_url + '/api/auth/login', data=body,
                                     headers={'Content-Type': 'application/json'}, method='POST')
        data = _json(_open(req, 30))
        payload = data.get('data', data) if isinstance(data, dict) else {}
        token = payload.get('token') or payload.get('accessToken') or data.get('token')
        if not token:
            raise SystemExit('登录失败: %s' % json.dumps(data, ensure_ascii=False)[:300])
        return token

    def _headers(self, json_body=True):
        headers = {'Authorization': 'Bearer ' + self.token}
        if json_body:
            headers['Content-Type'] = 'application/json'
        return headers

    def get(self, path):
        req = urllib.request.Request(self.base_url + path, headers=self._headers())
        return _json(_open(req, 120))

    def post(self, path, payload=None, params=None):
        url = self.base_url + path
        if params:
            url += '?' + urllib.parse.urlencode(params)
        data = json.dumps(payload or {}).encode('utf-8')
        req = urllib.request.Request(url, data=data, headers=self._headers(), method='POST')
        return _json(_open(req, 300))

    def upload(self, artifact):
        """multipart/form-data 上传（字段 file + expectedSha256，与前端 /api/files/upload 一致）。"""
        with open(artifact, 'rb') as handle:
            content = handle.read()
        boundary = '----e2e' + uuid.uuid4().hex
        filename = os.path.basename(artifact)
        ctype = mimetypes.guess_type(filename)[0] or 'application/zip'
        parts = []
        parts.append(('--%s\r\nContent-Disposition: form-data; name="expectedSha256"\r\n\r\n%s\r\n'
                      % (boundary, hashlib.sha256(content).hexdigest())).encode('utf-8'))
        parts.append(('--%s\r\nContent-Disposition: form-data; name="file"; filename="%s"\r\n'
                      'Content-Type: %s\r\n\r\n' % (boundary, filename, ctype)).encode('utf-8'))
        parts.append(content)
        parts.append(('\r\n--%s--\r\n' % boundary).encode('utf-8'))
        body = b''.join(parts)
        req = urllib.request.Request(self.base_url + '/api/files/upload', data=body, method='POST', headers={
            'Authorization': 'Bearer ' + self.token,
            'Content-Type': 'multipart/form-data; boundary=%s' % boundary,
        })
        return _json(_open(req, 600))


def _open(req, timeout):
    """网关瞬态错误（502/503/504，如后端刚重启）有限重试；其余 HTTP 错误原样抛出。"""
    for attempt in range(6):
        try:
            return OPENER.open(req, timeout=timeout)
        except urllib.error.HTTPError as error:
            if error.code not in (502, 503, 504) or attempt == 5:
                raise
            time.sleep(3 * (attempt + 1))


def _json(response):
    raw = response.read().decode('utf-8')
    try:
        return json.loads(raw)
    except ValueError:
        raise SystemExit('非 JSON 响应 (%s): %s' % (response.status, raw[:300]))


def unwrap(data):
    """平台统一响应形态 {success, data}；非该形态原样返回。"""
    if isinstance(data, dict) and 'data' in data and ('success' in data or 'code' in data):
        return data['data']
    return data


def wait(predicate, timeout_seconds, poll_seconds, describe):
    deadline = time.time() + timeout_seconds
    last = None
    while time.time() < deadline:
        try:
            state = predicate()
            if state is not None:
                return state
        except (urllib.error.URLError, OSError, ValueError) as error:
            last = error
        time.sleep(poll_seconds)
    raise SystemExit('等待超时: %s（最后错误: %s）' % (describe, last))


def first_id(client, path, key):
    rows = unwrap(client.get(path)) or []
    if not rows:
        raise SystemExit('%s 无可用条目' % path)
    return rows[0][key]


def file_uuid_of(upload):
    stored = upload.get('filename') or ''
    return os.path.splitext(os.path.basename(stored.replace('\\', '/')))[0]


def create_system(client, name):
    """新建业务系统，返回 systemId。"""
    stamp = time.strftime('%m%d%H%M')
    system_name = '%s-%s' % (name, stamp)
    business_line = first_id(client, '/api/business-lines', 'id')
    client.post('/api/systems', {
        'systemName': system_name, 'systemShortName': name[:16], 'systemOwner': 'e2e-runner',
        'businessLineId': business_line, 'repositoryUrl': None, 'testInfo': None, 'internetFacing': False,
    })
    systems = [s for s in (unwrap(client.get('/api/systems')) or []) if s.get('systemName') == system_name]
    if not systems:
        raise SystemExit('系统创建后未查到: %s' % system_name)
    return systems[0]['id']


def create_project(client, name, system_id, language):
    """在既有系统下新建项目（每次采样一个独立项目，台账互不污染），返回项目记录。
    平台按 (systemId, version) 去重并返回既有项目，所以 version 必须带时间戳。"""
    stamp = time.strftime('%m%d%H%M%S')
    project_name = '%s-%s' % (name, stamp)
    project = unwrap(client.post('/api/projects', {
        'name': project_name, 'systemId': system_id, 'version': project_name, 'language': language,
        'detectionMethod': '本地上传', 'configCompleted': False, 'auditCompleted': False,
        'hasUnfixedVulnerabilities': False, 'status': 'active',
    }))
    if not isinstance(project, dict) or not project.get('id'):
        raise SystemExit('项目创建失败: %s' % json.dumps(project, ensure_ascii=False)[:300])
    if project.get('name') != project_name:
        raise SystemExit('项目未新建而是复用了既有项目 #%s（%s）：同一系统下 version 需唯一'
                         % (project.get('id'), project.get('name')))
    return project


def provision(client, artifact, project_id, system_id, project_name, version, engine, language):
    """上传制品并保存项目配置（开启 AI 审计、契约模式 LEGACY，与基线项目 226 一致），返回 fileUuid。"""
    file_uuid = file_uuid_of(client.upload(artifact))
    config = {
        'projectId': project_id, 'projectName': project_name, 'systemId': system_id, 'version': version,
        'language': language, 'engine': engine, 'securityLevel': 2, 'sendEmail': '否',
        'detectionMethod': '本地上传', 'gitConfigId': None, 'gitUrl': '', 'gitBranch': '', 'credentialId': None,
        'fileUuid': file_uuid, 'defaultScanMode': 'full', 'scanDependencies': False,
        'sdkSourceSearchEnabled': True, 'forceGitRefresh': False, 'scanComponentVulnerabilities': False,
        'fetchDependencies': False, 'analyzeDependencyCode': False, 'dependencyScanMode': 'ALL',
        'dependencyCustomPatterns': '', 'aiAuditConfidenceThreshold': 0.5, 'aiAuditEnabled': True,
        'aiAuditContractMode': 'LEGACY', 'aiAuditShadowTokenBudget': None, 'aiAuditModel': '', 'aiRagModel': '',
        'aiEmbeddingModel': '', 'aiAuditFilterVulnTypes': '', 'aiAuditFilterSeverities': '',
        'aiAuditFilterWebSource': '', 'securityAgentEnabled': False, 'securityAgentAutoRun': False,
        'securityAgentModules': '', 'securityAgentRunMode': '', 'securityAgentConfidenceThreshold': 0.5,
        'securityAgentSyncToVulnOps': False, 'unzipFileBlacklist': '',
    }
    client.post('/api/project-configs', config)
    return file_uuid


def run_scan(client, project_id):
    task = unwrap(client.post('/api/scan-tasks', {
        'projectId': project_id, 'revision': 'latest', 'overwrite': False, 'skipCallGraph': False,
        'triggerSource': 'e2e-runner', 'force': True, 'scanMode': 'full',
    }))
    task_id = task['id']

    def done():
        state = unwrap(client.get('/api/audit-tasks/%s' % task_id)) or {}
        return state if str(state.get('status', '')).lower() in TERMINAL_SCAN else None

    return wait(done, 3600, 10, '扫描任务 #%s 终态' % task_id)


def latest_patrol_job(client, project_id):
    jobs = unwrap(client.get('/api/ai-audit/entry-patrol/jobs?projectId=%s&limit=5' % project_id)) or []
    return jobs[0] if jobs else None


def run_patrol(client, project_id, full, auto_started, before=None, follow_job=None):
    """发起 / 跟随巡检作业。扫描成功后平台会自动起一批：{@code before} 必须是扫描前记下的作业号
    （扫描只需几秒，扫描后再取快照会把自动批次误当旧批次，从而重复发起）。
    {@code follow_job} 指定时只等待该作业（如启动恢复器重入队的批次），不再发起。"""
    job_id = follow_job
    if not job_id and auto_started:
        def auto_job():
            job = latest_patrol_job(client, project_id)
            if job and job.get('jobId') != before and str(job.get('status', '')).lower() in {'pending', 'running'}:
                return job['jobId']
            return None
        try:
            job_id = wait(auto_job, 90, 3, '扫描后自动巡检作业')
        except SystemExit:
            job_id = None
    if not job_id:
        params = {'projectId': project_id}
        if full:
            params['full'] = 'true'
        job_id = unwrap(client.post('/api/ai-audit/entry-patrol/jobs', None, params))['jobId']
    print('patrol job #%s' % job_id, flush=True)

    def done():
        state = unwrap(client.get('/api/ai-audit/entry-patrol/jobs/%s' % job_id)) or {}
        return state if str(state.get('status', '')).lower() in TERMINAL_PATROL else None

    # 供应商吞吐有限（实测约 5 路并发即饱和），145 个入口的批次可达数小时；留足无人值守等待
    return wait(done, 14 * 3600, 30, '巡检作业 #%s 终态' % job_id)


def wait_deep_audit(client, project_id, max_seconds=4 * 3600):
    """批末深审异步执行：等它跑完再导出（深审把 review 行升级为 confirmed）。"""
    deadline = time.time() + max_seconds
    seen_running = False
    idle_polls = 0
    polls = 0
    while time.time() < deadline:
        metrics = unwrap(client.get('/api/ai-audit/entry-patrol/queue-metrics')) or {}
        active = int(metrics.get('deepAuditActiveProjects') or 0)
        polls += 1
        if active > 0:
            seen_running = True
            idle_polls = 0
        else:
            idle_polls += 1
            if (seen_running and idle_polls >= 3) or (not seen_running and polls >= 10):
                return {'seenRunning': seen_running, 'polls': polls}
        time.sleep(30)
    return {'seenRunning': seen_running, 'polls': polls, 'timeout': True}


def export_views(client, project_id, job_id=None):
    defaults = unwrap(client.get('/api/defects?projectId=%s&page=0&size=2000&groupByFinding=true' % project_id)) or {}
    latest_job = latest_patrol_job(client, project_id) or {}
    tracked_job = job_id or latest_job.get('jobId')
    patrol_results = {}
    if tracked_job:
        try:
            patrol_results = unwrap(client.get('/api/ai-audit/entry-patrol/jobs/%s/results?page=0&size=2000'
                                              % tracked_job)) or {}
        except SystemExit:
            patrol_results = unwrap(client.get('/api/ai-audit/entry-patrol/results?projectId=%s' % project_id)) or {}
    jobs = unwrap(client.get('/api/ai-audit/entry-patrol/jobs?projectId=%s&limit=10' % project_id)) or []
    try:
        deep = unwrap(client.get('/api/ai-audit/entry-patrol/deep-audit?projectId=%s' % project_id)) or {}
    except SystemExit:
        deep = {}
    ledger = unwrap(client.get('/api/projects/%s/findings?kind=llm&page=0&size=500' % project_id)) or {}
    return {
        'deepAudit': {
            'stats': deep.get('stats'),
            'results': [{k: row.get(k) for k in ('logicalId', 'verdict', 'deepVerdict', 'deepVulnerabilityId')}
                        for row in (deep.get('results') or [])],
        },
        'defaultView': {
            'taskId': defaults.get('taskId'), 'engine': defaults.get('engine'), 'total': defaults.get('total'),
            'byType': defaults.get('byType'),
            'defects': [{k: row.get(k) for k in (
                'id', 'ruleType', 'file', 'className', 'methodName', 'lineNumber', 'discoverySource',
                'aiAuditConclusion', 'ruleName', 'status', 'findingFingerprint')}
                for row in (defaults.get('defects') or [])],
        },
        'patrolResults': [
            {k: row.get(k) for k in ('logicalId', 'filePath', 'methodName', 'verdict', 'category', 'detail',
                                     'riskEvidence', 'deepVerdict', 'vulnerabilityId')}
            for row in (patrol_results.get('results') or [])
        ],
        'patrolJobs': jobs,
        'ledgerLlm': {
            'total': ledger.get('total'),
            'items': [{k: item.get(k) for k in ('id', 'fingerprint', 'title', 'severity', 'status',
                                                 'aiAuditConclusion', 'resolutionType')}
                      for item in (ledger.get('items') or [])],
        },
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--base-url', required=True)
    parser.add_argument('--artifact', help='制品 zip（全流程模式必填）')
    parser.add_argument('--name', default='eval-authz-capability-50', help='项目 / 系统名')
    parser.add_argument('--engine', default='JAVA_DEEP', help='项目分析引擎（全流程模式）')
    parser.add_argument('--language', default='java', help='项目语言（全流程模式）')
    parser.add_argument('--system-id', type=int, help='复用既有业务系统（在其下新建采样项目）')
    parser.add_argument('--project-id', type=int,
                        help='复用既有项目：不带 --artifact 时只巡检并导出；带 --artifact 时重新上传 / 配置 / 扫描')
    parser.add_argument('--job-id', type=int, help='只等待并导出该巡检作业（不发起巡检，需与 --project-id 搭配）')
    parser.add_argument('--full', action='store_true', help='巡检全量重巡（忽略增量跳过）')
    parser.add_argument('--skip-deep-wait', action='store_true', help='不等待批末深审完成（默认等待）')
    parser.add_argument('--username', default=os.environ.get('E2E_USERNAME', 'admin'))
    parser.add_argument('--password', default=os.environ.get('E2E_PASSWORD'))
    parser.add_argument('--out', required=True)
    args = parser.parse_args()
    if not args.password:
        raise SystemExit('缺少密码：--password 或环境变量 E2E_PASSWORD')

    client = Client(args.base_url, args.username, args.password)
    started = time.time()
    scan = None
    before = None
    if args.project_id and not args.artifact:
        project_id = args.project_id
    elif args.project_id:
        project_id = args.project_id
        project = unwrap(client.get('/api/projects/%s' % project_id)) or {}
        # 扫描前记下已有作业号：扫描成功后平台会自动起一批，届时按「新出现的作业」跟随
        before = (latest_patrol_job(client, project_id) or {}).get('jobId')
        provision(client, args.artifact, project_id, project.get('systemId'), project.get('name'),
                  project.get('version') or args.name, args.engine, project.get('language') or args.language)
        print('project #%s provisioned, scanning…' % project_id, flush=True)
        scan = run_scan(client, project_id)
        print('scan #%s %s' % (scan.get('id'), scan.get('status')), flush=True)
    else:
        if not args.artifact:
            raise SystemExit('全流程模式需要 --artifact')
        system_id = args.system_id or create_system(client, args.name)
        project = create_project(client, args.name, system_id, args.language)
        project_id = project['id']
        # 新建项目没有历史作业；before 保持 None，扫描后出现的第一个作业即自动批次
        provision(client, args.artifact, project_id, system_id, project.get('name'), project.get('version'),
                  args.engine, args.language)
        print('project #%s created, scanning…' % project_id, flush=True)
        scan = run_scan(client, project_id)
        print('scan #%s %s' % (scan.get('id'), scan.get('status')), flush=True)

    job = run_patrol(client, project_id, args.full, auto_started=scan is not None and
                     str(scan.get('status', '')).lower() == 'success', before=before, follow_job=args.job_id)
    print('patrol #%s %s' % (job.get('jobId'), job.get('status')), flush=True)
    # 巡检结束后的台账合并与批末深审异步执行：深审把复核行升级为确认，等它跑完再导出
    time.sleep(20)
    deep_wait = None if args.skip_deep_wait else wait_deep_audit(client, project_id)
    print('deep audit wait: %s' % deep_wait, flush=True)
    result = {
        'projectId': project_id,
        'artifact': args.artifact,
        'scanTask': {k: scan.get(k) for k in ('id', 'status', 'engine')} if scan else None,
        'patrolJob': job,
        'deepAuditWait': deep_wait,
        'elapsedSeconds': int(time.time() - started),
    }
    result.update(export_views(client, project_id, job.get('jobId')))
    with open(args.out, 'w', encoding='utf-8') as handle:
        json.dump(result, handle, ensure_ascii=False, indent=1)
    print('written %s (defaultView total=%s, patrol rows=%s)'
          % (args.out, result['defaultView']['total'], len(result['patrolResults'])), flush=True)


if __name__ == '__main__':
    sys.exit(main())
