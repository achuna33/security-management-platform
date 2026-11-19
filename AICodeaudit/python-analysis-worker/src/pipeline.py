# PYTHON_SAST 分析管线：收集 → 逐文件解析/污点 → 框架识别 → facts 信封。
# CLI 与 HTTP 共用（对齐 php-analysis-worker AnalysisPipeline / node pipeline.js）。
from __future__ import annotations

import json
import os
import shutil
import tempfile
import zipfile

from . import collector
from .rules import rulepack
from .taint import engine as taint_engine
from .authorization import AuthorizationFacts

SCHEMA_VERSION = 'python-facts-v1'

# 制品解压治理（对齐 php-analysis-worker ZipArtifactExtractor 的 1GiB 帽）
MAX_EXTRACT_BYTES = 1024 * 1024 * 1024


def resolve_project_root(root):
    """制品根解析：目录原样；zip 压缩包解压到临时目录（有界 + 防路径穿越）。

    返回 (root, cleanup)；cleanup 为需删除的临时目录（无则为 None）。
    tar 制品与损坏压缩包抛 ValueError（HTTP 语义下转 run FAILED 带内）。
    """
    root = os.path.abspath(root)
    if os.path.isdir(root):
        return root, None
    if not os.path.isfile(root):
        raise ValueError('制品路径不存在: %s' % root)
    if not zipfile.is_zipfile(root):
        raise ValueError('制品既不是目录也不是 zip 压缩包: %s' % root)
    tmp = tempfile.mkdtemp(prefix='python-artifact-')
    try:
        with zipfile.ZipFile(root) as zf:
            total = 0
            real_tmp = os.path.realpath(tmp)
            for info in zf.infolist():
                total += info.file_size
                if total > MAX_EXTRACT_BYTES:
                    raise ValueError('解压总量超限（>%d 字节）' % MAX_EXTRACT_BYTES)
                target = os.path.realpath(os.path.join(tmp, info.filename))
                if target != real_tmp and not target.startswith(real_tmp + os.sep):
                    raise ValueError('zip 条目路径穿越: %s' % info.filename)
            zf.extractall(tmp)
    except Exception:
        shutil.rmtree(tmp, ignore_errors=True)
        raise
    return tmp, tmp

FRAMEWORK_MANIFESTS = {
    'requirements.txt': {'flask': 'FLASK', 'django': 'DJANGO', 'fastapi': 'FASTAPI',
                         'starlette': 'STARLETTE'},
    'pyproject.toml': {'flask': 'FLASK', 'django': 'DJANGO', 'fastapi': 'FASTAPI',
                       'starlette': 'STARLETTE'},
    'setup.py': {'flask': 'FLASK', 'django': 'DJANGO', 'fastapi': 'FASTAPI'},
    'Pipfile': {'flask': 'FLASK', 'django': 'DJANGO', 'fastapi': 'FASTAPI'},
}


def analyze_project(root, options=None):
    options = options or {}
    root, cleanup = resolve_project_root(root)
    try:
        return _analyze_directory(root, options)
    finally:
        if cleanup:
            shutil.rmtree(cleanup, ignore_errors=True)


def _analyze_directory(root, options):
    authorization = AuthorizationFacts(entry_discovery=options.get('authorizationFactsVersion', 5) == 5)
    files, truncated = collector.collect_python_files(root, authorization.debt)
    if truncated:
        authorization.debt('SOURCE_FILE_LIMIT')
    if options.get('changedFiles'):
        authorization.debt('CHANGED_FILES_REQUESTED')

    symbols = []
    routes = []
    calls = []
    findings = []
    parse_errors = []
    import_hints = set()

    for rel in files:
        try:
            source = collector.read_source(root, rel, strict=True)
        except (OSError, UnicodeError) as err:
            authorization.debt('SOURCE_READ_OR_ENCODING_UNRESOLVED:' + rel)
            parse_errors.append({'file': rel, 'message': 'ReadError: %s' % err})
            continue
        authorization.register_source(rel, source)
        analysis, errors = taint_engine.analyze_file(rel, source, options, authorization)
        if errors:
            authorization.debt('PARSE_ERROR:' + rel)
        parse_errors.extend(errors)
        symbols.extend(analysis.symbols)
        routes.extend(analysis.routes)
        calls.extend(analysis.calls)
        findings.extend(analysis.findings)
        import_hints.update(analysis.framework_hints)

    # 增量：changedFiles 限定 findings/calls 输出面（symbols/routes 保留全量供入口匹配）
    changed = options.get('changedFiles')
    if changed:
        changed_set = set(changed)
        findings = [f for f in findings if f.get('file') in changed_set] or findings

    findings = rulepack.filter_findings(findings, options)
    findings.sort(key=lambda f: (f.get('file') or '', f.get('line') or 0))

    framework = detect_framework(root, import_hints)
    business = authorization.finish()
    symbols_by_id = {symbol.get('logicalId'): symbol for symbol in symbols}
    routes = [route for route in routes if symbols_by_id.get(route.get('handlerLogicalId'), {}).get('file') not in authorization.fastapi_files]
    routes.extend({'framework': 'fastapi', 'method': route['method'], 'path': route['path'],
                   'handlerLogicalId': route['handlerRef'], 'line': route['handlerLine'],
                   'mountChain': [json.dumps(item, sort_keys=True) for item in route['mountSources']]}
                  for route in business['routes'])
    if business['schemaVersion'] == 'python-fastapi-sqlalchemy-facts/5':
        fastapi_routes = routes[-len(business['routes']):] if business['routes'] else []
        for projected, route in zip(fastapi_routes, business['routes']):
            binding = route['assemblyBinding']
            projected['assemblyBinding'] = binding
            projected['discoveryKind'] = 'PYTHON_HANDLER_DECLARATION' if binding['kind'] == 'HANDLER_DECLARATION' else 'PYTHON_MOUNT_CANDIDATE'
            projected['sourceDeclarationRouteId'] = route['routeId']
            projected['mountChain'] = [dict(kind='PYTHON_ASSEMBLY_ENTRY', binding=binding)] + route['mountSources']
            if binding['kind'] == 'HANDLER_DECLARATION':
                projected['method'] = None
                projected['path'] = None
    return {
        'schemaVersion': SCHEMA_VERSION,
        'project': {
            'language': 'python',
            'framework': framework,
            'parser': 'python-ast',
            'scannedFiles': len(files),
            'filesTruncated': truncated,
        },
        'symbols': symbols,
        'routes': routes,
        'calls': calls,
        'findings': findings,
        'parseErrors': parse_errors,
        'businessRelationFacts': business,
    }


def detect_framework(root, import_hints):
    """manifest 依赖名优先；退回 import 扫描提示（@app.route 命中即 flask 语义）。"""
    for manifest, table in FRAMEWORK_MANIFESTS.items():
        path = os.path.join(root, manifest)
        if not os.path.isfile(path):
            continue
        try:
            with open(path, 'r', encoding='utf-8', errors='replace') as handle:
                text = handle.read().lower()
        except OSError:
            continue
        for dep, code in table.items():
            if dep in text:
                return code
    if 'flask' in import_hints:
        return 'FLASK'
    if 'fastapi' in import_hints:
        return 'FASTAPI'
    return 'UNKNOWN'


def write_facts(facts, output_path):
    with open(output_path, 'w', encoding='utf-8') as handle:
        json.dump(facts, handle, ensure_ascii=False, indent=2)


def parse_args(argv):
    """CLI 参数（与主控 PythonAnalysisWorkerClient 构造的命令行一一对应）。"""
    opts = {'project': None, 'output': None, 'enabledRules': [], 'changedFiles': [],
            'candidateSinks': [], 'maxCallDepth': None, 'authorizationFactsVersion': 5}
    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg == '--project' and i + 1 < len(argv):
            opts['project'] = argv[i + 1]
            i += 2
        elif arg == '--output' and i + 1 < len(argv):
            opts['output'] = argv[i + 1]
            i += 2
        elif arg == '--enabled-rules' and i + 1 < len(argv):
            opts['enabledRules'] = [r for r in argv[i + 1].split(',') if r]
            i += 2
        elif arg == '--changed-files' and i + 1 < len(argv):
            opts['changedFiles'] = [f for f in argv[i + 1].split(',') if f]
            i += 2
        elif arg == '--candidate-sinks' and i + 1 < len(argv):
            opts['candidateSinks'] = [s for s in argv[i + 1].split(',') if s]
            i += 2
        elif arg == '--max-call-depth' and i + 1 < len(argv):
            try:
                opts['maxCallDepth'] = int(argv[i + 1])
            except ValueError:
                pass
            i += 2
        elif arg == '--authorization-facts-version' and i + 1 < len(argv):
            if argv[i + 1] not in {'4', '5'}:
                raise ValueError('UNSUPPORTED_AUTHORIZATION_FACTS_VERSION')
            opts['authorizationFactsVersion'] = int(argv[i + 1])
            i += 2
        else:
            i += 1
    return opts
