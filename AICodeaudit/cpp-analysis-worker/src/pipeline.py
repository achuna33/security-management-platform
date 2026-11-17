# CPP_SAST 分析管线：收集 → 逐文件解析/污点 → CGI 信号 → facts 信封。
# CLI 与 HTTP 共用（对齐 python-analysis-worker pipeline / php AnalysisPipeline）。
from __future__ import annotations

import json
import os
import shutil
import tempfile
import zipfile

from . import collector
from .rules import rulepack
from .taint import engine as taint_engine

SCHEMA_VERSION = 'cpp-facts-v1'

# 制品解压治理（对齐 php-analysis-worker ZipArtifactExtractor 的 1GiB 帽）
MAX_EXTRACT_BYTES = 1024 * 1024 * 1024

# 制品级构建清单（polyglot fan-out / 增量指纹的主控侧也登记同名清单）
BUILD_MANIFESTS = ('CMakeLists.txt', 'Makefile', 'meson.build', 'conanfile.txt',
                   'conanfile.py', 'Makefile.am', 'configure.ac')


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
    tmp = tempfile.mkdtemp(prefix='cpp-artifact-')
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


def analyze_project(root, options=None):
    options = options or {}
    root, cleanup = resolve_project_root(root)
    try:
        return _analyze_directory(root, options)
    finally:
        if cleanup:
            shutil.rmtree(cleanup, ignore_errors=True)


def _analyze_directory(root, options):
    files, truncated = collector.collect_cpp_files(root)

    symbols = []
    routes = []
    calls = []
    findings = []
    parse_errors = []
    dialect_mix = set()
    cgi_signal = False

    for rel in files:
        dialect = collector.dialect_of(rel)
        dialect_mix.add(dialect)
        try:
            source = collector.read_source(root, rel)
        except OSError as err:
            parse_errors.append({'file': rel, 'message': 'ReadError: %s' % err})
            continue
        analysis, errors = taint_engine.analyze_file(rel, source, options, dialect)
        parse_errors.extend(errors)
        symbols.extend(analysis.symbols)
        routes.extend(analysis.routes)
        calls.extend(analysis.calls)
        findings.extend(analysis.findings)
        if analysis.cgi_signal:
            cgi_signal = True

    # 增量：changedFiles 限定 findings/calls 输出面（symbols 保留全量供入口匹配）
    changed = options.get('changedFiles')
    if changed:
        changed_set = set(changed)
        findings = [f for f in findings if f.get('file') in changed_set] or findings

    findings = rulepack.filter_findings(findings, options)
    findings.sort(key=lambda f: (f.get('file') or '', f.get('line') or 0))

    return {
        'schemaVersion': SCHEMA_VERSION,
        'project': {
            'language': 'cpp',
            'dialectMix': sorted(dialect_mix),
            'framework': 'CGI' if cgi_signal else 'UNKNOWN',
            'parser': 'tree-sitter',
            'scannedFiles': len(files),
            'filesTruncated': truncated,
        },
        'symbols': symbols,
        'routes': routes,
        'calls': calls,
        'findings': findings,
        'parseErrors': parse_errors,
    }


def write_facts(facts, output_path):
    with open(output_path, 'w', encoding='utf-8') as handle:
        json.dump(facts, handle, ensure_ascii=False, indent=2)


def parse_args(argv):
    """CLI 参数（与主控 CppAnalysisWorkerClient 构造的命令行一一对应）。"""
    opts = {'project': None, 'output': None, 'enabledRules': [], 'changedFiles': [],
            'candidateSinks': [], 'maxCallDepth': None}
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
        else:
            i += 1
    return opts
