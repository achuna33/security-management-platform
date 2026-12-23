# PYTHON_SAST worker：制品 .py 文件收集器。
# 规模治理对齐 node-analysis-worker（MAX_FILES 20000 / 单文件 2MB）。
#
# 目录口径（2026-12 上下文调用链整改 D12）：
# - SKIP_DIR_SEGMENTS：构建缓存/VCS/生成物/非交付代码——完全不收集；
#   tests/、test/、migrations/ 属于项目代码，照常收集分析（此前误跳过）。
# - THIRD_PARTY_DIR_SEGMENTS：第三方/虚拟环境/依赖目录——**收集但不产 finding**：
#   文件照常解析入项目符号索引（作为被调方参与跨文件解析、识别 sink），
#   但 round2 污点分析 / findings / routes / calls 不输出（见 taint.engine.analyze_files）。
import os

MAX_FILES = 20000
MAX_FILE_BYTES = 2 * 1024 * 1024

SKIP_DIR_SEGMENTS = {
    '__pycache__', '.git', '.tox', '.mypy_cache', '.pytest_cache',
    '.ruff_cache', '.hypothesis', '.eggs',
    'build', 'dist', 'docs', 'examples',
}

THIRD_PARTY_DIR_SEGMENTS = {
    'site-packages', 'dist-packages', '.venv', 'venv', 'env', '.env',
    '__pypackages__', 'node_modules', 'vendor',
}


def is_third_party_rel(rel):
    """相对路径是否落在第三方/依赖目录下（任一路径段命中即算）。"""
    return any(segment in THIRD_PARTY_DIR_SEGMENTS for segment in rel.split('/') if segment != '.')


def _walk(root, diagnostic, budget, third_party):
    """按相对路径序稳定遍历 .py 文件；third_party 选择遍历哪类目录。

    third_party=False：只收集第三方子树之外的文件（第三方子树整体不下钻）；
    third_party=True ：只收集第三方子树内的文件（第三方段本身及其后代）。
    """
    files = []
    truncated = False
    for dirpath, dirnames, filenames in os.walk(root):
        rel_dir = os.path.relpath(dirpath, root)
        inside_tp = rel_dir != '.' and is_third_party_rel(rel_dir.replace(os.sep, '/'))
        kept = []
        for d in sorted(dirnames):
            if d in SKIP_DIR_SEGMENTS:
                continue
            if third_party:
                if inside_tp or d in THIRD_PARTY_DIR_SEGMENTS:
                    kept.append(d)
            else:
                if not inside_tp and d not in THIRD_PARTY_DIR_SEGMENTS:
                    kept.append(d)
        dirnames[:] = kept
        if third_party and not inside_tp:
            # 第三方遍历不收根级/项目级文件（那些属于项目遍历），只收第三方子树内文件
            continue
        for name in sorted(filenames):
            if not name.endswith('.py'):
                continue
            if len(files) >= budget:
                truncated = True
                break
            full = os.path.join(dirpath, name)
            try:
                if os.path.getsize(full) > MAX_FILE_BYTES:
                    if diagnostic:
                        diagnostic('SOURCE_FILE_TOO_LARGE:' + os.path.relpath(full, root))
                    continue
            except OSError:
                if diagnostic:
                    diagnostic('SOURCE_STAT_UNRESOLVED:' + os.path.relpath(full, root))
                continue
            files.append(os.path.relpath(full, root).replace(os.sep, '/'))
        if truncated:
            break
    return files, truncated


def collect_python_files(root, diagnostic=None):
    """收集项目文件与第三方文件。

    项目文件优先占满预算，第三方目录仅用剩余预算（保证业务代码永不被依赖挤出）。
    返回 (project_files, third_party_files, truncated)。
    """
    project_files, truncated = _walk(root, diagnostic, MAX_FILES, third_party=False)
    remaining = MAX_FILES - len(project_files)
    third_party_files = []
    if remaining > 0:
        third_party_files, tp_truncated = _walk(root, diagnostic, remaining, third_party=True)
        truncated = truncated or tp_truncated
    elif diagnostic:
        diagnostic('THIRD_PARTY_FILE_LIMIT')
    return project_files, third_party_files, truncated


def read_source(root, rel, strict=False):
    path = os.path.join(root, rel)
    with open(path, 'r', encoding='utf-8', errors='strict' if strict else 'replace', newline='') as handle:
        return handle.read()
