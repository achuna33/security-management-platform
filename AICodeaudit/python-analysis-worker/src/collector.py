# PYTHON_SAST worker：制品 .py 文件收集器。
# 规模治理对齐 node-analysis-worker（MAX_FILES 20000 / 单文件 2MB）。
import os

MAX_FILES = 20000
MAX_FILE_BYTES = 2 * 1024 * 1024

SKIP_DIR_SEGMENTS = {
    '__pycache__', 'venv', '.venv', 'env', '.env', 'site-packages',
    'dist-packages', 'node_modules', '.git', '.tox', '.mypy_cache',
    '.pytest_cache', 'build', 'dist', '.eggs', 'examples', 'docs', 'test',
    'tests', 'migrations',
}


def collect_python_files(root, diagnostic=None):
    """按相对路径序稳定遍历制品内全部 .py 文件。超限即截断（thirdPartySkipped 口径）。"""
    files = []
    truncated = False
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIR_SEGMENTS)
        for name in sorted(filenames):
            if not name.endswith('.py'):
                continue
            if len(files) >= MAX_FILES:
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


def read_source(root, rel, strict=False):
    path = os.path.join(root, rel)
    with open(path, 'r', encoding='utf-8', errors='strict' if strict else 'replace', newline='') as handle:
        return handle.read()
