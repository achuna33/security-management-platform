# CPP_SAST worker：制品 C/C++ 源文件收集器。
# 规模治理对齐 python/node worker（MAX_FILES 20000 / 单文件 2MB）。
import os

MAX_FILES = 20000
MAX_FILE_BYTES = 2 * 1024 * 1024

CPP_EXTENSIONS = ('.c', '.h', '.cc', '.cpp', '.cxx', '.hpp', '.hh', '.hxx')

# C++ 方言判定：这些扩展名用 C 文法，其余用 C++ 文法
C_DIALECT_EXTENSIONS = ('.c', '.h')

SKIP_DIR_SEGMENTS = {
    '.git', '.svn', '.hg', 'build', 'cmake-build-debug', 'cmake-build-release',
    'cmake-build-relwithdebinfo', 'out', 'third_party', 'thirdparty', '3rdparty',
    'extern', 'external', 'deps', 'dependencies', 'vendor', 'node_modules',
    'Pods', 'examples', 'example', 'docs', 'doc', 'test', 'tests', 'Testing',
    'CMakeFiles', '.cache', '.clangd', 'Debug', 'Release',
}


def collect_cpp_files(root):
    """按相对路径序稳定遍历制品内全部 C/C++ 源文件。超限即截断（thirdPartySkipped 口径）。"""
    files = []
    truncated = False
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIR_SEGMENTS)
        for name in sorted(filenames):
            if not name.endswith(CPP_EXTENSIONS):
                continue
            if len(files) >= MAX_FILES:
                truncated = True
                break
            full = os.path.join(dirpath, name)
            try:
                if os.path.getsize(full) > MAX_FILE_BYTES:
                    continue
            except OSError:
                continue
            files.append(os.path.relpath(full, root).replace(os.sep, '/'))
        if truncated:
            break
    return files, truncated


def dialect_of(rel):
    """C 文法 / C++ 文法分派：.c/.h 用 C，其余（.cc/.cpp/.cxx/.hpp/.hh/.hxx）用 C++。"""
    lower = rel.lower()
    return 'c' if lower.endswith(C_DIALECT_EXTENSIONS) else 'cpp'


def read_source(root, rel):
    path = os.path.join(root, rel)
    with open(path, 'r', encoding='utf-8', errors='replace') as handle:
        return handle.read()
