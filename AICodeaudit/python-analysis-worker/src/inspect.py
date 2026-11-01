# PYTHON_SAST 交互检视（Inspect SPI）：ast-dump / symbol-at 同步端点。
# 协议对齐 go-analysis-worker（contracts/worker-v1 ast-dump-response / symbol-at-response）：
# 源码语法错误/偏移未命中走 200 带内（parseError=true / found=false），仅请求体问题走 HTTP 错误体。
from __future__ import annotations

import ast

MAX_SOURCE_BYTES = 512 * 1024
MAX_AST_TEXT_CHARS = 256 * 1024
MAX_DUMP_CONCURRENCY = 4

SUPPORTED_MODES = ('compact', 'annotated')


def ast_dump(entry_name, source_text, mode=None):
    """ast.dump 文本导出（annotate_fields + include_attributes，带行号/列偏移属性）。"""
    chosen = mode if mode in SUPPORTED_MODES else 'annotated'
    try:
        tree = ast.parse(source_text, filename=entry_name)
    except SyntaxError as err:
        return {
            'entryName': entry_name,
            'language': 'python',
            'astText': '// Python 语法错误: %s (line %s)' % (err.msg, err.lineno),
            'parser': 'python-ast',
            'mode': chosen,
            'parseError': True,
            'truncated': False,
        }
    annotated = chosen == 'annotated'
    text = ast.dump(tree, annotate_fields=True, include_attributes=annotated)
    truncated = len(text) > MAX_AST_TEXT_CHARS
    if truncated:
        text = text[:MAX_AST_TEXT_CHARS] + '\n... // ast 文本超长已截断'
    return {
        'entryName': entry_name,
        'language': 'python',
        'astText': text,
        'parser': 'python-ast',
        'mode': chosen,
        'parseError': False,
        'truncated': truncated,
    }


def symbol_at(entry_name, source_text, offset):
    """utf-8 字节偏移处标识符：精确命中 Name/属性 → 其最小 enclosing 定义；否则该行定义。"""
    try:
        tree = ast.parse(source_text, filename=entry_name)
    except SyntaxError as err:
        return {'entryName': entry_name, 'language': 'python', 'found': False,
                'kind': None, 'name': None, 'base': None, 'pkg': None,
                'declLine': None,
                'message': 'Python 语法错误: %s (line %s)' % (err.msg, err.lineno)}
    line_of, col_bytes = _line_col_of(source_text, offset)

    # 定义节点（function/class）：命中行直接返回（decl 自身）
    definitions = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            end = getattr(node, 'end_lineno', None) or node.lineno
            if node.lineno <= line_of <= end:
                definitions.append(node)

    # 精确命中：offset 落在某个 Name/属性节点的字节区间内
    hit = None
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and node.lineno == line_of:
            node_line_start = _line_start_bytes(source_text, node.lineno)
            start = node_line_start + node.col_offset
            end = node_line_start + (node.end_col_offset or node.col_offset + len(node.id))
            if start <= offset < end:
                hit = node
                break
    if hit is not None:
        enclosing = _enclosing_definition(definitions, line_of)
        if enclosing is not None:
            return _found(entry_name, 'reference', hit.id, enclosing.name, enclosing.lineno)
        return _found(entry_name, 'name', hit.id, None, hit.lineno)

    if definitions:
        # 同行多定义取首个（一行多函数定义极罕见）
        best = min(definitions, key=lambda n: n.lineno)
        kind = 'class' if isinstance(best, ast.ClassDef) else 'function'
        return _found(entry_name, kind, best.name, None, best.lineno)

    return {'entryName': entry_name, 'language': 'python', 'found': False,
            'kind': None, 'name': None, 'base': None, 'pkg': None,
            'declLine': None, 'message': 'offset 处未命中标识符'}


def _found(entry_name, kind, name, base, decl_line):
    return {'entryName': entry_name, 'language': 'python', 'found': True,
            'kind': kind, 'name': name, 'base': base, 'pkg': None,
            'declLine': decl_line, 'message': None}


def _enclosing_definition(definitions, line_of):
    if not definitions:
        return None
    for node in definitions:
        if node.lineno <= line_of:
            return node
    return None


def _line_col_of(source_text, offset_bytes):
    """utf-8 字节偏移 → (1 基行号, 行内字节列)。越界按末行处理。"""
    data = source_text.encode('utf-8', errors='replace')
    if offset_bytes < 0:
        offset_bytes = 0
    if offset_bytes > len(data):
        offset_bytes = len(data)
    line = 1
    line_start = 0
    for idx in range(offset_bytes):
        if data[idx] == 0x0A:
            line += 1
            line_start = idx + 1
    return line, offset_bytes - line_start


def _line_start_bytes(source_text, lineno):
    data = source_text.encode('utf-8', errors='replace')
    line_start = 0
    current = 1
    for idx, byte in enumerate(data):
        if current >= lineno:
            break
        if byte == 0x0A:
            current += 1
            line_start = idx + 1
    return line_start
