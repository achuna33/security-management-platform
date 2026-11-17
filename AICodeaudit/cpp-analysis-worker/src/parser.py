# CPP_SAST 解析层：tree-sitter C / C++ 双文法封装。
# 容错解析：缺头文件/宏未定义不致命，ERROR 节点统计进 parseErrors（不阻断分析）。
from __future__ import annotations

try:
    import tree_sitter_c as _tsc
    import tree_sitter_cpp as _tscpp
    from tree_sitter import Language, Parser
except ImportError as err:  # pragma: no cover - 环境缺依赖时给出可操作指引
    raise ImportError(
        'CPP_SAST worker 依赖缺失：请执行 pip install -r requirements.txt '
        '(tree-sitter / tree-sitter-c / tree-sitter-cpp)'
    ) from err

_C_LANGUAGE = Language(_tsc.language())
_CPP_LANGUAGE = Language(_tscpp.language())

_PARSERS = {}


def parser_for(dialect):
    """按方言取 Parser（tree-sitter Parser 非线程安全，每方言单例仅主线程使用）。"""
    parser = _PARSERS.get(dialect)
    if parser is None:
        language = _C_LANGUAGE if dialect == 'c' else _CPP_LANGUAGE
        parser = Parser(language)
        _PARSERS[dialect] = parser
    return parser


def parse_source(source, dialect):
    """解析源码 → (tree, error_count)。error_count 为 ERROR/MISSING 节点数（带 has_error 遍历）。"""
    parser = parser_for(dialect)
    tree = parser.parse(source.encode('utf-8', errors='replace'))
    errors = count_errors(tree.root_node)
    return tree, errors


def count_errors(root):
    count = 0
    stack = [root]
    while stack:
        node = stack.pop()
        if node.type == 'ERROR' or node.is_missing:
            count += 1
            continue
        for child in node.children:
            stack.append(child)
    return count
