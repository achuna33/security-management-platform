# CPP_SAST 污点引擎：tree-sitter C/C++ 语法树，函数级污点 + 同文件跨函数摘要传播。
# 深度基线对齐 python-analysis-worker（两轮法：轮1 参数符号污摘要 → 轮2 真实源驱动）。
#
#   round1 摘要——每个函数以「参数独立污点标记」跑一遍，记录参数可触达的 sink
#   与返回值污点来源；round2 真实污点——真实源（argv/getenv CGI/IO 读/C++ cin）
#   驱动，本地函数调用按摘要传播（实参污→形参 sink 命中、返回污点继承），
#   触达 sink 的链路必然携带真实源，故 PROVEN；sink 命中无污点（非常量格式串、
#   无界 %s、受控长度等）降为 CANDIDATE。
#
# 已知近似（M0，设计文档声明）：宏不展开（宏调用按调用表达式处理）；指针字段不敏感
# （s.f 污则 s 整体污）；函数指针调用 callee 为 UNKNOWN；跨文件污点走主控 Neo4j 图。
from __future__ import annotations

import re

from .. import parser as ts_parser
from ..rules import sinks as sink_catalog
from ..rules.rulepack import rule_meta

PROVEN = 1.0
SANITIZED = 0.4
CANDIDATE = 0.45
INCONCLUSIVE = 0.3

MAX_CALL_DEPTH = 8

_VERDICT_CONFIDENCE = {
    'PROVEN': PROVEN,
    'SANITIZED': SANITIZED,
    'CANDIDATE': CANDIDATE,
    'INCONCLUSIVE': INCONCLUSIVE,
}

CMD_RULE_CODE = 'cpp-command-injection'
FMT_RULE_CODE = 'cpp-format-string'
BUF_RULE_CODE = 'cpp-buffer-overflow'
MEMCPY_RULE_CODE = 'cpp-memory-copy-tainted-size'
SCANF_RULE_CODE = 'cpp-scanf-unbounded'
PATH_RULE_CODE = 'cpp-path-traversal'
SQL_RULE_CODE = 'cpp-sql-injection'
ALLOC_RULE_CODE = 'cpp-integer-truncation-alloc'
RAND_RULE_CODE = 'cpp-insecure-random'
UAF_RULE_CODE = 'cpp-use-after-free'

CIN_RECEIVERS = {'cin', 'std::cin', '::std::cin'}

# sourceKind 粗档映射（契约 contracts/source-taxonomy-v1）：粗档进 sourceKind，
# 细档进 sourceCategory；CLI_ARG 粗档映射 UNKNOWN(20) 基分（契约 workerSupport 注释）。
COARSE_SOURCE_KINDS = {
    'HTTP_PARAMETER': 'WEB_REQUEST',
    'HTTP_BODY': 'WEB_REQUEST',
    'HTTP_HEADER': 'WEB_REQUEST',
    'PATH_VARIABLE': 'WEB_REQUEST',
    'SERVER_META': 'WEB_REQUEST',
}


def coarse_source_kind(kind):
    return COARSE_SOURCE_KINDS.get(kind, kind)


SOURCE_KIND_BASE_PERCENT = {
    'WEB_REQUEST': 50,
    'FILE_UPLOAD': 45,
    'CLI_ARG': 20,
    'UNKNOWN': 20,
}


def base_percent_for(kind):
    return SOURCE_KIND_BASE_PERCENT.get(kind, 20)


def fine_source_category(kind, category):
    """细档：HTTP_* 枚举优先；已是粗档名用原 category。"""
    if kind and kind not in COARSE_SOURCE_KINDS.values():
        return kind
    return category or kind


class Taint(object):
    """污点标记：记录源语义与传播路径帧。"""

    __slots__ = ('source_kind', 'source_category', 'line', 'expr', 'steps')

    def __init__(self, source_kind, source_category, line, expr, steps=None):
        self.source_kind = source_kind
        self.source_category = source_category
        self.line = line
        self.expr = expr
        # steps: 传播帧（kind=source 首帧 + propagation 帧），sink 帧由命中点补
        self.steps = steps or []

    def derive(self, line, expr):
        """派生污点（赋值/拼接传播），追加传播帧。"""
        steps = list(self.steps)
        if steps and steps[-1]['line'] != line:
            steps.append({'kind': 'propagation', 'line': line, 'expr': expr})
        return Taint(self.source_kind, self.source_category, self.line, self.expr, steps)


class FunctionInfo(object):
    def __init__(self, name, qual, node, params, logical_id, kind, is_static, dialect):
        self.name = name
        self.qual = qual
        self.node = node
        self.params = params
        self.logical_id = logical_id
        self.kind = kind          # function | method
        self.is_static = is_static
        self.dialect = dialect
        # 轮1 摘要
        self.param_sinks = {}            # param -> [{'ruleCode','line','expr'}]
        self.returns_param_taint = False
        self.returns_direct_source = False


def _line(node):
    return (node.start_point[0] or 0) + 1


def _expr_text(src_bytes, node, limit=100):
    if node is None:
        return None
    try:
        text = src_bytes[node.start_byte:node.end_byte].decode('utf-8', 'replace')
    except Exception:
        return None
    text = re.sub(r'\s+', ' ', text).strip()
    return text[:limit]


def _string_literal_value(node):
    """string_literal 节点 → 去引号字面量值；非字面量返回 None。"""
    if node is None or node.type != 'string_literal':
        return None
    text = node.text.decode('utf-8', 'replace')
    if len(text) >= 2 and text[0] in '"\'' and text[-1] == text[0]:
        return text[1:-1]
    return text


def _is_null_literal(node):
    if node is None:
        return False
    return node.type in ('null', 'nullptr', 'number_literal') and \
        node.text.strip() in (b'null', b'nullptr', b'NULL', b'0')


# ---- 声明符 / 名字工具 --------------------------------------------------------

_DECL_WRAPPER_TYPES = {
    'pointer_declarator', 'sized_pointer_declarator', 'reference_declarator',
    'array_declarator', 'parenthesized_declarator', 'attributed_declarator',
    'function_declarator', 'c_style_function_declarator', 'variadic_function_declarator',
}

_NAME_TYPES = {'identifier', 'field_identifier', 'destructor_name', 'operator_name',
               'template_function'}


def _declarator_name(src_bytes, declarator):
    """声明符 → 函数名文本（穿透指针/数组/函数声明符包装）。"""
    node = declarator
    for _ in range(12):
        if node is None:
            return None
        if node.type in _NAME_TYPES:
            return _expr_text(src_bytes, node, 60)
        if node.type == 'qualified_identifier':
            return _expr_text(src_bytes, node, 80)
        nxt = node.child_by_field_name('declarator')
        if nxt is None:
            nxt = node.child_by_field_name('name')
        if nxt is None and node.type in _DECL_WRAPPER_TYPES:
            # reference_declarator 等包装的内层声明符可能无字段名：取首个命名子节点
            named = node.named_children
            nxt = named[0] if named else None
        node = nxt
    return None


def _param_names(src_bytes, function_declarator):
    """parameter_list → 有名形参名列表（跳过 this/void/未命名形参）。"""
    params_node = function_declarator.child_by_field_name('parameters') \
        if function_declarator.type == 'function_declarator' else function_declarator
    if params_node is None or params_node.type != 'parameter_list':
        return []
    names = []
    for child in params_node.named_children:
        if child.type != 'parameter_declaration':
            continue
        declarator = child.child_by_field_name('declarator')
        if declarator is None:
            for sub in child.named_children:
                if sub.type in _NAME_TYPES:
                    names.append(_expr_text(src_bytes, sub, 60))
                    break
            continue
        name = _declarator_name(src_bytes, declarator)
        if name and name not in ('void', 'this'):
            names.append(name)
    return names


def _base_name(node):
    """后缀表达式（field/subscript/pointer/call 链）→ 根部标识符名。"""
    cur = node
    for _ in range(12):
        if cur is None:
            return None
        if cur.type == 'identifier':
            return cur.text.decode('utf-8', 'replace')
        if cur.type in ('field_expression', 'subscript_expression', 'call_expression',
                        'pointer_expression', 'parenthesized_expression',
                        'qualified_identifier', 'template_function'):
            nxt = cur.child_by_field_name('argument') \
                or cur.child_by_field_name('declarator')
            if nxt is None and cur.type == 'call_expression':
                nxt = cur.child_by_field_name('function')
            if nxt is None and cur.type not in ('qualified_identifier', 'template_function'):
                # 无字段包装：取首个命名子节点
                named = cur.named_children
                nxt = named[0] if named else None
            if nxt is None and cur.type in ('qualified_identifier', 'template_function'):
                # std::cin / getline<std::string>：取最左段
                first = cur.named_children[0] if cur.named_children else None
                if first is not None and first.type in ('identifier', 'qualified_identifier'):
                    nxt = first
                else:
                    return cur.text.decode('utf-8', 'replace').split('::')[0]
            cur = nxt
            continue
        return None
    return None


def _callee_name(fn):
    """被调函数表达式 → (全名, 叶子名)。全名含限定（std::system）。"""
    if fn is None:
        return None, None
    if fn.type == 'identifier':
        text = fn.text.decode('utf-8', 'replace')
        return text, text
    if fn.type == 'qualified_identifier':
        text = fn.text.decode('utf-8', 'replace')
        return text, text.rsplit('::', 1)[-1]
    if fn.type == 'field_expression':
        field = fn.child_by_field_name('field')
        leaf = field.text.decode('utf-8', 'replace') if field is not None else None
        return leaf, leaf
    if fn.type == 'template_function':
        name_node = fn.child_by_field_name('name')
        text = name_node.text.decode('utf-8', 'replace') if name_node is not None \
            else fn.text.decode('utf-8', 'replace')
        return text, text.rsplit('::', 1)[-1]
    if fn.type == 'parenthesized_expression' and fn.named_children:
        return _callee_name(fn.named_children[0])
    # 函数指针调用（pointer_expression 等）：callee 不可静态解析 → UNKNOWN 边
    return None, None


def _collect_identifiers(node, out):
    if node is None:
        return
    if node.type == 'identifier':
        out.append(node.text.decode('utf-8', 'replace'))
    for child in node.named_children:
        _collect_identifiers(child, out)


# ---- 文件分析上下文 -----------------------------------------------------------

class FileAnalysis(object):
    """单文件分析上下文：函数索引、模块级污点变量、findings 收集。"""

    def __init__(self, rel, src_bytes, dialect, options):
        self.rel = rel
        self.src = src_bytes
        self.dialect = dialect
        self.options = options or {}
        self.max_call_depth = int(self.options.get('maxCallDepth') or MAX_CALL_DEPTH)
        self.functions = {}        # leaf name -> [FunctionInfo]（重载/方法同名多记）
        self.functions_by_qual = {}  # qual -> FunctionInfo
        self.module_env = {}       # 模块级变量污点
        self.symbols = []
        self.routes = []
        self.calls = []
        self.findings = []
        self.framework_hints = set()
        self.cgi_signal = False

    def register_function(self, info):
        self.functions.setdefault(info.name, []).append(info)
        self.functions_by_qual.setdefault(info.qual, info)

    def resolve_local(self, leaf, arg_count):
        """调用点 → 同文件被调函数（按叶子名 + 实参个数择优）。"""
        candidates = self.functions.get(leaf)
        if not candidates:
            return None
        if len(candidates) == 1:
            return candidates[0]
        for info in candidates:
            if len(info.params) == arg_count:
                return info
        return candidates[0]


# ---- 模块结构索引（pass0） ---------------------------------------------------

class ModuleIndexer(object):
    """收集函数定义（含 C++ 命名空间/类方法）与模块级污点变量。"""

    STRUCT_TYPES = {'class_specifier', 'struct_specifier', 'union_specifier'}

    def __init__(self, analysis):
        self.a = analysis
        self.module_analyzer = None  # file-scope 初始化器分析器（findings/calls 供收集）

    def run(self, root):
        self._index(root, [])
        self._index_module_init(root)

    def _index(self, node, scope):
        for child in node.named_children:
            t = child.type
            if t == 'function_definition':
                self._register_function(child, scope)
            elif t == 'namespace_definition':
                name_node = child.child_by_field_name('name')
                name = _expr_text(self.a.src, name_node, 60) if name_node is not None else None
                self._index(child, scope + ([name] if name else []))
            elif t in self.STRUCT_TYPES:
                name_node = child.child_by_field_name('name')
                name = _expr_text(self.a.src, name_node, 60) if name_node is not None else None
                body = child.child_by_field_name('body')
                if body is not None:
                    self._index(body, scope + ([name] if name else []))
            elif t in ('declaration', 'linkage_specification', 'template_declaration',
                       'extern_function_declarator', 'declaration_list',
                       'field_declaration_list'):
                # namespace/class 体是 declaration_list / field_declaration_list；
                # 模板函数/using 声明下也可能有函数定义；原型声明无 body 自然跳过
                self._index(child, scope)

    def _register_function(self, node, scope):
        declarator = node.child_by_field_name('declarator')
        if declarator is None:
            return
        # 找到真正的 function_declarator（可能裹在 pointer_declarator 里）
        fd = declarator
        for _ in range(8):
            if fd is None:
                break
            if fd.type == 'function_declarator':
                break
            fd = fd.child_by_field_name('declarator')
        if fd is None or fd.type != 'function_declarator':
            return
        name = _declarator_name(self.a.src, declarator)
        if not name:
            return
        # static 检测：storage_class_specifier 是独立子节点（不进 type 字段）
        is_static = any(child.type == 'storage_class_specifier'
                        and b'static' in child.text
                        for child in node.children)
        params = _param_names(self.a.src, fd)
        qual = '::'.join([seg for seg in scope if seg] + [name])
        if is_static and not scope:
            qual = 'static:' + name
        logical_id = 'cpp:%s#%s' % (self.a.rel, qual)
        kind = 'method' if scope else 'function'
        info = FunctionInfo(name, qual, node, params, logical_id, kind, is_static,
                            self.a.dialect)
        self.a.register_function(info)
        body = node.child_by_field_name('body')
        sig = ''
        if body is not None:
            header = self.a.src[node.start_byte:body.start_byte].decode('utf-8', 'replace')
            sig = re.sub(r'\s+', ' ', header).strip()[:120]
        self.a.symbols.append({
            'kind': kind,
            'name': qual,
            'logicalId': logical_id,
            'file': self.a.rel,
            'startLine': _line(node),
            'signature': sig,
        })

    def _index_module_init(self, root):
        """模块级污点变量 + file-scope 初始化器里的 sink 调用（C/C++ 顶层无可执行语句）。"""
        analyzer = FunctionAnalyzer(self.a, 'cpp:%s#file-scope' % self.a.rel, {})
        self.module_analyzer = analyzer
        for child in root.named_children:
            if child.type == 'declaration':
                for declarator in child.named_children:
                    if declarator.type == 'init_declarator':
                        value = declarator.child_by_field_name('value')
                        target = declarator.child_by_field_name('declarator')
                        if value is None or target is None:
                            continue
                        taint = analyzer.eval_expr(value)
                        if taint:
                            name = _declarator_name(self.a.src, target)
                            if name:
                                self.a.module_env[name] = taint


# ---- 函数级污点分析 ----------------------------------------------------------

class FunctionAnalyzer(object):
    """单个作用域的污点分析（函数体或模块 file-scope）。

    env: {var_name -> Taint}；freed: {var_name} UAF 追踪；param_taints 参数污点播种。
    """

    def __init__(self, analysis, logical_id, env, call_stack=None):
        self.a = analysis
        self.logical_id = logical_id
        self.env = dict(env)
        self.call_stack = call_stack or []
        self.freed = set()
        self.uaf_reported = set()
        # 收集面
        self.local_calls = []
        self.sink_findings = []
        self.returns_taint = None

    # ---- 驱动 ----

    def analyze_function(self, node, param_taints):
        for name, taint in param_taints.items():
            if taint:
                self.env[name] = taint
        body = node.child_by_field_name('body')
        if body is not None:
            self.exec_stmt(body)
        return self

    def analyze_module_scope(self, node):
        self.exec_stmt(node)

    # ---- 语句 ----

    def exec_stmt(self, stmt):
        t = stmt.type
        if t == 'compound_statement':
            for child in stmt.named_children:
                self.exec_stmt(child)
        elif t == 'declaration':
            self.stmt_declaration(stmt)
        elif t == 'expression_statement':
            for child in stmt.named_children:
                self.eval_expr(child)
        elif t == 'if_statement':
            self.stmt_if(stmt)
        elif t in ('while_statement', 'do_statement'):
            self.stmt_loop(stmt)
        elif t == 'for_statement':
            self.stmt_for(stmt)
        elif t == 'for_range_loop':
            self.stmt_for_range(stmt)
        elif t == 'switch_statement':
            self.stmt_switch(stmt)
        elif t == 'return_statement':
            # tree-sitter：return 语句无字段名，取首个命名子节点（表达式）
            for child in stmt.named_children:
                if child.type != 'computed_goto_statement':
                    self.returns_taint = self.eval_expr(child)
                break
        elif t == 'else_clause':
            # else 分支包一层 else_clause：逐条执行内部语句
            for child in stmt.named_children:
                self.exec_stmt(child)
        elif t in ('labeled_statement', 'case_statement', 'default_statement',
                   'try_statement', 'catch_clause', 'handler_clause'):
            for child in stmt.named_children:
                self.exec_stmt(child)
        else:
            for child in stmt.named_children:
                self.eval_expr(child)

    def stmt_declaration(self, stmt):
        for child in stmt.named_children:
            if child.type == 'init_declarator':
                value = child.child_by_field_name('value')
                target = child.child_by_field_name('declarator')
                taint = self.eval_expr(value) if value is not None else None
                if target is not None:
                    self._assign_target(target, taint, value)
            elif child.type in ('struct_specifier', 'class_specifier', 'enum_specifier',
                                'union_specifier'):
                continue
            else:
                self.eval_expr(child)

    def stmt_if(self, stmt):
        condition = stmt.child_by_field_name('condition')
        consequence = stmt.child_by_field_name('consequence')
        alternative = stmt.child_by_field_name('alternative')
        if condition is not None:
            self.eval_expr(condition)
        before = dict(self.env)
        guards = self._rejecting_guards(condition, consequence)
        for name in guards:
            self.env.pop(name, None)
        if consequence is not None:
            self.exec_stmt(consequence)
        after_body = dict(self.env)
        self.env = dict(before)
        if alternative is not None:
            self.exec_stmt(alternative)
        # 污染并集（任一分支污染即保留；守卫变量在 else 侧恢复污点）
        merged = dict(self.env)
        for key, taint in after_body.items():
            merged[key] = taint
        self.env = merged

    def _rejecting_guards(self, condition, consequence):
        """`if (strcmp(x, "..")) return;` 型拒绝式守卫 → body 内 x 视为已校验（清污）。"""
        if condition is None or consequence is None:
            return set()
        names = []
        _collect_identifiers(condition, names)
        guarded = {n for n in names if n in self.env}
        if not guarded:
            return set()
        if not self._body_rejects(consequence):
            return set()
        return guarded

    def _body_rejects(self, node):
        """体末是否以 return/exit/abort/_exit/continue 结束。"""
        last = self._find_last(node)
        if last is None:
            return False
        if last.type in ('return_statement', 'continue_statement'):
            return True
        if last.type == 'expression_statement':
            for child in last.named_children:
                if child.type == 'call_expression':
                    fn = child.child_by_field_name('function')
                    if fn is not None and fn.type == 'identifier':
                        return fn.text.decode('utf-8', 'replace') \
                            in ('exit', '_exit', 'abort', 'quick_exit', '_Exit')
        return False

    def _find_last(self, node):
        last = None
        for child in node.named_children:
            if child.type in ('return_statement', 'continue_statement',
                              'expression_statement', 'compound_statement',
                              'if_statement', 'break_statement'):
                last = child
        if last is not None and last.type == 'compound_statement':
            return self._find_last(last)
        return last

    def stmt_loop(self, stmt):
        condition = stmt.child_by_field_name('condition')
        if condition is not None:
            self.eval_expr(condition)
        body = stmt.child_by_field_name('body')
        if body is not None:
            self.exec_stmt(body)

    def stmt_for(self, stmt):
        for field in ('initializer', 'condition', 'update'):
            child = stmt.child_by_field_name(field)
            if child is not None:
                self.eval_expr(child)
        body = stmt.child_by_field_name('body')
        if body is not None:
            self.exec_stmt(body)

    def stmt_for_range(self, stmt):
        value = stmt.child_by_field_name('value')
        variable = stmt.child_by_field_name('variable')
        taint = self.eval_expr(value) if value is not None else None
        if variable is not None:
            self._assign_target(variable, taint, value)
        body = stmt.child_by_field_name('body')
        if body is not None:
            self.exec_stmt(body)

    def stmt_switch(self, stmt):
        condition = stmt.child_by_field_name('condition')
        if condition is not None:
            self.eval_expr(condition)
        body = stmt.child_by_field_name('body')
        if body is not None:
            # case/default 体按序执行（保守并集近似）
            for child in body.named_children:
                self.exec_stmt(child)

    # ---- 赋值 ----

    def _assign_target(self, target, taint, value_node=None):
        if target is None:
            return
        base = _base_name(target)
        if base is None:
            base = _declarator_name(self.a.src, target)
        if not base:
            return
        if taint is None:
            self.env.pop(base, None)
            if value_node is not None and _is_null_literal(value_node):
                self.freed.discard(base)
            return
        self.env[base] = taint.derive(_line(target), _expr_text(self.a.src, target))
        # rand 结果流入安全令牌上下文 → insecure-random
        if taint.source_kind == 'UNKNOWN' and taint.source_category == 'rand':
            lowered = base.lower()
            if any(p in lowered for p in sink_catalog.RANDOM_SINK_NAME_PATTERNS):
                self._emit_no_taint_finding(RAND_RULE_CODE, _line(target),
                                            _expr_text(self.a.src, target),
                                            'rand()/random() 结果写入安全敏感变量 %s' % base)

    # ---- 表达式污点求值 ----

    def eval_expr(self, node):
        if node is None:
            return None
        t = node.type
        if t == 'identifier':
            return self._read_identifier(node)
        if t == 'call_expression':
            return self.analyze_call(node)
        if t == 'field_expression':
            base_taint = self.eval_expr(node.child_by_field_name('argument'))
            return base_taint
        if t == 'subscript_expression':
            base_taint = self.eval_expr(node.child_by_field_name('argument'))
            self.eval_expr(node.child_by_field_name('index'))
            return base_taint
        if t == 'pointer_expression':
            return self.eval_expr(node.child_by_field_name('argument'))
        if t == 'binary_expression':
            return self.expr_binary(node)
        if t == 'assignment_expression':
            return self.expr_assignment(node)
        if t == 'compound_assignment_expression':
            left = self.eval_expr(node.child_by_field_name('left'))
            right = self.eval_expr(node.child_by_field_name('right'))
            taint = left or right
            if taint:
                self._assign_target(node.child_by_field_name('left'),
                                    taint.derive(_line(node), _expr_text(self.a.src, node)))
            return taint
        if t == 'cast_expression':
            return self.eval_expr(node.child_by_field_name('value'))
        if t == 'conditional_expression':
            self.eval_expr(node.child_by_field_name('condition'))
            body = self.eval_expr(node.child_by_field_name('consequence'))
            alt = self.eval_expr(node.child_by_field_name('alternative'))
            return body or alt
        if t == 'parenthesized_expression':
            children = node.named_children
            return self.eval_expr(children[0]) if children else None
        if t == 'comma_expression':
            result = None
            for child in node.named_children:
                result = self.eval_expr(child)
            return result
        if t == 'initializer_list':
            taint = None
            for child in node.named_children:
                inner = self.eval_expr(child)
                if inner and taint is None:
                    taint = inner
            return taint
        if t == 'unary_expression':
            self.eval_expr(node.child_by_field_name('argument'))
            return None
        if t == 'update_expression':
            argument = node.child_by_field_name('argument')
            return self.eval_expr(argument) if argument is not None else None
        if t == 'delete_expression':
            self.handle_delete(node)
            return None
        if t in ('string_literal', 'number_literal', 'char_literal', 'true',
                 'false', 'null', 'nullptr', 'comment', 'escape_sequence',
                 'literal_suffix'):
            return None
        if t == 'new_expression':
            taint = None
            for child in node.named_children:
                inner = self.eval_expr(child)
                if inner:
                    taint = inner
            return taint
        # 未知表达式：遍历子表达式保证 sink 覆盖，污点保守为 None
        for child in node.named_children:
            self.eval_expr(child)
        return None

    def _read_identifier(self, node):
        name = node.text.decode('utf-8', 'replace')
        taint = self.env.get(name) or self.a.module_env.get(name)
        # UAF：释放后再次读取
        if name in self.freed and name not in self.uaf_reported:
            self.uaf_reported.add(name)
            self._emit_no_taint_finding(UAF_RULE_CODE, _line(node), name,
                                        '%s 在 free/delete 后被再次使用' % name)
        return taint

    def expr_binary(self, node):
        left = node.child_by_field_name('left')
        right = node.child_by_field_name('right')
        operator = node.child_by_field_name('operator')
        op_text = operator.text.decode('utf-8', 'replace') if operator is not None else ''
        if op_text == '>>':
            # std::cin >> var：右值为目标播种 CLI 档污点（全名/基名双检，
            # qualified_identifier 的基名只取最左段 'std' 会遮蔽全名匹配）
            text = _expr_text(self.a.src, left, 40) or ''
            base = _base_name(left) or ''
            if text in CIN_RECEIVERS or base in CIN_RECEIVERS \
                    or text.endswith('::cin') or text == 'cin':
                line = _line(node)
                expr = _expr_text(self.a.src, node, 60)
                taint = Taint('CLI_ARG', 'CLI_ARG', line, expr,
                              [{'kind': 'source', 'line': line, 'expr': expr}])
                self._assign_target(right, taint, right)
                return taint
        left_taint = self.eval_expr(left)
        right_taint = self.eval_expr(right)
        if left_taint or right_taint:
            taint = left_taint or right_taint
            return taint.derive(_line(node), _expr_text(self.a.src, node))
        return None

    def expr_assignment(self, node):
        left = node.child_by_field_name('left')
        right = node.child_by_field_name('right')
        taint = self.eval_expr(right)
        self._assign_target(left, taint, right)
        return taint

    def handle_delete(self, node):
        for child in node.named_children:
            base = _base_name(child)
            if base:
                self.freed.add(base)
            self.eval_expr(child)

    # ---- 调用分析：源播种 + sink 判定 + 污点传播 ----

    def analyze_call(self, node):
        fn = node.child_by_field_name('function')
        args_node = node.child_by_field_name('arguments')
        args = list(args_node.named_children) if args_node is not None else []
        name, leaf = _callee_name(fn)
        arg_taints = [self.eval_expr(arg) for arg in args]
        receiver_taint = None
        if fn is not None and fn.type == 'field_expression':
            receiver_taint = self.eval_expr(fn.child_by_field_name('argument'))

        # calls facts（同文件函数解析 calleeLogicalId；跨文件/函数指针 null 由主控兜底）
        callee_logical = None
        if leaf:
            target = self.a.resolve_local(leaf, len(args))
            if target is not None:
                callee_logical = target.logical_id
        self.local_calls.append({
            'callerLogicalId': self.logical_id,
            'calleeLogicalId': callee_logical,
            'kind': 'call',
            'line': _line(node),
            'file': self.a.rel,
            'calleeText': _expr_text(self.a.src, fn, 60) if fn is not None else name,
        })

        # 1) 源播种（出参写入为副作用；scanf 族同时是 sink，下面统一判）
        source_taint = self._seed_source(node, name, leaf, args, arg_taints)
        if source_taint is False:
            return None  # sanitizer：整体判净

        # 1b) free 族：UAF 追踪（释放后再次读取 → CANDIDATE）
        if leaf in sink_catalog.FREE_FUNCS and args:
            freed_base = _base_name(args[0]) or _declarator_name(self.a.src, args[0])
            if freed_base and not _is_null_literal(args[0]):
                self.freed.add(freed_base)

        # 1c) 格式化写入函数：输出缓冲区继承 fmt/变参污点
        if leaf in sink_catalog.FMT_OUT_WRITERS:
            out_pos = sink_catalog.FMT_OUT_WRITERS[leaf]
            if out_pos < len(args):
                out_taint = None
                for idx in range(out_pos + 1, len(arg_taints)):
                    if arg_taints[idx]:
                        out_taint = arg_taints[idx]
                        break
                if out_taint is not None:
                    out_base = _base_name(args[out_pos]) or \
                        _declarator_name(self.a.src, args[out_pos])
                    if out_base:
                        self.env[out_base] = out_taint.derive(
                            _line(node), _expr_text(self.a.src, args[out_pos]))

        result = source_taint
        if result is None:
            # 2) 本地函数过程间传播（轮1 摘要）
            if leaf and leaf in self.a.functions:
                target = self.a.resolve_local(leaf, len(args))
                if target is not None:
                    result = self._propagate_local(node, target, args, arg_taints)
            # 3) receiver 污点保持（tainted.method()）
            if result is None and receiver_taint:
                result = receiver_taint.derive(_line(node), _expr_text(self.a.src, node))
            # 4) 未知函数：保守传播（污点入 → 污点出），覆盖 strdup/wrapper
            if result is None:
                for taint in arg_taints:
                    if taint:
                        result = taint.derive(_line(node), _expr_text(self.a.src, node))
                        break

        # sink 判定（所有调用形态统一；源函数里 scanf 族在此出证）
        self._check_sink(node, name, leaf, args, arg_taints)
        return result

    def _seed_source(self, node, name, leaf, args, arg_taints):
        """源函数播种。返回 Taint（新污点）/ False（sanitizer 判净）/ None（非源）。"""
        line = _line(node)
        expr = _expr_text(self.a.src, node)
        if leaf == 'getenv':
            literal = _string_literal_value(args[0]) if args else None
            if literal is not None:
                upper = literal.upper()
                if upper in sink_catalog.CGI_ENV_VARS:
                    kind, category = sink_catalog.CGI_ENV_VARS[upper]
                    self.a.cgi_signal = True
                    return Taint(kind, category, line, expr,
                                 [{'kind': 'source', 'line': line, 'expr': expr}])
                if upper.startswith('HTTP_'):
                    self.a.cgi_signal = True
                    return Taint('WEB_REQUEST', 'HTTP_HEADER', line, expr,
                                 [{'kind': 'source', 'line': line, 'expr': expr}])
            # 非常量/普通环境变量：UNKNOWN 档（SERVER_META 细档）
            return Taint('UNKNOWN', 'SERVER_META', line, expr,
                         [{'kind': 'source', 'line': line, 'expr': expr}])
        if leaf in sink_catalog.STDIN_READ_FUNCS or leaf in sink_catalog.IO_READ_FUNCS:
            kind = 'CLI_ARG' if leaf in sink_catalog.STDIN_READ_FUNCS else 'UNKNOWN'
            category = 'CLI_ARG' if kind == 'CLI_ARG' else None
            taint = Taint(kind, category, line, expr,
                          [{'kind': 'source', 'line': line, 'expr': expr}])
            # 出参写入污点（缓冲区本身成为污点数据）
            out_positions = sink_catalog.OUT_PARAM_SOURCES.get(leaf, ())
            if name == 'std::getline':
                out_positions = (1,)
            for pos in out_positions:
                if pos < len(args):
                    base = _base_name(args[pos]) or \
                        _declarator_name(self.a.src, args[pos])
                    if base:
                        self.env[base] = taint.derive(_line(node),
                                                      _expr_text(self.a.src, args[pos]))
            return taint
        if leaf in sink_catalog.RANDOM_FUNCS:
            return Taint('UNKNOWN', 'rand', line, expr,
                         [{'kind': 'source', 'line': line, 'expr': expr}])
        if leaf in sink_catalog.SANITIZER_FUNCS:
            return False
        return None

    def _propagate_local(self, node, target, args, arg_taints):
        """同文件函数调用：按轮1 摘要传播（实参污点 → 被调函数 sink 命中 + 返回污点继承）。"""
        if target.logical_id in self.call_stack or \
                len(self.call_stack) >= self.a.max_call_depth:
            return None
        param_names = target.params
        incoming = []
        for idx, taint in enumerate(arg_taints):
            if taint and idx < len(param_names):
                incoming.append((param_names[idx], taint))
        # 实参污点触达被调函数内的 sink：跨函数 finding（源帧 + 调用点传播帧 + sink 帧）
        for param_name, taint in incoming:
            if taint.source_kind == 'SYMBOLIC':
                continue  # 轮1 符号污点不出证（只进摘要）
            for hit in target.param_sinks.get(param_name, []):
                self._emit_cross_function_finding(target, hit, taint, node)
        if target.returns_direct_source:
            for _, taint in incoming:
                return taint.derive(_line(node), _expr_text(self.a.src, node))
            return Taint('UNKNOWN', 'helper-return', _line(node),
                         _expr_text(self.a.src, node),
                         [{'kind': 'source', 'line': _line(node),
                           'expr': (target.name or 'helper') + '()'}])
        if target.returns_param_taint:
            for _, taint in incoming:
                return taint.derive(_line(node), _expr_text(self.a.src, node))
        return None

    # ---- sink 判定 ----

    def _check_sink(self, node, name, leaf, args, arg_taints):
        rule_code, positions, fmt_pos = self._match_sink(name, leaf)
        if not rule_code:
            return
        line = _line(node)
        expr_text = _expr_text(self.a.src, node) or (name or leaf or '')

        def arg(idx):
            return args[idx] if idx < len(args) else None

        def taint_at(idx):
            return arg_taints[idx] if idx < len(arg_taints) else None

        if rule_code == CMD_RULE_CODE:
            for taint in arg_taints:
                if taint:
                    self._emit_finding(rule_code, node, line, expr_text, taint, 'PROVEN')
                    return
            return  # system("常量") 不报

        if rule_code == FMT_RULE_CODE:
            pos = fmt_pos if fmt_pos is not None else (positions[0] if positions else 0)
            fmt_node = arg(pos)
            if fmt_node is not None and fmt_node.type == 'string_literal':
                return  # 字面量格式串安全
            taint = taint_at(pos)
            if taint:
                self._emit_finding(rule_code, node, line, expr_text, taint, 'PROVEN')
                return
            if fmt_node is not None and fmt_node.type not in ('number_literal',):
                self._emit_no_taint_finding(rule_code, line, expr_text,
                                            '格式串非常量（外部可控风险）')
            return

        if rule_code == BUF_RULE_CODE:
            if leaf in sink_catalog.BOUNDED_COPY_FUNCS:
                # strncpy/strncat：bound（arg2）常量安全；bound 污点 PROVEN
                bound_node = arg(2)
                if bound_node is not None and bound_node.type == 'number_literal':
                    return
                if taint_at(2):
                    self._emit_finding(rule_code, node, line, expr_text,
                                       taint_at(2), 'PROVEN')
                    return
                src_node = arg(1)
                if taint_at(1):
                    self._emit_finding(rule_code, node, line, expr_text,
                                       taint_at(1), 'PROVEN')
                elif src_node is not None and src_node.type == 'identifier':
                    self._emit_no_taint_finding(rule_code, line, expr_text,
                                                '非常量来源拷贝到定长缓冲（%s）' % leaf)
                return
            if leaf in ('sprintf', 'vsprintf', 'swprintf'):
                # 污点格式串由 format-string 规则同点出证，此处只看字面量格式 + 污点实参
                for idx in range(2, len(arg_taints)):
                    if arg_taints[idx]:
                        self._emit_finding(rule_code, node, line, expr_text,
                                           arg_taints[idx], 'PROVEN')
                        return
                return
            # strcpy/strcat：src 实参污点
            src_taint = taint_at(1)
            if src_taint:
                self._emit_finding(rule_code, node, line, expr_text, src_taint, 'PROVEN')
            return

        if rule_code == MEMCPY_RULE_CODE:
            size_taint = taint_at(2)
            if size_taint:
                self._emit_finding(rule_code, node, line, expr_text, size_taint, 'PROVEN')
                return
            dest_taint = taint_at(0)
            if dest_taint:
                self._emit_finding(rule_code, node, line, expr_text, dest_taint, 'PROVEN')
            return

        if rule_code == SCANF_RULE_CODE:
            pos = fmt_pos if fmt_pos is not None else (positions[0] if positions else 0)
            fmt_node = arg(pos)
            literal = _string_literal_value(fmt_node)
            if literal is not None and self._fmt_unbounded(literal):
                # 格式串污点（攻击者控格式）→ PROVEN；否则无界 %s → CANDIDATE
                if taint_at(pos):
                    self._emit_finding(rule_code, node, line, expr_text,
                                       taint_at(pos), 'PROVEN')
                else:
                    self._emit_no_taint_finding(rule_code, line, expr_text,
                                                '格式串含无宽度 %s/%%[（%s）' % (literal[:30], leaf))
            elif taint_at(pos):
                self._emit_finding(rule_code, node, line, expr_text,
                                   taint_at(pos), 'PROVEN')
            return

        if rule_code == PATH_RULE_CODE:
            taint = taint_at(0)
            if taint:
                self._emit_finding(rule_code, node, line, expr_text, taint, 'PROVEN')
            return

        if rule_code == SQL_RULE_CODE:
            pos = fmt_pos if fmt_pos is not None else (positions[0] if positions else 1)
            taint = taint_at(pos)
            if taint:
                self._emit_finding(rule_code, node, line, expr_text, taint, 'PROVEN')
            return

        if rule_code == ALLOC_RULE_CODE:
            pos = fmt_pos if fmt_pos is not None else (positions[0] if positions else 0)
            taint = taint_at(pos)
            if taint:
                self._emit_finding(rule_code, node, line, expr_text, taint, 'PROVEN')
            return

    @staticmethod
    def _fmt_unbounded(literal):
        """scanf 格式串是否含无宽度 %s / %[ 。"""
        for spec in re.finditer(r'%(\d*)(.)', literal):
            width, conv = spec.group(1), spec.group(2)
            if conv in ('s', '[') and not width:
                return True
        return False

    def _match_sink(self, name, leaf):
        """(rule_code, 默认实参位, fmt 覆盖位)。全名精确优先，叶子名兜底。"""
        for sink in sink_catalog.SINKS:
            extra = sink.get('fmt_positions') or {}
            if name and name in sink['func_names']:
                return sink['rule_code'], sink['arg_positions'], None
            if name and name in extra:
                return sink['rule_code'], [extra[name]], extra[name]
        if leaf:
            for sink in sink_catalog.SINKS:
                if leaf in sink['func_names']:
                    return sink['rule_code'], sink['arg_positions'], None
                extra = sink.get('fmt_positions') or {}
                if leaf in extra:
                    return sink['rule_code'], [extra[leaf]], extra[leaf]
        return None, None, None

    # ---- finding 构造 ----

    def _emit_finding(self, rule_code, node, line, expr_text, taint, verdict):
        vtype, severity, title, fix = rule_meta(rule_code)
        trace = list(taint.steps)
        trace.append({'kind': 'sink', 'line': line, 'expr': expr_text})
        normalized_trace = [{'kind': step['kind'], 'file': self.a.rel,
                             'line': step['line'], 'logicalId': self.logical_id,
                             'expr': step['expr']} for step in trace]
        chain = {
            'entry': self._entry(),
            'nodes': [{'logicalId': self.logical_id,
                       'name': self.logical_id.split('#')[-1],
                       'file': self.a.rel, 'line': line}],
            'edges': [],
            'verdict': verdict,
            'coverage': {'status': 'COMPLETE'},
        }
        confidence = _VERDICT_CONFIDENCE[verdict]
        coarse = coarse_source_kind(taint.source_kind)
        fine = fine_source_category(taint.source_kind, taint.source_category)
        finding = {
            'ruleCode': rule_code,
            'type': vtype,
            'severity': severity,
            'file': self.a.rel,
            'line': line,
            'verdict': verdict,
            'confidence': confidence,
            'methodName': self.logical_id,
            'message': '%s：%s' % (title, expr_text),
            'fix': fix,
            'trace': normalized_trace,
            'chains': [chain],
            'sanitizers': [],
            'sourceKind': coarse,
            'sourceCategory': fine,
            'scoreBreakdown': {
                'score': confidence,
                'basePercent': base_percent_for(coarse),
                'propagationRatio': 1.0 if verdict == 'PROVEN' else 0.0,
                'gapCreditRatio': 0.0,
                'sinkConfirmed': verdict == 'PROVEN',
                'totalChains': 1,
                'completedChains': 1,
                'sinkConfirmedChains': 1 if verdict == 'PROVEN' else 0,
                'formula': 'staticVerdict',
                'sourceKind': coarse,
                'sourceCategory': fine,
            },
        }
        self.sink_findings.append(finding)

    def _emit_cross_function_finding(self, target, hit, taint, call_node):
        """实参污点 → 被调函数内 sink（同文件过程间链）。"""
        rule_code = hit['ruleCode']
        sink_line = hit['line']
        vtype, severity, title, fix = rule_meta(rule_code)
        call_line = _line(call_node)
        trace = list(taint.steps)
        trace.append({'kind': 'propagation', 'line': call_line,
                      'expr': _expr_text(self.a.src, call_node)})
        trace.append({'kind': 'sink', 'line': sink_line, 'expr': hit.get('expr') or rule_code})
        normalized = [{'kind': step['kind'], 'file': self.a.rel, 'line': step['line'],
                       'logicalId': target.logical_id if step['kind'] == 'sink' else self.logical_id,
                       'expr': step['expr']} for step in trace]
        chain = {
            'entry': self._entry(),
            'nodes': [
                {'logicalId': self.logical_id, 'name': self.logical_id.split('#')[-1],
                 'file': self.a.rel, 'line': call_line},
                {'logicalId': target.logical_id, 'name': target.name,
                 'file': self.a.rel, 'line': sink_line},
            ],
            'edges': [{'from': self.logical_id, 'to': target.logical_id, 'kind': 'call',
                       'line': call_line}],
            'verdict': 'PROVEN',
            'coverage': {'status': 'COMPLETE'},
        }
        coarse = coarse_source_kind(taint.source_kind)
        fine = fine_source_category(taint.source_kind, taint.source_category)
        finding = {
            'ruleCode': rule_code,
            'type': vtype,
            'severity': severity,
            'file': self.a.rel,
            'line': sink_line,
            'verdict': 'PROVEN',
            'confidence': PROVEN,
            'methodName': target.logical_id,
            'message': '%s（过程间：%s → %s）' % (title, self.logical_id.split('#')[-1],
                                                target.name),
            'fix': fix,
            'trace': normalized,
            'chains': [chain],
            'sanitizers': [],
            'sourceKind': coarse,
            'sourceCategory': fine,
            'scoreBreakdown': {
                'score': PROVEN,
                'basePercent': base_percent_for(coarse),
                'propagationRatio': 1.0,
                'gapCreditRatio': 0.0,
                'sinkConfirmed': True,
                'totalChains': 1,
                'completedChains': 1,
                'sinkConfirmedChains': 1,
                'formula': 'staticVerdict',
                'sourceKind': coarse,
                'sourceCategory': fine,
            },
        }
        self.sink_findings.append(finding)

    def _emit_no_taint_finding(self, rule_code, line, expr_text, message):
        vtype, severity, title, fix = rule_meta(rule_code)
        confidence = CANDIDATE
        finding = {
            'ruleCode': rule_code,
            'type': vtype,
            'severity': severity,
            'file': self.a.rel,
            'line': line,
            'verdict': 'CANDIDATE',
            'confidence': confidence,
            'methodName': self.logical_id,
            'message': '%s：%s' % (title, message),
            'fix': fix,
            'trace': [{'kind': 'sink', 'file': self.a.rel, 'line': line,
                       'logicalId': self.logical_id, 'expr': expr_text}],
            'chains': [{
                'entry': self._entry(),
                'nodes': [{'logicalId': self.logical_id,
                           'name': self.logical_id.split('#')[-1],
                           'file': self.a.rel, 'line': line}],
                'edges': [],
                'verdict': 'CANDIDATE',
                'coverage': {'status': 'PARTIAL'},
            }],
            'sanitizers': [],
            'sourceKind': 'UNKNOWN',
            'sourceCategory': None,
            'scoreBreakdown': {
                'score': confidence,
                'basePercent': base_percent_for('UNKNOWN'),
                'propagationRatio': 0.0,
                'gapCreditRatio': 0.0,
                'sinkConfirmed': False,
                'totalChains': 1,
                'completedChains': 1,
                'sinkConfirmedChains': 0,
                'formula': 'staticVerdict',
            },
        }
        self.sink_findings.append(finding)

    def _entry(self):
        # M0：C/C++ 无框架路由声明，入口统一 UNKNOWN（CGI 入口 M1）
        return {'type': 'UNKNOWN'}


# ---- 模式规则（无污点链）----------------------------------------------------

class PatternDetector(object):
    """hardcoded-secret / weak-crypto / insecure-temp-file / dangerous-api / 宏密钥。"""

    def __init__(self, analysis):
        self.a = analysis
        self.findings = []

    def run(self, root):
        self._walk(root)
        return self.findings

    def _walk(self, node):
        t = node.type
        if t == 'preproc_def':
            self._check_macro_secret(node)
        elif t == 'init_declarator':
            self._check_literal_secret(node)
        elif t == 'call_expression':
            self._check_call(node)
        for child in node.named_children:
            self._walk(child)

    def _check_macro_secret(self, node):
        """#define API_KEY "sk-123..." 形态（C 高频）。"""
        name_node = None
        for child in node.named_children:
            if child.type == 'identifier':
                name_node = child
                break
        if name_node is None:
            return
        name = name_node.text.decode('utf-8', 'replace')
        lowered = name.lower()
        if not any(p in lowered for p in sink_catalog.SECRET_NAME_PATTERNS):
            return
        value_text = self.a.src[node.start_byte:node.end_byte].decode('utf-8', 'replace')
        m = re.search(r'"([^"]+)"', value_text)
        if not m or not m.group(1):
            return
        text = m.group(1)
        if len(text) < 8:
            return
        low = text.lower()
        for marker in sink_catalog.SECRET_PLACEHOLDER_MARKERS:
            if marker in low:
                return
        if text.isdigit():
            return
        self._emit('cpp-hardcoded-secret', _line(node), name,
                   '宏定义硬编码敏感值 %s = "%s..."' % (name, text[:6]), 'CANDIDATE')

    def _check_literal_secret(self, node):
        value = node.child_by_field_name('value')
        if value is None or value.type != 'string_literal':
            return
        target = node.child_by_field_name('declarator')
        if target is None:
            return
        name = _declarator_name(self.a.src, target) or _base_name(target)
        if not name:
            return
        lowered = name.lower()
        if not any(p in lowered for p in sink_catalog.SECRET_NAME_PATTERNS):
            return
        text = _string_literal_value(value) or ''
        if len(text) < 8:
            return
        low = text.lower()
        for marker in sink_catalog.SECRET_PLACEHOLDER_MARKERS:
            if marker in low:
                return
        if text.isdigit():
            return
        self._emit('cpp-hardcoded-secret', _line(node), name,
                   '硬编码敏感值 %s = "%s..."' % (name, text[:6]), 'CANDIDATE')

    def _check_call(self, node):
        fn = node.child_by_field_name('function')
        args_node = node.child_by_field_name('arguments')
        args = list(args_node.named_children) if args_node is not None else []
        name, leaf = _callee_name(fn)
        candidates = {name, leaf}
        candidates.discard(None)
        if candidates & sink_catalog.WEAK_CRYPTO_FUNCS:
            self._emit('cpp-weak-crypto', _line(node), name or leaf,
                       '弱加密算法调用（%s）' % (name or leaf), 'CANDIDATE')
            return
        if leaf == 'EVP_get_digestbyname' and args:
            literal = _string_literal_value(args[0])
            if literal and literal.lower().replace('-', '') \
                    in sink_catalog.WEAK_CRYPTO_DIGEST_LITERALS:
                self._emit('cpp-weak-crypto', _line(node), 'EVP_get_digestbyname',
                           '弱哈希算法（%s）' % literal, 'CANDIDATE')
                return
        if candidates & sink_catalog.INSECURE_TEMP_FUNCS:
            self._emit('cpp-insecure-temp-file', _line(node), name or leaf,
                       '不安全临时文件 API（%s，已被 mkstemp 取代）' % (name or leaf), 'PROVEN')
            return
        if candidates & sink_catalog.BANNED_APIS:
            self._emit('cpp-dangerous-api', _line(node), name or leaf,
                       '禁用 API gets（无长度上限必然可溢出）', 'CANDIDATE')

    def _emit(self, rule_code, line, name, message, verdict):
        vtype, severity, title, fix = rule_meta(rule_code)
        logical_id = 'cpp:%s#%s' % (self.a.rel, name)
        confidence = _VERDICT_CONFIDENCE[verdict]
        confirmed = verdict == 'PROVEN'
        self.findings.append({
            'ruleCode': rule_code,
            'type': vtype,
            'severity': severity,
            'file': self.a.rel,
            'line': line,
            'verdict': verdict,
            'confidence': confidence,
            'methodName': logical_id,
            'message': '%s：%s' % (title, message),
            'fix': fix,
            'trace': [{'kind': 'sink', 'file': self.a.rel, 'line': line,
                       'logicalId': logical_id, 'expr': name}],
            'chains': [],
            'sanitizers': [],
            'sourceKind': 'UNKNOWN',
            'sourceCategory': None,
            'scoreBreakdown': {
                'score': confidence,
                'basePercent': base_percent_for('UNKNOWN'),
                'propagationRatio': 0.0,
                'gapCreditRatio': 0.0,
                'sinkConfirmed': confirmed,
                'totalChains': 0,
                'completedChains': 0,
                'sinkConfirmedChains': 1 if confirmed else 0,
                'formula': 'staticVerdict',
            },
        })


# ---- 文件分析入口 ------------------------------------------------------------

def analyze_file(rel, source, options=None, dialect='c'):
    """分析单个 C/C++ 文件 → (analysis, parse_errors)。"""
    analysis = FileAnalysis(rel, source.encode('utf-8', 'replace'), dialect,
                            options or {})
    try:
        tree, error_count = ts_parser.parse_source(source, dialect)
    except Exception as err:  # noqa: BLE001 - 任意解析异常都要转 parseErrors
        return analysis, [{'file': rel, 'message': 'ParseError: %s' % err}]
    parse_errors = []
    if error_count:
        parse_errors.append({'file': rel,
                             'message': 'tree-sitter error nodes: %d（容错解析，结果可能不完整）'
                                        % error_count})

    indexer = ModuleIndexer(analysis)
    indexer.run(tree.root_node)

    # 轮1：参数符号污摘要（param_sinks / returns_*）
    for infos in analysis.functions.values():
        for info in infos:
            param_taints = {}
            for i, param in enumerate(info.params):
                param_taints[param] = Taint('SYMBOLIC', 'param:%d' % i,
                                            _line(info.node), param,
                                            [{'kind': 'source', 'line': _line(info.node),
                                              'expr': param}])
            analyzer = FunctionAnalyzer(analysis, info.logical_id, {})
            analyzer.analyze_function(info.node, param_taints)
            # 摘要期 finding 反查：哪个参数符号触达了哪个 sink（轮2 按摘要正式出证）
            for finding in analyzer.sink_findings:
                if finding.get('sourceKind') != 'SYMBOLIC':
                    continue
                first = (finding.get('trace') or [{}])[0]
                expr = str(first.get('expr') or '')
                for param in info.params:
                    if expr == param or expr.startswith(param + ' '):
                        hits = info.param_sinks.setdefault(param, [])
                        hits.append({
                            'ruleCode': finding['ruleCode'],
                            'line': finding['line'],
                            'expr': (finding.get('message') or '').split('：', 1)[-1],
                        })
                        break
            if analyzer.returns_taint:
                if analyzer.returns_taint.source_kind == 'SYMBOLIC':
                    info.returns_param_taint = True
                else:
                    info.returns_direct_source = True

    # 轮2：真实污点正式分析（argv / getenv / IO 源 + 模块级污点变量）
    for infos in analysis.functions.values():
        for info in infos:
            analyzer = FunctionAnalyzer(analysis, info.logical_id,
                                        {}, call_stack=[info.logical_id])
            analyzer.analyze_function(info.node, _entry_param_taints(info))
            analysis.findings.extend(analyzer.sink_findings)
            analysis.calls.extend(analyzer.local_calls)

    # 模块级初始化器（file-scope 里的 sink 调用在索引期已出证）
    if indexer.module_analyzer is not None:
        analysis.findings.extend(indexer.module_analyzer.sink_findings)
        analysis.calls.extend(indexer.module_analyzer.local_calls)

    # 模式规则
    pattern = PatternDetector(analysis)
    analysis.findings.extend(pattern.run(tree.root_node))

    # 去重（同规则同文件同行保留更强 verdict：过程间 PROVEN 不被同点 CANDIDATE 遮蔽）
    rank = {'PROVEN': 3, 'CANDIDATE': 2, 'SANITIZED': 1, 'INCONCLUSIVE': 0}
    seen = {}
    for finding in analysis.findings:
        key = (finding['ruleCode'], finding['file'], finding['line'])
        existing = seen.get(key)
        if existing is None or rank.get(finding['verdict'], 0) > rank.get(existing['verdict'], 0):
            seen[key] = finding
    analysis.findings = list(seen.values())
    return analysis, parse_errors


def _entry_param_taints(info):
    """main 函数 argv 播种（CLI 档污点）；其余函数无入口播种。"""
    if info.name != 'main':
        return {}
    argv_name = None
    for param in info.params:
        if param and 'argv' in param.lower():
            argv_name = param
            break
    if argv_name is None and len(info.params) > 1:
        argv_name = info.params[1]
    if not argv_name:
        return {}
    line = _line(info.node)
    taint = Taint('CLI_ARG', 'CLI_ARG', line, argv_name,
                  [{'kind': 'source', 'line': line, 'expr': argv_name}])
    return {argv_name: taint}
