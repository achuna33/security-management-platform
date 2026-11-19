# PYTHON_SAST 污点引擎：标准库 ast，函数级污点 + 同文件跨函数摘要传播。
# 深度基线对齐 node-analysis-worker（handler 种子 → 数据流传播 → sink 判定 → verdict 分级）。
#
# 两轮分析：
#   round1 摘要——每个函数以"参数独立污点标记"跑一遍，记录参数可触达的 sink
#   与返回值污点来源；round2 真实污点——框架源（flask/django/fastapi request 单例）
#   与模块级污点变量驱动，本地函数调用按摘要传播（实参污→形参 sink 命中、返回污点继承），
#   触达 sink 的链路必然携带真实源，故 PROVEN；高危无污形态（shell=True、eval 非常量、
#   非 SafeLoader yaml 等）降为 CANDIDATE。
from __future__ import annotations

import ast
import hashlib
import io
import re
import sys
import tokenize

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

SQL_RULE_CODES = {'python-sql-injection-raw-execute', 'python-sql-injection-sqlalchemy-text'}
YAML_RULE_CODE = 'python-yaml-deserialization'
WEAK_CRYPTO_RULE_CODE = 'python-weak-crypto'
CMD_RULE_CODE = 'python-command-injection'
CODE_EXEC_RULE_CODE = 'python-code-execution'
PICKLE_RULE_CODE = 'python-pickle-deserialization'

YAML_SAFE_LOADERS = {'SafeLoader', 'CSafeLoader', 'safe_load'}

SECRET_NAME_PATTERNS = (
    'secret', 'password', 'passwd', 'pwd', 'token', 'api_key', 'apikey',
    'access_key', 'private_key', 'auth_key', 'credentials',
)
SECRET_PLACEHOLDER_MARKERS = (
    'change', 'changeme', 'xxx', 'example', 'placeholder', 'your', '${',
    'os.environ', 'todo', 'fixme', 'to-be', 'dummy', 'sample', 'insert',
    'placeholder', 'redacted', '<', '...', 'none', 'null', 'dev',
)


# sourceKind 粗档映射（TODO-138 平台契约）：sourceKind 用粗档（WEB_REQUEST/FILE_UPLOAD/CLI_ARG），
# 细档（HTTP_PARAMETER/HTTP_BODY/HTTP_HEADER/COOKIE）放 sourceCategory——与 php/node worker 对齐；
# 否则主控 WEB_SOURCE_KINDS={WEB_REQUEST,FILE_UPLOAD} 匹配不上，污点漏洞会被误标「未发现输入源」。
COARSE_SOURCE_KINDS = {
    'HTTP_PARAMETER': 'WEB_REQUEST',
    'HTTP_BODY': 'WEB_REQUEST',
    'HTTP_HEADER': 'WEB_REQUEST',
    'HTTP_COOKIE': 'WEB_REQUEST',
    'COOKIE': 'WEB_REQUEST',
}


def coarse_source_kind(kind):
    return COARSE_SOURCE_KINDS.get(kind, kind)


# TODO-203 契约第二批：basePercent 维度（contracts/source-taxonomy-v1 唯一权威刻度，
# tests/test_taxonomy.py 断言与 taxonomy.json 一致——任一漂移即测试失败）。
# CLI_ARG 是 Python 方言粗档（契约 categories 有 CLI_ARG 细档、kinds 无对应档）→
# 映射 UNKNOWN(20) 保守值（CLI 输入源置信度低于 Web 入口，与契约 UNKNOWN 档语义吻合）。
SOURCE_KIND_BASE_PERCENT = {
    'WEB_REQUEST': 50,
    'FILE_UPLOAD': 45,
    'CLI_ARG': 20,
    'UNKNOWN': 20,
}


def base_percent_for(kind):
    return SOURCE_KIND_BASE_PERCENT.get(kind, 20)


def fine_source_category(kind, category):
    """细档对齐 PHP 契约：HTTP_* 枚举优先；已是粗档名（helper-return 场景）用原 category。"""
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
    def __init__(self, name, node, logical_id, params, decorators):
        self.name = name
        self.node = node
        self.logical_id = logical_id
        self.params = params
        self.decorators = decorators
        self.is_handler = False
        self.route_method = None
        self.route_path = None
        # 路由装饰器形态猜的框架（flask/fastapi/web）；django 约定视图（_mark_handler）为 None
        self.framework = None
        # round1 摘要
        self.param_sinks = {}            # param -> [{'ruleCode','line','expr'}] 参数可触达的 sink
        self.returns_param_taint = False # 参数污点可流到返回值
        self.returns_direct_source = False  # 函数内直接产生框架源污点并 return


def _lineno(node):
    return getattr(node, 'lineno', 0) or 0


def _expr_text(node):
    try:
        return ast.unparse(node)
    except Exception:
        return None


# ---- handler 参数注入播种（各语言 Web 输入源判定调研 §10-2）--------------------

SIMPLE_PARAM_TYPES = frozenset({'str', 'int', 'float', 'bool', 'bytes', 'complex'})
# 标量集合注解（list[str] 等）按 query 形参处理
SEQUENCE_PARAM_ANNOTATIONS = frozenset({'List', 'list', 'Set', 'set', 'Tuple', 'tuple', 'Dict', 'dict'})
REQUEST_PARAM_ANNOTATIONS = frozenset({'Request', 'HttpRequest'})
# Flask '<var>' / '<int:id>' 与 FastAPI '{var}' / '{var:path}' 两种模板变量形态
_PATH_VAR_RE = re.compile(r'<(?:[a-zA-Z_][\w]*:)?([A-Za-z_][A-Za-z0-9_]*)\s*>|\{([A-Za-z_][A-Za-z0-9_]*)(?::[^{}]*)?\}')


def _annotation_kind(ann):
    """形参注解 → simple（标量/query）/ model（自定义模型 body 绑定）/ request（载体）/ None（无注解）。"""
    if ann is None:
        return None
    if isinstance(ann, ast.Name):
        if ann.id in SIMPLE_PARAM_TYPES:
            return 'simple'
        if ann.id in REQUEST_PARAM_ANNOTATIONS:
            return 'request'
        return 'model'
    if isinstance(ann, ast.Attribute):
        return 'request' if ann.attr in REQUEST_PARAM_ANNOTATIONS else 'model'
    if isinstance(ann, ast.Subscript):
        base = ann.value.id if isinstance(ann.value, ast.Name) else ''
        if base == 'Optional':
            inner = ann.slice
            if isinstance(inner, ast.Tuple) and inner.elts:
                inner = inner.elts[0]
            return _annotation_kind(inner) if isinstance(inner, (ast.Name, ast.Attribute, ast.Subscript)) else 'model'
        if base in SEQUENCE_PARAM_ANNOTATIONS:
            return 'simple'
        return 'model'
    return 'model'


def _handler_param_bindings(analysis, info):
    """handler 形参 → (name, kind, category) 播种表。

    - 路由模板变量（Flask '/u/<name>'、FastAPI '/u/{name}'）：path 参数，任何装饰器风格都播
    - fastapi 信号（装饰器猜 fastapi 或文件 import fastapi）：无注解/标量注解 = query 形参；
      自定义模型 = body 绑定整对象；Request 载体 = 整对象污点
    - flask/web 风格：除模板变量与 Request 载体外不播（Flask 不注入额外形参，保 precision）
    """
    bindings = []
    path_vars = set()
    if info.route_path:
        for m in _PATH_VAR_RE.finditer(info.route_path):
            path_vars.add(m.group(1) or m.group(2))
    all_args = info.node.args.posonlyargs + info.node.args.args + info.node.args.kwonlyargs
    fastapi = info.framework == 'fastapi' or analysis.is_fastapi_file()
    for arg in all_args:
        kind_of = _annotation_kind(arg.annotation)
        if kind_of == 'request':
            bindings.append((arg.arg, 'WEB_REQUEST', None))
        elif arg.arg in path_vars:
            bindings.append((arg.arg, 'HTTP_PARAMETER', 'HTTP_PARAMETER'))
        elif fastapi:
            if kind_of in ('simple', None):
                bindings.append((arg.arg, 'HTTP_PARAMETER', 'HTTP_PARAMETER'))
            else:
                bindings.append((arg.arg, 'HTTP_BODY', 'HTTP_BODY'))
    return bindings


def handler_param_taints(analysis, info):
    """round2 handler 参数注入播种表（调研 §10-2）；非 handler / django 约定视图返回空。"""
    if not info.is_handler or not info.framework:
        return {}
    line = _lineno(info.node)
    taints = {}
    for name, kind, category in _handler_param_bindings(analysis, info):
        taints[name] = Taint(kind, category, line, name, [
            {'kind': 'source', 'line': line, 'expr': name},
        ])
    return taints


class FileAnalysis(object):
    """单文件分析上下文：import 表、函数索引、模块级污点变量、findings 收集。"""

    def __init__(self, rel, options):
        self.rel = rel
        self.options = options or {}
        self.max_call_depth = int(self.options.get('maxCallDepth') or MAX_CALL_DEPTH)
        self.imports = {}        # alias -> module（import os / import os as o）
        self.from_imports = {}   # name -> module.name（from os import system）
        self.request_aliases = set()  # Request 载体形参名（def v(req: Request) → req 视同 request 单例）
        self.functions = {}      # name -> FunctionInfo（后定义覆盖先定义，与运行语义一致）
        self.module_env = {}     # 模块级变量污点
        self.symbols = []
        self.routes = []
        self.calls = []
        self.findings = []
        self.framework_hints = set()
        self.source_bytes = b''
        self.source_sha256 = None
        self.line_byte_offsets = []
        self.decorator_tokens = []

    def method_boundary(self, node, qualified_name):
        end_line = getattr(node, 'end_lineno', None)
        end_column = getattr(node, 'end_col_offset', None)
        if end_line is None or end_column is None:
            return None
        start_line = node.lineno
        start_column = node.col_offset
        if node.decorator_list:
            first_line = min(decorator.lineno for decorator in node.decorator_list)
            candidates = [position for position in self.decorator_tokens
                          if position[0] <= first_line and position[1] == node.col_offset]
            if not candidates:
                return None
            start_line, start_column = max(candidates)
        return {
            'contractVersion': 2, 'file': self.rel, 'methodName': node.name,
            'qualifiedName': qualified_name, 'sourceSha256': self.source_sha256,
            'byteStart': self.line_byte_offsets[start_line - 1] + start_column,
            'byteEndExclusive': self.line_byte_offsets[end_line - 1] + end_column,
            'parser': 'python/ast', 'parserVersion': sys.version.split()[0],
            'parseStatus': 'PARSED', 'bodyState': 'BODY_PRESENT',
        }

    # ---- import / 名字解析 -------------------------------------------------

    def register_import(self, node):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.asname:
                    self.imports[alias.asname] = alias.name
                else:
                    # import os.path：绑定名是 "os"，全名解析时以顶层名为准拼接
                    top = alias.name.split('.')[0]
                    self.imports[top] = top
        elif isinstance(node, ast.ImportFrom):
            if not node.module or node.level:
                return
            for alias in node.names:
                if alias.name == '*':
                    continue
                bound = alias.asname or alias.name
                self.from_imports[bound] = node.module + '.' + alias.name

    def resolve_name(self, name):
        """裸名 → from-import 全名；未命中返回原样。"""
        return self.from_imports.get(name, name)

    def resolve_call_name(self, node):
        """Call（或 .func 属性链）→ 全限定名字符串（import 解析后）。"""
        parts = []
        cur = node.func if isinstance(node, ast.Call) else node
        while isinstance(cur, ast.Attribute):
            parts.append(cur.attr)
            cur = cur.value
        if isinstance(cur, ast.Name):
            base = cur.id
            mapped = self.imports.get(base)
            if mapped:
                base = mapped
            else:
                base = self.from_imports.get(base, base)
            parts.append(base)
            parts.reverse()
            return '.'.join(parts)
        if isinstance(cur, ast.Call):
            return None  # 如 factory().execute()，receiver 不可解析
        return None

    def attr_chain(self, node):
        """属性链文本（request.args.get），非链式返回 None。"""
        parts = []
        cur = node
        while isinstance(cur, ast.Attribute):
            parts.append(cur.attr)
            cur = cur.value
        if isinstance(cur, ast.Name):
            parts.append(cur.id)
            parts.reverse()
            return '.'.join(parts)
        return None

    # 源单例归一名表（调研 §10-2）：from flask import request as req 的 from-import 全名
    REQUEST_IMPORT_FULLNAMES = frozenset({'flask.request'})

    def is_fastapi_file(self):
        """文件级 FastAPI 强信号（调研 §10-2）：装饰器对象名猜测（app/flask/router/api）
        对 @app.get 这类两框架同形装饰器不可靠，import fastapi 才是强证据。"""
        for full in self.from_imports.values():
            if full == 'fastapi' or full.startswith('fastapi.'):
                return True
        for full in self.imports.values():
            if full == 'fastapi' or full.startswith('fastapi.'):
                return True
        return False

    def normalize_source_chain(self, chain):
        """源属性链归一（调研 §10-2）：import 别名 / flask.request 全限定 / Request 形参别名
        统一映射为 request 单例——此前链首必须字面是 request，别名与全限定形态全部漏判。"""
        head, dot, rest = chain.partition('.')
        full = self.from_imports.get(head)
        if full in self.REQUEST_IMPORT_FULLNAMES:
            return 'request' + (dot + rest if dot else '')
        if full is None and head in self.request_aliases:
            # def v(req: Request) → req.headers 归一为 request.headers（命中 fastapi 前缀表）
            return 'request' + (dot + rest if dot else '')
        if chain.startswith('flask.request'):
            return chain[len('flask.'):]
        return chain


# ---- 模块结构索引 -----------------------------------------------------------

class ModuleIndexer(ast.NodeVisitor):
    """pass0：收集 import / 函数定义 / 路由装饰器 / 模块级污点变量 / 符号与调用。"""

    HTTP_DECORATOR_FUNCS = {'route', 'get', 'post', 'put', 'delete', 'patch', 'head', 'options'}

    def __init__(self, analysis):
        self.a = analysis
        self.scope_stack = []

    def run(self, tree):
        self.visit(tree)
        # 模块级污点变量：request 源赋值（data = request.args / DATA = request.GET['x']）
        for node in tree.body:
            self._index_module_assign(node)
        for info in self.a.functions.values():
            self._mark_handler(info)

    # -- 模块体 --

    def visit_Import(self, node):
        self.a.register_import(node)

    def visit_ImportFrom(self, node):
        self.a.register_import(node)

    def visit_FunctionDef(self, node):
        self._register_function(node)

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_ClassDef(self, node):
        self.scope_stack.append(node.name)
        for stmt in node.body:
            self.visit(stmt)
        self.scope_stack.pop()

    def _register_function(self, node):
        params = [a.arg for a in node.args.args]
        # Request 载体形参别名登记（调研 §10-2）：def v(req: Request) 的 req 视同 request 单例
        for arg in node.args.posonlyargs + node.args.args + node.args.kwonlyargs:
            if _annotation_kind(arg.annotation) == 'request':
                self.a.request_aliases.add(arg.arg)
        qual = '.'.join(self.scope_stack + [node.name]) if self.scope_stack else node.name
        logical_id = 'python:%s#%s' % (self.a.rel, qual)
        info = FunctionInfo(node.name, node, logical_id, params, node.decorator_list)
        self.a.functions[node.name] = info
        args = node.args
        arg_count = len(args.posonlyargs) + len(args.args)
        defaults_offset = arg_count - len(args.defaults)
        sig_parts = []
        for i, a in enumerate(args.posonlyargs + args.args):
            sig_parts.append(a.arg)
        if args.vararg:
            sig_parts.append('*' + args.vararg.arg)
        for a in args.kwonlyargs:
            sig_parts.append(a.arg + '=')
        if args.kwarg:
            sig_parts.append('**' + args.kwarg.arg)
        self.a.symbols.append({
            'kind': 'function',
            'name': qual,
            'logicalId': logical_id,
            'file': self.a.rel,
            'startLine': _lineno(node),
            'signature': '%s(%s)' % (node.name, ', '.join(sig_parts)),
            'sourceBoundary': self.a.method_boundary(node, qual),
        })
        for dec in node.decorator_list:
            self._collect_decorator_route(info, dec)

    def _collect_decorator_route(self, info, dec):
        """@app.route('/x', methods=['POST']) / @router.get('/x') → route + handler 标记。"""
        method = None
        path = None
        if isinstance(dec, ast.Call):
            func = dec.func
            name = self.a.attr_chain(func) or ''
            leaf = name.rsplit('.', 1)[-1] if name else ''
            if leaf in self.HTTP_DECORATOR_FUNCS:
                method = 'route' if leaf == 'route' else leaf.upper()
                if dec.args and isinstance(dec.args[0], ast.Constant):
                    path = str(dec.args[0].value)
                for kw in dec.keywords:
                    if kw.arg == 'methods' and isinstance(kw.value, (ast.List, ast.Tuple)):
                        for elt in kw.value.elts:
                            if isinstance(elt, ast.Constant):
                                m = str(elt.value).upper()
                                # methods=['GET','POST'] 取首个非 GET 语义方法展示
                                if m not in ('GET', 'HEAD'):
                                    method = m
                                    break
        elif isinstance(dec, ast.Attribute):
            name = self.a.attr_chain(dec) or ''
            leaf = name.rsplit('.', 1)[-1] if name else ''
            if leaf in self.HTTP_DECORATOR_FUNCS:
                method = 'route' if leaf == 'route' else leaf.upper()
        if method:
            info.is_handler = True
            info.route_method = method if method != 'route' else 'GET'
            info.route_path = path or '/'
            info.framework = ('flask' if 'app' in name or 'flask' in name else 'fastapi'
                              if 'router' in name or 'api' in name else 'web')
            self.a.routes.append({
                'method': info.route_method,
                'path': info.route_path,
                'handlerLogicalId': info.logical_id,
            })
            self.a.framework_hints.add(info.framework or 'web')

    def _mark_handler(self, info):
        """django 视图无装饰器：首参数名为 request（或 Request 载体别名）→ 入口（route path 基线用 '/' 兜底）。"""
        if info.is_handler:
            return
        if info.params and (info.params[0] == 'request'
                            or info.params[0] in self.a.request_aliases):
            info.is_handler = True
            info.route_method = 'ANY'
            info.route_path = '/'
            self.a.routes.append({
                'method': 'ANY',
                'path': '/',
                'handlerLogicalId': info.logical_id,
            })

    def _index_module_assign(self, node):
        if not isinstance(node, (ast.Assign, ast.AnnAssign)):
            return
        targets = node.targets if isinstance(node, ast.Assign) else [node.target]
        value = node.value
        if value is None:
            return
        analyzer = FunctionAnalyzer(self.a, 'python:%s#file-scope' % self.a.rel,
                                    self.a.functions, {})
        taint = analyzer.eval_taint(value)
        if taint:
            for target in targets:
                if isinstance(target, ast.Name):
                    self.a.module_env[target.id] = taint


# ---- 函数级污点分析 ---------------------------------------------------------

class FunctionAnalyzer(object):
    """单个作用域的污点分析（模块 file-scope 或函数体）。

    env: {var_name -> Taint}；param_taints: 参数名污点（round1 符号污 / round2 传播污）。
    """

    def __init__(self, analysis, logical_id, functions, env, call_stack=None):
        self.a = analysis
        self.logical_id = logical_id
        self.functions = functions  # 同文件函数表（摘要查询）
        self.env = dict(env)
        self.call_stack = call_stack or []
        # 收集面
        self.local_calls = []      # 函数体内全部调用（calls facts）
        self.sink_findings = []    # 本作用域 sink findings
        self.returns_taint = None

    # ---- 驱动 ----

    def analyze_function(self, node, param_taints):
        for name, taint in param_taints.items():
            if taint:
                self.env[name] = taint
        for stmt in node.body:
            self.exec_stmt(stmt)
        return self

    def analyze_module_scope(self, body):
        for stmt in body:
            self.exec_stmt(stmt)

    # ---- 语句 ----

    def exec_stmt(self, stmt):
        method = getattr(self, 'stmt_' + type(stmt).__name__, None)
        if method:
            method(stmt)
            return
        # 通用：遍历子节点表达式（保证 sink 检查覆盖 return/raise 等）
        for child in ast.iter_child_nodes(stmt):
            if isinstance(child, ast.expr):
                self.eval_taint(child)
            elif isinstance(child, ast.stmt):
                self.exec_stmt(child)

    def stmt_Assign(self, stmt):
        taint = self.eval_taint(stmt.value)
        for target in stmt.targets:
            self._assign_target(target, taint)

    def stmt_AnnAssign(self, stmt):
        if stmt.value is not None:
            taint = self.eval_taint(stmt.value)
            self._assign_target(stmt.target, taint)

    def stmt_AugAssign(self, stmt):
        current = self.eval_taint(stmt.target)
        added = self.eval_taint(stmt.value)
        if added or current:
            taint = added or current
            self._assign_target(stmt.target, taint.derive(_lineno(stmt), _expr_text(stmt)))

    def _assign_target(self, target, taint):
        if isinstance(target, ast.Name):
            if taint:
                self.env[target.id] = taint
            else:
                self.env.pop(target.id, None)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for elt in target.elts:
                self._assign_target(elt, taint)  # 元组解包：保守同污
        elif isinstance(target, ast.Starred):
            self._assign_target(target.value, taint)

    def stmt_If(self, stmt):
        self.eval_taint(stmt.test)
        guard = self._whitelist_guard(stmt.test)
        before = dict(self.env)
        if guard:
            self.env.pop(guard, None)
        for branch in stmt.body:
            self.exec_stmt(branch)
        after_body = dict(self.env)
        self.env = dict(before)
        for branch in stmt.orelse:
            self.exec_stmt(branch)
        after_else = dict(self.env)
        # 污染并集（过近似：任一分支污染即保留；守卫变量在 else 侧恢复污点）
        merged = dict(after_else)
        for key, taint in after_body.items():
            merged[key] = taint
        self.env = merged

    def _whitelist_guard(self, test):
        """`if x in <常量集合/干净常量名>:` → body 内 x 视为已白名单校验（清污）。"""
        if not isinstance(test, ast.Compare) or len(test.ops) != 1:
            return None
        if not isinstance(test.ops[0], ast.In) or not isinstance(test.left, ast.Name):
            return None
        right = test.comparators[0]
        if isinstance(right, (ast.List, ast.Set, ast.Tuple)):
            if all(isinstance(elt, ast.Constant) for elt in right.elts):
                return test.left.id
            return None
        if isinstance(right, ast.Name) and right.id not in self.env:
            return test.left.id  # ALLOWED_HOSTS 型模块常量
        return None

    def stmt_While(self, stmt):
        self.eval_taint(stmt.test)
        for branch in stmt.body:
            self.exec_stmt(branch)
        for branch in stmt.orelse:
            self.exec_stmt(branch)

    def stmt_For(self, stmt):
        iterable = self.eval_taint(stmt.iter)
        if iterable:
            self._assign_target(stmt.target, iterable)
        for branch in stmt.body:
            self.exec_stmt(branch)
        for branch in stmt.orelse:
            self.exec_stmt(branch)

    def stmt_With(self, stmt):
        for item in stmt.items:
            taint = self.eval_taint(item.context_expr)
            if item.optional_vars is not None:
                self._assign_target(item.optional_vars, taint)
        for branch in stmt.body:
            self.exec_stmt(branch)

    def stmt_Try(self, stmt):
        for branch in stmt.body:
            self.exec_stmt(branch)
        for handler in stmt.handlers:
            for branch in handler.body:
                self.exec_stmt(branch)
        for branch in stmt.orelse:
            self.exec_stmt(branch)
        for branch in stmt.finalbody:
            self.exec_stmt(branch)

    def stmt_Return(self, stmt):
        if stmt.value is not None:
            self.returns_taint = self.eval_taint(stmt.value)

    def stmt_Expr(self, stmt):
        self.eval_taint(stmt.value)

    # ---- 表达式污点求值 ----

    def eval_taint(self, node):
        if node is None:
            return None
        method = getattr(self, 'expr_' + type(node).__name__, None)
        if method:
            return method(node)
        # 未知表达式：遍历子表达式保证 sink 覆盖，污点保守为 None
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.expr):
                self.eval_taint(child)
        return None

    def expr_Name(self, node):
        return self.env.get(node.id) or self.a.module_env.get(node.id)

    def expr_Constant(self, node):
        return None

    def expr_Attribute(self, node):
        value_taint = self.eval_taint(node.value)
        if value_taint:
            return value_taint
        # 框架源单例：request.args / request.GET（from flask import request 或 flask.request）；
        # 链首经 normalize_source_chain 归一（import 别名 / 全限定 / Request 形参别名 → request）
        chain = self.a.attr_chain(node)
        if chain:
            chain = self.a.normalize_source_chain(chain)
            for prefix, kind, category in sink_catalog.TAINT_SOURCE_PREFIXES:
                if chain == prefix or chain.startswith(prefix + '.') or chain.startswith(prefix + '['):
                    line = _lineno(node)
                    return Taint(kind, category, line, chain, [
                        {'kind': 'source', 'line': line, 'expr': chain},
                    ])
            # request.args（完整容器）本身污点：前缀以 request.args 结尾的父级访问
        return None

    def expr_Subscript(self, node):
        value_taint = self.eval_taint(node.value)
        self.eval_taint(node.slice)
        return value_taint

    def expr_BinOp(self, node):
        left = self.eval_taint(node.left)
        right = self.eval_taint(node.right)
        if left or right:
            taint = left or right
            return taint.derive(_lineno(node), _expr_text(node))
        return None

    def expr_JoinedStr(self, node):
        for value in node.values:
            if isinstance(value, ast.FormattedValue):
                inner = self.eval_taint(value.value)
                if inner:
                    return inner.derive(_lineno(node), _expr_text(node))
        return None

    def expr_BoolOp(self, node):
        for value in node.values:
            taint = self.eval_taint(value)
            if taint:
                return taint
        return None

    def expr_IfExp(self, node):
        self.eval_taint(node.test)
        body = self.eval_taint(node.body)
        orelse = self.eval_taint(node.orelse)
        return body or orelse

    def expr_Compare(self, node):
        self.eval_taint(node.left)
        for comparator in node.comparators:
            self.eval_taint(comparator)
        return None

    def expr_UnaryOp(self, node):
        return self.eval_taint(node.operand)

    def expr_Await(self, node):
        # TODO-207/Y1 异步源形态：await request.body()/json()（FastAPI/Starlette Request 载体）——
        # 此前无 expr_Await 分派，Await 落"未知表达式"分支只遍历子节点不返回结果，
        # `raw = await request.body()` 的源污点被丢弃（fn 根因）。语义：Await 的求值结果
        # 即其 value 的求值结果（传播、源匹配、sink 判定全部透传）。
        return self.eval_taint(node.value)

    def expr_Call(self, node):
        return self.analyze_call(node)

    # ---- 调用分析：sink 判定 + 污点传播 ----

    def analyze_call(self, node):
        resolved = self.a.resolve_call_name(node)
        receiver_taint = self.eval_taint(node.func) if isinstance(node.func, ast.Attribute) else None
        arg_taints = [self.eval_taint(arg) for arg in node.args]
        kw_taints = {}
        for kw in node.keywords:
            kw_taints[kw.arg] = self.eval_taint(kw.value)

        # 记录 calls facts（同文件函数解析 calleeLogicalId）
        callee_logical = None
        if resolved and '.' not in resolved and resolved in self.functions:
            callee_logical = self.functions[resolved].logical_id
        elif resolved and '.' in resolved:
            # 精确解析增量（2026-11 链横评 L1-calls worker 侧）：实例/类限定调用
            # （self.m() / cls.m() / Foo.m()）。叶子名按本文件函数表解析——
            # 名字唯一（无碰撞键）直接命中；碰撞限定键 Class::m 按 receiver 或
            # caller 所属类匹配。无法唯一确定时保持 None，由 scan-orch 侧
            # call-by-name 兜底（双保险，不冲突）。
            leaf = resolved.rsplit('.', 1)[-1]
            receiver = resolved.split('.', 1)[0]
            if leaf and leaf != resolved:
                info = None
                if receiver in ('self', 'cls'):
                    caller_qual = self.logical_id.rsplit('#', 1)[-1] if '#' in self.logical_id else ''
                    caller_class = caller_qual.rsplit('.', 1)[0] if '.' in caller_qual else ''
                    if caller_class:
                        info = self.functions.get('%s::%s' % (caller_class, leaf))
                    if info is None:
                        info = self.functions.get(leaf)
                else:
                    info = self.functions.get('%s::%s' % (receiver, leaf))
                    if info is None:
                        info = self.functions.get(leaf)
                if info is not None:
                    callee_logical = info.logical_id
        self.local_calls.append({
            'callerLogicalId': self.logical_id,
            'calleeLogicalId': callee_logical,
            'kind': 'call',
            'line': _lineno(node),
            'file': self.a.rel,
            'calleeText': _expr_text(node.func),
        })

        result_taint = self._propagate_call_taint(node, resolved, arg_taints, kw_taints,
                                                  receiver_taint)
        self._check_sink(node, resolved, arg_taints, kw_taints)
        return result_taint

    def _propagate_call_taint(self, node, resolved, arg_taints, kw_taints, receiver_taint):
        # sanitizer：净化
        if resolved and resolved in sink_catalog.SANITIZER_FUNCS:
            return None
        # receiver 污点保持（tainted.get('x') / tainted.format(...)）
        if receiver_taint:
            return receiver_taint.derive(_lineno(node), _expr_text(node))
        # 本地函数：按 round1 摘要传播（参数污点 → 被调函数 sink 命中 + 返回污点继承）
        if resolved and '.' not in resolved and resolved in self.functions:
            target = self.functions[resolved]
            if target.logical_id in self.call_stack or \
                    len(self.call_stack) >= self.a.max_call_depth:
                return None
            param_names = target.params
            incoming = []  # (param_name, taint) 实参污点与形参对应
            for idx, taint in enumerate(arg_taints):
                if taint and idx < len(param_names):
                    incoming.append((param_names[idx], taint))
            for kw_name, taint in kw_taints.items():
                if taint and kw_name in target.param_sinks:
                    incoming.append((kw_name, taint))
            # 实参污点触达被调函数内的 sink：跨函数 finding（源帧 + 调用点传播帧 + sink 帧）
            for param_name, taint in incoming:
                for hit in target.param_sinks.get(param_name, []):
                    self._emit_cross_function_finding(target, hit, taint, node)
            if target.returns_direct_source:
                for _, taint in incoming:
                    return taint.derive(_lineno(node), _expr_text(node))
                # helper 返回 request 污点但实参干净：以 helper 内源为源（无法直接取帧，行号用调用点）
                return Taint('WEB_REQUEST', 'helper-return', _lineno(node),
                             _expr_text(node), [
                                 {'kind': 'source', 'line': _lineno(node),
                                  'expr': resolved + '()'},
                             ])
            if target.returns_param_taint:
                for _, taint in incoming:
                    return taint.derive(_lineno(node), _expr_text(node))
            return None
        # 未知函数：保守传播（污点入 → 污点出），覆盖 str()/join()/os.path.join 等包装
        for taint in list(arg_taints) + list(kw_taints.values()):
            if taint:
                return taint.derive(_lineno(node), _expr_text(node))
        return None

    def _check_sink(self, node, resolved, arg_taints, kw_taints):
        if not resolved:
            return
        rule_code = self._match_sink_rule(node, resolved)
        if not rule_code:
            return
        line = _lineno(node)
        expr_text = _expr_text(node) or resolved

        # 规则专属免报语义
        if rule_code in SQL_RULE_CODES:
            pass  # 参数化即常量模板（污点只会出现在拼接表达式里），无特判必要
        if rule_code == YAML_RULE_CODE and self._yaml_safe_loader(node):
            return
        if rule_code == WEAK_CRYPTO_RULE_CODE:
            if self._weak_crypto_used_for_security_false(node):
                return
            if not self._weak_crypto_hit(node):
                return
        if rule_code == CODE_EXEC_RULE_CODE:
            first = node.args[0] if node.args else None
            if isinstance(first, ast.Constant):
                return  # eval("常量") 不报
        if rule_code == PICKLE_RULE_CODE:
            first = node.args[0] if node.args else None
            if isinstance(first, ast.Constant):
                return

        # 污点参数判定
        taint = None
        for sink in sink_catalog.SINKS:
            if sink['rule_code'] != rule_code:
                continue
            positions = sink['arg_positions']
            if positions is None:
                continue  # 模式规则（weak-crypto 已特判）
            if positions:
                for pos in positions:
                    if pos < len(arg_taints) and arg_taints[pos]:
                        taint = arg_taints[pos]
                        break
                    if pos == 0 and 'url' in kw_taints and kw_taints['url']:
                        taint = kw_taints['url']
                        break
            else:
                for t in arg_taints:
                    if t:
                        taint = t
                        break
                if not taint:
                    for t in kw_taints.values():
                        if t:
                            taint = t
                            break
            break

        if taint:
            self._emit_finding(rule_code, node, line, expr_text, taint, 'PROVEN')
            return

        # 高危无污形态 → CANDIDATE
        if rule_code == CMD_RULE_CODE:
            if self._subprocess_shell_true(node):
                self._emit_no_taint_finding(rule_code, node, line, expr_text,
                                            'subprocess shell=True 形态，命令拼接风险')
            return
        if rule_code == CODE_EXEC_RULE_CODE:
            self._emit_no_taint_finding(rule_code, node, line, expr_text,
                                        'eval/exec 非常量输入，存在动态执行面')
            return
        if rule_code == PICKLE_RULE_CODE:
            self._emit_no_taint_finding(rule_code, node, line, expr_text,
                                        'pickle 反序列化点，输入来源需人工确认')
            return
        if rule_code == YAML_RULE_CODE:
            self._emit_no_taint_finding(rule_code, node, line, expr_text,
                                        'yaml.load 未显式使用 SafeLoader')
            return
        if rule_code == WEAK_CRYPTO_RULE_CODE:
            self._emit_no_taint_finding(rule_code, node, line, expr_text,
                                        '弱哈希算法 MD5/SHA1 调用')

    def _match_sink_rule(self, node, resolved):
        for sink in sink_catalog.SINKS:
            if resolved in sink['func_names']:
                return sink['rule_code']
        # SQL receiver 方法兜底：cur.execute(...) / conn.query(...)
        if sink_catalog.SINKS and resolved:
            leaf = resolved.rsplit('.', 1)[-1]
            for sink in sink_catalog.SINKS:
                if leaf in sink.get('method_attr') or ():
                    return sink['rule_code']
        return None

    def _subprocess_shell_true(self, node):
        for kw in node.keywords:
            if kw.arg == 'shell' and isinstance(kw.value, ast.Constant) and kw.value.value:
                return True
        return False

    def _yaml_safe_loader(self, node):
        for kw in node.keywords:
            if kw.arg == 'Loader':
                chain = self.a.attr_chain(kw.value) or ''
                leaf = chain.rsplit('.', 1)[-1]
                if leaf in YAML_SAFE_LOADERS:
                    return True
        return False

    def _weak_crypto_hit(self, node):
        """hashlib.md5/sha1 直接命中；hashlib.new('md5') 检查首参字面量。"""
        resolved = self.a.resolve_call_name(node)
        if resolved in ('hashlib.md5', 'hashlib.sha1', 'md5', 'sha1'):
            return True
        if resolved == 'hashlib.new':
            first = node.args[0] if node.args else None
            if isinstance(first, ast.Constant) and str(first.value).lower().replace('-', '') \
                    in ('md5', 'sha1', 'sha', 'md4'):
                return True
        return False

    def _weak_crypto_used_for_security_false(self, node):
        for kw in node.keywords:
            if kw.arg == 'usedforsecurity' and isinstance(kw.value, ast.Constant) \
                    and kw.value.value is False:
                return True
        return False

    # ---- finding 构造 ----

    def _emit_finding(self, rule_code, node, line, expr_text, taint, verdict):
        vtype, severity, title, fix = rule_meta(rule_code)
        trace = list(taint.steps)
        trace.append({'kind': 'sink', 'line': line, 'expr': expr_text})
        normalized_trace = [{'kind': step['kind'], 'file': self.a.rel,
                             'line': step['line'], 'logicalId': self.logical_id,
                             'expr': step['expr']} for step in trace]
        entry = self._entry()
        chain = {
            'entry': entry,
            'nodes': [{'logicalId': self.logical_id,
                       'name': self.logical_id.split('#')[-1],
                       'file': self.a.rel, 'line': line}],
            'edges': [],
            'verdict': verdict,
            'coverage': {'status': 'COMPLETE'},
        }
        confidence = _VERDICT_CONFIDENCE[verdict]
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
            'sourceKind': coarse_source_kind(taint.source_kind),
            'sourceCategory': fine_source_category(taint.source_kind, taint.source_category),
            'scoreBreakdown': {
                'score': confidence,
                'basePercent': base_percent_for(coarse_source_kind(taint.source_kind)),
                'propagationRatio': 1.0 if verdict == 'PROVEN' else 0.0,
                'gapCreditRatio': 0.0,
                'sinkConfirmed': verdict == 'PROVEN',
                'totalChains': 1,
                'completedChains': 1,
                'sinkConfirmedChains': 1 if verdict == 'PROVEN' else 0,
                'formula': 'staticVerdict',
                'sourceKind': coarse_source_kind(taint.source_kind),
                'sourceCategory': fine_source_category(taint.source_kind, taint.source_category),
            },
        }
        self.sink_findings.append(finding)

    def _emit_cross_function_finding(self, target, hit, taint, call_node):
        """实参污点 → 被调函数内 sink（同文件过程间链）。"""
        rule_code = hit['ruleCode']
        sink_line = hit['line']
        vtype, severity, title, fix = rule_meta(rule_code)
        call_line = _lineno(call_node)
        trace = list(taint.steps)
        trace.append({'kind': 'propagation', 'line': call_line,
                      'expr': _expr_text(call_node)})
        trace.append({'kind': 'sink', 'line': sink_line, 'expr': hit.get('expr') or rule_code})
        normalized = [{'kind': step['kind'], 'file': self.a.rel, 'line': step['line'],
                       'logicalId': target.logical_id if step['kind'] == 'sink' else self.logical_id,
                       'expr': step['expr']} for step in trace]
        entry = self._entry_for(target)
        chain = {
            'entry': entry,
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
            'sourceKind': coarse_source_kind(taint.source_kind),
            'sourceCategory': fine_source_category(taint.source_kind, taint.source_category),
            'scoreBreakdown': {
                'score': PROVEN,
                'basePercent': base_percent_for(coarse_source_kind(taint.source_kind)),
                'propagationRatio': 1.0,
                'gapCreditRatio': 0.0,
                'sinkConfirmed': True,
                'totalChains': 1,
                'completedChains': 1,
                'sinkConfirmedChains': 1,
                'formula': 'staticVerdict',
                'sourceKind': coarse_source_kind(taint.source_kind),
                'sourceCategory': fine_source_category(taint.source_kind, taint.source_category),
            },
        }
        self.sink_findings.append(finding)

    def _entry_for(self, info):
        if info.is_handler:
            return {'type': 'HTTP_ROUTE',
                    'ref': '%s %s' % (info.route_method or 'GET', info.route_path or '/'),
                    'logicalId': info.logical_id}
        return self._entry()

    def _emit_no_taint_finding(self, rule_code, node, line, expr_text, message):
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
        info = None
        for candidate in self.a.functions.values():
            if candidate.logical_id == self.logical_id:
                info = candidate
                break
        if info and info.is_handler:
            return {'type': 'HTTP_ROUTE',
                    'ref': '%s %s' % (info.route_method or 'GET', info.route_path or '/'),
                    'logicalId': info.logical_id}
        return {'type': 'UNKNOWN'}


# ---- 模式规则（无污点链）----------------------------------------------------

class PatternDetector(ast.NodeVisitor):
    """hardcoded-secret / debug-enabled / 模块级弱配置。"""

    DEBUG_RUN_RECEIVERS = ('app', 'application', 'flask_app', 'web_app', 'server')

    def __init__(self, analysis):
        self.a = analysis
        self.findings = []
        self._scope = []

    def run(self, tree):
        self.visit(tree)
        return self.findings

    def visit_FunctionDef(self, node):
        self._scope.append(node.name)
        self.generic_visit(node)
        self._scope.pop()

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_Assign(self, node):
        value = node.value
        if isinstance(value, ast.Constant) and isinstance(value.value, str):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    self._check_hardcoded_secret(target.id, value, _lineno(node))
                    self._check_django_debug(target.id, value, _lineno(node))
        self.generic_visit(node)

    def _check_hardcoded_secret(self, name, value_node, line):
        lowered = name.lower()
        if not any(p in lowered for p in SECRET_NAME_PATTERNS):
            return
        text = value_node.value
        if len(text) < 8:
            return
        low = text.lower()
        for marker in SECRET_PLACEHOLDER_MARKERS:
            if marker in low:
                return
        if text.isdigit():
            return
        self._emit('python-hardcoded-secret', line, name,
                   '硬编码敏感值 %s = "%s..."' % (name, text[:6]), 'CANDIDATE')

    def _check_django_debug(self, name, value_node, line):
        if name == 'DEBUG' and value_node.value is True and self.a.rel.endswith('settings.py'):
            self._emit('python-debug-enabled', line, name,
                       'Django 生产配置 DEBUG=True，堆栈与配置信息可泄露', 'PROVEN')

    def visit_Call(self, node):
        resolved = self.a.resolve_call_name(node)
        if resolved and resolved.rsplit('.', 1)[-1] == 'run' and '.' in resolved:
            receiver = resolved.rsplit('.', 1)[0].split('.')[-1]
            if receiver in self.DEBUG_RUN_RECEIVERS:
                for kw in node.keywords:
                    if kw.arg == 'debug' and isinstance(kw.value, ast.Constant) \
                            and kw.value.value is True:
                        self._emit('python-debug-enabled', _lineno(node), resolved,
                                   'Flask app.run(debug=True)，Werkzeug 调试器可致 RCE', 'PROVEN')
        self.generic_visit(node)

    def _emit(self, rule_code, line, name, message, verdict):
        vtype, severity, title, fix = rule_meta(rule_code)
        logical_id = 'python:%s#%s' % (self.a.rel, name)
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

def analyze_file(rel, source, options=None, authorization=None):
    """分析单个 .py 文件 → (analysis, parse_errors)。"""
    analysis = FileAnalysis(rel, options or {})
    analysis.source_bytes = source.encode('utf-8')
    analysis.source_sha256 = hashlib.sha256(analysis.source_bytes).hexdigest()
    offset = 0
    for source_line in analysis.source_bytes.split(b'\n'):
        analysis.line_byte_offsets.append(offset)
        offset += len(source_line) + 1
    try:
        tree = ast.parse(source, filename=rel)
    except SyntaxError as err:
        return analysis, [{'file': rel, 'message': 'SyntaxError: %s (line %s)' % (err.msg, err.lineno)}]
    except Exception as err:  # noqa: BLE001 - 任意解析异常都要转 parseErrors
        return analysis, [{'file': rel, 'message': 'ParseError: %s' % err}]

    analysis.decorator_tokens = [token.start for token in tokenize.generate_tokens(io.StringIO(source).readline)
                                 if token.type == tokenize.OP and token.string == '@']
    if authorization is not None:
        authorization.collect(rel, source, tree, analysis)
    indexer = ModuleIndexer(analysis)
    indexer.run(tree)

    # round1：参数符号污摘要（param_sinks / returns_*）
    for name, info in analysis.functions.items():
        param_taints = {}
        for i, param in enumerate(info.params):
            param_taints[param] = Taint('SYMBOLIC', 'param:%d' % i, _lineno(info.node),
                                        param, [{'kind': 'source', 'line': _lineno(info.node),
                                                 'expr': param}])
        analyzer = FunctionAnalyzer(analysis, info.logical_id, analysis.functions, {})
        analyzer.analyze_function(info.node, param_taints)
        # 摘要期 finding 反查：哪个参数符号触达了哪个 sink（round2 按摘要正式出证）
        for finding in analyzer.sink_findings:
            if finding.get('sourceKind') != 'SYMBOLIC':
                continue
            first = (finding.get('trace') or [{}])[0]
            expr = str(first.get('expr') or '')
            for param in info.params:
                if expr == param or expr.startswith(param + ' ') or expr == 'param:%s' % param:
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

    # round2：真实污点正式分析（框架源 + 模块级污点变量 + handler 参数注入播种）
    for name, info in analysis.functions.items():
        analyzer = FunctionAnalyzer(analysis, info.logical_id, analysis.functions,
                                    {}, call_stack=[info.logical_id])
        # 调研 §10-2：FastAPI query/body/path 形参、路由模板变量、Request 载体播种
        analyzer.analyze_function(info.node, handler_param_taints(analysis, info))
        analysis.findings.extend(analyzer.sink_findings)
        analysis.calls.extend(analyzer.local_calls)

    # 模块级语句（file-scope sink 调用）
    module_analyzer = FunctionAnalyzer(analysis, 'python:%s#file-scope' % rel,
                                       analysis.functions, {})
    module_analyzer.analyze_module_scope(tree.body)
    analysis.findings.extend(module_analyzer.sink_findings)
    analysis.calls.extend(module_analyzer.local_calls)

    # 模式规则
    pattern = PatternDetector(analysis)
    analysis.findings.extend(pattern.run(tree))

    # 去重（同规则同文件同行保留更强 verdict：过程间 PROVEN 不被同点 CANDIDATE 遮蔽）
    rank = {'PROVEN': 3, 'CANDIDATE': 2, 'SANITIZED': 1, 'INCONCLUSIVE': 0}
    seen = {}
    for finding in analysis.findings:
        key = (finding['ruleCode'], finding['file'], finding['line'])
        existing = seen.get(key)
        if existing is None or rank.get(finding['verdict'], 0) > rank.get(existing['verdict'], 0):
            seen[key] = finding
    analysis.findings = list(seen.values())
    return analysis, []
