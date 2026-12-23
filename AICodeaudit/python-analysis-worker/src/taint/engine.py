# PYTHON_SAST 污点引擎：标准库 ast，函数级污点 + 项目级过程间摘要传播。
# 深度基线对齐 node-analysis-worker（handler 种子 → 数据流传播 → sink 判定 → verdict 分级）。
#
# 2026-12「上下文调用链」整改（跨文件 / 多跳 / 帧位正确的真实调用路径）：
#   pass0   索引——每文件 import（含相对/星号/函数级 import）/ 类与方法（Class::m 键）/
#           模块级函数 / 路由与新增入口（websocket、gRPC servicer、GraphQL resolver、Celery
#           任务）/ 模块级污点变量；汇总进 ProjectIndex（模块名 → 文件、类名/函数名/方法名
#           全项目唯一性索引、基类关系）。
#   round1  摘要——每个函数以"参数独立污点标记"跑一遍，记录参数可触达的 sink（携带真实
#           调用路径帧链）与返回值污点来源；跨函数/跨文件按 ProjectIndex 解析被调方，
#           worklist + 不动点迭代收敛（受 MAX_SUMMARY_ROUNDS 与链长帽约束，终止性保证）。
#   round2  真实污点——框架源（flask/django/fastapi request 单例）与 handler 参数注入播种
#           驱动；调用解析到的函数按摘要出过程间 finding：链 = 入口函数帧 → 中间帧 → sink
#           帧，每帧 file/line/methodName/logicalId 都是帧函数自己的（sink 帧行号是 sink
#           调用所在行）。按名猜测解析（receiver 类型不可判定）的边降为 CANDIDATE。
#   高危无污形态（shell=True、eval 非常量、非 SafeLoader yaml 等）降为 CANDIDATE；
#   sanitizer 命中保留一步净化证据（SANITIZED verdict + sanitizers 字段），不再静默丢弃。
from __future__ import annotations

import ast
import collections
import hashlib
import io
import re
import sys
import tokenize

from .. import collector as file_collector
from ..rules import sinks as sink_catalog
from ..rules.rulepack import rule_meta

PROVEN = 1.0
SANITIZED = 0.4
CANDIDATE = 0.45
INCONCLUSIVE = 0.3

MAX_CALL_DEPTH = 8
# 过程间链治理上限（性能留债口径）：
# - MAX_SUMMARY_ROUNDS：摘要不动点迭代轮数帽（worklist 收敛通常 2~3 轮）
# - MAX_CHAIN_FRAMES：单条调用链最大帧数（含入口帧与 sink 帧）
# - MAX_ANALYSIS_STEPS：全项目函数分析步数预算（超限显式留债，不静默截断）
MAX_SUMMARY_ROUNDS = 16
MAX_CHAIN_FRAMES = 17
MAX_ANALYSIS_STEPS = 3000000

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


class StepBudget(object):
    """全项目函数分析步数预算：超限抛 BudgetExceeded，由驱动层显式留债。"""

    def __init__(self, cap=MAX_ANALYSIS_STEPS):
        self.cap = cap
        self.used = 0

    def charge(self, amount=1):
        self.used += amount
        if self.used > self.cap:
            raise BudgetExceeded()


class BudgetExceeded(Exception):
    pass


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


class SanitizedTaint(object):
    """净化标记（C10）：携带源污点与 sanitizer 证据，到达 sink 时出 SANITIZED finding。

    __bool__ 恒 False：所有 `if taint:` 传播路径视其为干净（净化后不再当污点传播），
    但对象本身保留在 env 里，sink 参数位命中时补一步净化证据，不再静默丢弃。
    """

    __slots__ = ('origin', 'sanitizer', 'line')

    def __init__(self, origin, sanitizer, line):
        self.origin = origin          # 被净化前的源污点（Taint）
        self.sanitizer = sanitizer    # sanitizer 全限定名
        self.line = line              # sanitizer 调用行

    def __bool__(self):
        return False


class FunctionInfo(object):
    def __init__(self, name, node, logical_id, decorators, file_rel,
                 class_name=None, positional_params=None, kwonly_params=None,
                 vararg=None, kwarg=None, entry_kind=None, nested_parent=None):
        self.name = name
        self.node = node
        self.logical_id = logical_id
        self.file = file_rel
        self.class_name = class_name
        # 嵌套函数：外层函数的 logical_id（None = 模块级函数 / 方法）。嵌套函数不进摘要不动点——
        # 闭包变量不是形参——由外层函数在调用点按当时环境内联展开（FunctionAnalyzer._inline_nested）。
        self.nested_parent = nested_parent
        self.positional_params = positional_params or []
        self.kwonly_params = kwonly_params or []
        self.vararg = vararg
        self.kwarg = kwarg
        self.decorators = decorators
        # 入口形态：http / websocket / grpc / graphql / celery / None
        self.entry_kind = entry_kind
        self.is_handler = False
        self.route_method = None
        self.route_path = None
        # 路由装饰器形态猜的框架（flask/fastapi/web）；django 约定视图（_mark_handler）为 None
        self.framework = None
        # round1 摘要
        self.param_sinks = {}            # param -> [hit]；hit={'ruleCode','line','expr',
                                         #          'chain':[frames], 'depth', 'resolution'}
        self.returns_params = set()      # 污点可流到返回值的形参名集合
        self.returns_sanitized_params = {}  # 形参名 -> sanitizer 名：形参经 sanitizer 后原样返回
                                           # （过程间净化链：调用方拿到 SanitizedTaint，sink 处出证据）
        self.returns_direct_source = False  # 函数内直接产生框架源污点并 return
        self.depth_capped = False        # 摘要链被 maxCallDepth 截断过（显式留债）

    @property
    def params(self):
        """兼容视图：位置形参名（含 self）。"""
        return self.positional_params

    def all_param_names(self):
        names = list(self.positional_params) + list(self.kwonly_params)
        if self.vararg:
            names.append(self.vararg)
        if self.kwarg:
            names.append(self.kwarg)
        return names

    def method_arg_offset(self):
        """方法调用实参对齐偏移：实例/类方法首参 self/cls 不吃实参（staticmethod 为 0）。"""
        if self.class_name and self.positional_params \
                and self.positional_params[0] in ('self', 'cls') and not self.is_static:
            return 1
        return 0

    @property
    def is_static(self):
        for dec in self.decorators:
            leaf = dec.id if isinstance(dec, ast.Name) else \
                (dec.attr if isinstance(dec, ast.Attribute) else None)
            if leaf in ('staticmethod', 'classmethod'):
                return True
        return False

    def qual_name(self):
        return self.logical_id.rsplit('#', 1)[-1] if '#' in self.logical_id else self.logical_id


class ClassInfo(object):
    def __init__(self, name, file_rel, base_leaf_names, node):
        self.name = name
        self.file = file_rel
        self.base_leaf_names = base_leaf_names  # 基类叶子名（as-written，跨文件按名解析）
        self.node = node
        self.methods = {}  # method_name -> FunctionInfo
        # 基类表达式原文（`Base` / `pkg.base.BaseRepo`，含 as 别名）：解析基类方法时先按
        # 定义文件里的 import 表还原真实类，而不是拿叶子名全项目按名猜（同名类 / 别名会落空）。
        self.base_names = [
            base.id if isinstance(base, ast.Name) else _expr_text(base)
            for base in getattr(node, 'bases', ())]


def _lineno(node):
    return getattr(node, 'lineno', 0) or 0


def _expr_text(node):
    try:
        return ast.unparse(node)
    except Exception:
        return None


def module_name_of(rel):
    """rel → Python 模块名：'pkg/sub/mod.py'→'pkg.sub.mod'；'pkg/__init__.py'→'pkg'。"""
    parts = rel.split('/')
    if parts[-1] == '__init__.py':
        parts = parts[:-1]
    else:
        parts[-1] = parts[-1][:-3] if parts[-1].endswith('.py') else parts[-1]
    return '.'.join(p for p in parts if p)


def index_module_name(rel, is_third_party=False):
    """符号索引用模块名。第三方文件按 sys.path 根重推：site-packages 下的
    'requests/api.py' 的 import 名就是 'requests.api'（去掉三方根前缀）。"""
    if not is_third_party:
        return module_name_of(rel)
    parts = rel.split('/')
    tp_indexes = [i for i, p in enumerate(parts[:-1])
                  if p in file_collector.THIRD_PARTY_DIR_SEGMENTS]
    if tp_indexes:
        parts = parts[tp_indexes[-1] + 1:]
    return module_name_of('/'.join(parts) if parts else rel)


def _containing_package(rel, level):
    """相对导入基准包：file 的所属包按 level 上溯。

    'pkg/sub/mod.py' level=1 → 'pkg.sub'；level=2 → 'pkg'；
    'pkg/__init__.py' level=1 → 'pkg'。层级溢出返回 None。
    """
    parts = rel.split('/')
    if parts[-1] != '__init__.py':
        parts = parts[:-1]
    drop = level - 1
    if drop > 0:
        if len(parts) < drop:
            return None
        parts = parts[:-drop]
    return '.'.join(p for p in parts if p)


def _chain_key(hit):
    return tuple((f.get('logicalId'), f.get('line')) for f in hit.get('chain', []))


# ---- handler 参数注入播种（各语言 Web 输入源判定调研 §10-2）--------------------

SIMPLE_PARAM_TYPES = frozenset({'str', 'int', 'float', 'bool', 'bytes', 'complex'})
# 标量集合注解（list[str] 等）按 query 形参处理
SEQUENCE_PARAM_ANNOTATIONS = frozenset({'List', 'list', 'Set', 'set', 'Tuple', 'tuple', 'Dict', 'dict'})
REQUEST_PARAM_ANNOTATIONS = frozenset({'Request', 'HttpRequest'})
# Flask '<var>' / '<int:id>' 与 FastAPI '{var}' / '{var:path}' 两种模板变量形态
_PATH_VAR_RE = re.compile(r'<(?:[a-zA-Z_][\w]*:)?([A-Za-z_][A-Za-z0-9_]*)\s*>|\{([A-Za-z_][A-Za-z0-9_]*)(?::[^{}]*)?\}')

# 框架供给参数（GraphQL resolver 的 info/root、gRPC context）不作为用户输入播种
_FRAMEWORK_PARAM_NAMES = frozenset({'info', 'root', 'context', 'self', 'cls'})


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
    - websocket（B6）：连接对象首参播种（ws.receive()/websocket.receive_text() 经 receiver
      污点传播覆盖消息源）
    - grpc（B6）：servicer 方法 (self, request, context) 播种 request
    - graphql（B6）：graphene resolve_xxx(self, info, ...) / strawberry @field 播种 info 之后的参数
    - celery（B6）：任务函数播种消息载荷参数
    self/cls 永不播种（B5 修复：此前 fastapi 场景把 self 当请求参数播种）。
    """
    bindings = []
    path_vars = set()
    if info.route_path:
        for m in _PATH_VAR_RE.finditer(info.route_path):
            path_vars.add(m.group(1) or m.group(2))
    positional = info.positional_params
    kwonly = info.kwonly_params
    fastapi = info.framework == 'fastapi' or analysis.is_fastapi_file()
    kind = info.entry_kind

    if kind == 'websocket' and positional:
        bindings.append((positional[0], 'WEB_REQUEST', 'WEBSOCKET_MESSAGE'))
        positional = positional[1:]
    elif kind == 'grpc' and len(positional) >= 2:
        bindings.append((positional[1], 'WEB_REQUEST', 'GRPC_REQUEST'))
        # context 等框架供给参数不播种
        positional = [p for p in positional[2:] if p not in _FRAMEWORK_PARAM_NAMES]
    elif kind == 'graphql':
        # 跳过 self/cls 与框架供给参数（info/root）；其余形参均为调用方字段/参数
        started = False
        for idx, name in enumerate(positional):
            if idx == 0 and name in ('self', 'cls'):
                continue
            if not started and name in ('info', 'root'):
                continue
            started = True
            bindings.append((name, 'WEB_REQUEST', 'GRAPHQL_ARGUMENT'))
        for name in kwonly:
            bindings.append((name, 'WEB_REQUEST', 'GRAPHQL_ARGUMENT'))
        if info.kwarg:
            bindings.append((info.kwarg, 'WEB_REQUEST', 'GRAPHQL_ARGUMENT'))
        return bindings
    elif kind == 'celery':
        for idx, name in enumerate(positional):
            if idx == 0 and name in ('self', 'cls'):
                continue
            bindings.append((name, 'WEB_REQUEST', 'CELERY_MESSAGE'))
        for name in kwonly:
            bindings.append((name, 'WEB_REQUEST', 'CELERY_MESSAGE'))
        return bindings

    for arg in positional + kwonly:
        if arg in ('self', 'cls'):
            continue
        kind_of = _annotation_kind(_find_arg_annotation(info, arg))
        if kind_of == 'request':
            bindings.append((arg, 'WEB_REQUEST', None))
        elif arg in path_vars:
            bindings.append((arg, 'HTTP_PARAMETER', 'HTTP_PARAMETER'))
        elif fastapi:
            if kind_of in ('simple', None):
                bindings.append((arg, 'HTTP_PARAMETER', 'HTTP_PARAMETER'))
            else:
                bindings.append((arg, 'HTTP_BODY', 'HTTP_BODY'))
    return bindings


def _find_arg_annotation(info, name):
    """按形参名回查注解节点（kwonly 与 vararg/kwarg 不在 positional_params 视图内）。"""
    args = info.node.args
    for arg in args.posonlyargs + args.args + args.kwonlyargs:
        if arg.arg == name:
            return arg.annotation
    return None


def handler_param_taints(analysis, info):
    """round2 handler 参数注入播种表（调研 §10-2）；非 handler 返回空。"""
    if not info.is_handler:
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
        self.max_call_depth = max(0, min(int(self.options.get('maxCallDepth') or MAX_CALL_DEPTH),
                                         MAX_CHAIN_FRAMES - 1))
        self.imports = {}        # alias -> module 文本（import os / import os as o；sink 匹配用）
        self.import_modules = {} # alias -> 项目模块名（import pkg.mod as pm）
        self.from_imports = {}   # name -> module.name 文本（from os import system；sink 匹配用）
        self.import_symbols = {} # bound -> (项目模块名, 符号名)（from pkg.mod import fn）
        self.import_stars = set()  # 星号导入的项目模块名
        self.request_aliases = set()  # Request 载体形参名（def v(req: Request) → req 视同 request 单例）
        self.functions = {}      # 键：模块级函数裸名 / 'Class::method'（A1 修复：方法不再裸名覆盖函数）
        self.nested_functions = []   # 函数体内定义的嵌套函数（FunctionInfo）：入符号表、可作调用边终点
        self.nested_by_parent = {}   # 外层函数 logical_id -> {嵌套函数名: FunctionInfo}
        self.classes = {}        # class 名 -> ClassInfo
        self.module_env = {}     # 模块级变量污点
        self.module_types = {}   # 模块级变量 -> 项目类名（receiver 类型推断）
        self.symbols = []
        self.routes = []
        self.calls = []
        self.findings = []
        self.framework_hints = set()
        self.source_bytes = b''
        self.source_sha256 = None
        self.line_byte_offsets = []
        self.decorator_tokens = []
        self.debts = []          # 引擎级留债（facts['debts'] 聚合）
        self.is_third_party = False
        self.project = None      # ProjectIndex（驱动层注入；analyze_file 单文件也为 1 文件索引）
        # 解析产物（parse 失败时保持 None/空——round2 以此守门）
        self._tree = None
        self._module_body = []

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
                top = alias.name.split('.')[0]
                if alias.asname:
                    self.imports[alias.asname] = alias.name
                    self.import_modules[alias.asname] = alias.name
                else:
                    # import os.path：绑定名是 "os"，全名解析时以顶层名为准拼接
                    self.imports[top] = top
                    self.import_modules[top] = top
        elif isinstance(node, ast.ImportFrom):
            # C8：相对导入（from . import x / from ..pkg import y）不再跳过；
            # 星号导入记入 import_stars 参与跨文件裸名解析。
            base = self._import_base(node.module, node.level)
            if base is None:
                return
            for alias in node.names:
                if alias.name == '*':
                    self.import_stars.add(base)
                    continue
                bound = alias.asname or alias.name
                self.from_imports[bound] = base + '.' + alias.name
                self.import_symbols[bound] = (base, alias.name)

    def _import_base(self, module, level):
        """ImportFrom 基准模块名：level=0 绝对导入原样；level>0 按文件路径推导。"""
        if not level:
            return module or None
        pkg = _containing_package(self.rel, level)
        if pkg is None:
            return None
        if module:
            return pkg + '.' + module if pkg else module
        return pkg or None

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

    def has_django_signal(self):
        """文件级 Django 信号：django 约定视图（首参 request）仅在该信号下登记（B6 收窄）。"""
        for full in list(self.from_imports.values()) + list(self.imports.values()):
            if full == 'django' or full.startswith('django.'):
                return True
        return False

    def has_celery_signal(self):
        for full in list(self.from_imports.values()) + list(self.imports.values()):
            if full == 'celery' or full.startswith('celery.'):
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

    # ---- 过程间被调方解析（A2；解析不到如实留空，不猜）----------------------

    def resolve_callable(self, caller_info, types, func, type_files=None):
        """Call.func → (FunctionInfo, 'EXACT'|'BY_NAME') 或 (None, None)。

        解析顺序（EXACT 优先）：import 符号/模块 → 同文件函数/方法键 → self/cls 同类与
        基类链 → 接收者类型推断（构造器赋值/注解）→ 模块点分路径。类型不可判定时按全项目
        唯一叶子名兜底，标记 BY_NAME（finding 降 CANDIDATE，不冒充 PROVEN）。

        type_files：接收者变量 → 其类型解析自哪个文件（`from store import UserRepo` 的 UserRepo
        定义在 store.py）；项目里有同名类时据此取对，不再按调用方所在模块猜。
        """
        project = self.project
        if isinstance(func, ast.Name):
            name = func.id
            if name in self.import_symbols:
                mod_name, sym = self.import_symbols[name]
                info = self._module_function(mod_name, sym)
                if info is not None:
                    return info, 'EXACT'
                return None, None
            info = self.functions.get(name)
            if info is not None:
                return info, 'EXACT'
            if project is not None:
                info = self._star_import_function(name)
                if info is not None:
                    return info, 'EXACT'
                info = project.unique_function(name)
                if info is not None:
                    return info, 'BY_NAME'
            return None, None
        if not isinstance(func, ast.Attribute):
            return None, None
        parts = []
        cur = func
        while isinstance(cur, ast.Attribute):
            parts.append(cur.attr)
            cur = cur.value
        if not isinstance(cur, ast.Name):
            return None, None
        base = cur.id
        attrs = list(reversed(parts))
        attr = attrs[0]
        rest = attrs[1:]

        # import pkg.mod as pm / import pkg.mod → pm.f(...) 或 pm.Cls.m(...)
        mod_name = self.import_modules.get(base)
        if mod_name is not None and project is not None:
            info = project.resolve_module_callable(mod_name, attrs, prefer_rel=self.rel)
            if info is not None:
                return info, 'EXACT'
        # from pkg.mod import Cls → Cls.m(...)
        if base in self.import_symbols and project is not None:
            mod_name, sym = self.import_symbols[base]
            cls = project.find_class(sym, prefer_mod=mod_name)
            info = self._method_in_hierarchy(cls, attr)
            if info is not None:
                return info, 'EXACT'
        # self.m(...) / cls.m(...)：同类优先，沿基类链上溯
        if base in ('self', 'cls') and caller_info is not None and caller_info.class_name:
            cls = self._class_of(caller_info.class_name, caller_info.file)
            info = self._method_in_hierarchy(cls, attr)
            if info is not None:
                return info, 'EXACT'
        # 接收者类型推断（u = UserRepository() / u: UserRepository）
        cls_name = types.get(base)
        if cls_name:
            cls = self._class_of(cls_name, (type_files or {}).get(base))
            info = self._method_in_hierarchy(cls, attr)
            if info is not None:
                return info, 'EXACT'
        # 类型不可判定：全项目唯一同名方法/函数按名兜底（BY_NAME，宁缺勿错）
        if project is not None and not rest:
            found = project.unique_method(attr)
            if found is None:
                found = project.unique_function(attr)
            if found is caller_info:
                # 未知接收者兜底解析回当前函数自己（库方法与项目方法同名，如 cursor.execute 遇到
                # 项目里唯一的 execute 方法）：不是真实调用边，否则会造出自环和假的深度留债
                found = None
            if found is not None:
                return found, 'BY_NAME'
        return None, None

    def _class_of(self, class_name, prefer_file=None):
        """按类名取 ClassInfo：prefer_file 指定时先看该文件的类；再退到本文件 →
        prefer_file 所在模块 → 全项目唯一。都没有返回 None。"""
        if not class_name:
            return None
        if prefer_file is None or prefer_file == self.rel:
            found = self.classes.get(class_name)
            if found is not None:
                return found
        project = self.project
        if project is None:
            return None
        if prefer_file:
            owner = project.by_rel.get(prefer_file)
            if owner is not None:
                found = owner.classes.get(class_name)
                if found is not None:
                    return found
        return project.find_class(class_name, prefer_mod=module_name_of(prefer_file or self.rel))

    def _module_function(self, mod_name, sym):
        project = self.project
        if project is None:
            return None
        module = project.modules.get(mod_name)
        if module is not None:
            return module.functions.get(sym)
        return None

    def _star_import_function(self, name):
        """from pkg import * 的裸名：仅当恰好一个星号来源模块定义该函数时解析（EXACT 语义）。"""
        project = self.project
        if project is None or not self.import_stars:
            return None
        found = None
        for mod_name in self.import_stars:
            module = project.modules.get(mod_name)
            info = module.functions.get(name) if module else None
            if info is not None:
                if found is not None:
                    return None
                found = info
        return found

    def _method_in_hierarchy(self, cls, method_name, depth=0):
        if cls is None or depth > 5:
            return None
        info = cls.methods.get(method_name)
        if info is not None:
            return info
        project = self.project
        if project is None:
            return None
        seen = set()
        for base_name in getattr(cls, 'base_names', ()):
            base_cls = self._resolve_base_class(cls, base_name)
            if base_cls is not None and base_cls is not cls and base_cls.name not in seen:
                seen.add(base_cls.name)
                info = self._method_in_hierarchy(base_cls, method_name, depth + 1)
                if info is not None:
                    return info
        return None

    def _resolve_base_class(self, cls, base_name):
        """基类表达式原文 → ClassInfo。

        先按派生类定义文件的 import 表还原真实类（`from base import BaseRepo as Base` 的别名、
        相对导入、`pkg.base.BaseRepo` 点分路径），再退到定义文件里的同名类、全项目唯一同名类。
        此前只拿叶子名全项目按名找：项目里有两个同名类（或基类是别名导入）就落空，
        `self.m()` 只能降成 BY_NAME / CANDIDATE。解析不到返回 None。
        """
        if not base_name:
            return None
        project = self.project
        owner = self if cls.file == self.rel else (project.by_rel.get(cls.file) if project else None)
        if '.' in base_name:
            # `import base as base_mod` 后写 base_mod.BaseRepo：别名由定义文件的 import 表换回模块名
            return owner._resolve_dotted(base_name) if owner is not None else None
        if owner is not None:
            sym = owner.import_symbols.get(base_name)
            if sym is not None and project is not None:
                module = project.resolve_module(sym[0])
                found = module.classes.get(sym[1]) if module is not None else None
                if found is not None:
                    return found
            found = owner.classes.get(base_name)
            if found is not None:
                return found
        if project is None:
            return None
        return project.find_class(base_name, prefer_mod=module_name_of(cls.file))

    def resolve_class_ref(self, node):
        """类型注解/构造器表达式 → 项目类名（receiver 类型推断用）；解析不到返回 None。"""
        if isinstance(node, ast.Name):
            name = node.id
            if name in self.classes:
                return name
            sym = self.import_symbols.get(name)
            if sym is not None and self.project is not None:
                mod = self.project.modules.get(sym[0])
                if mod is not None and sym[1] in mod.classes:
                    return sym[1]
            if self.project is not None:
                found = self.project.unique_class(name)
                if found is not None:
                    return found.name
            return None
        if isinstance(node, ast.Attribute):
            cls = self._resolve_dotted(self.attr_chain(node))
            return cls.name if cls is not None else None
        return None

    def resolve_class_info(self, node):
        """同 resolve_class_ref，但返回 ClassInfo（带定义文件）：接收者类型推断时记下
        「类型解析自哪个文件」，项目里有同名类时 resolve_callable 据此取对。"""
        if isinstance(node, ast.Name):
            name = node.id
            if name in self.classes:
                return self.classes[name]
            sym = self.import_symbols.get(name)
            if sym is not None and self.project is not None:
                mod = self.project.modules.get(sym[0])
                if mod is not None and sym[1] in mod.classes:
                    return mod.classes[sym[1]]
            if self.project is not None:
                return self.project.unique_class(name)
            return None
        if isinstance(node, ast.Attribute):
            return self._resolve_dotted(self.attr_chain(node))
        return None

    def _resolve_dotted(self, chain):
        """点分类路径 → ClassInfo。`import pkg.mod as pm` 的别名先换回模块名
        （此前 `pm.BaseRepo` 直接按模块名 pm 找，找不到）。解析不到返回 None。"""
        if self.project is None or not chain:
            return None
        head, _, tail = chain.partition('.')
        mapped = self.import_modules.get(head)
        if mapped:
            chain = '.'.join(part for part in (mapped, tail) if part)
        return self.project.resolve_dotted_class(chain, prefer_rel=self.rel)


# ---- 项目级符号索引（跨文件解析）---------------------------------------------

class ProjectIndex(object):
    """全项目符号索引：模块名 → 文件、类/函数/方法全项目唯一性索引、基类按名解析。"""

    def __init__(self):
        self.by_rel = {}
        self.modules = {}          # 模块名 -> FileAnalysis
        self.classes_by_name = {}  # 类名 -> [ClassInfo]
        self.functions_by_name = {}  # 模块级函数裸名 -> [FunctionInfo]
        self.methods_by_name = {}  # 方法名 -> [FunctionInfo]
        self.candidates = set()    # candidateSinkMethods（仅探索优先级用，绝不据此产 finding）

    def add(self, analysis):
        self.by_rel[analysis.rel] = analysis
        mod_name = index_module_name(analysis.rel, analysis.is_third_party)
        if mod_name:
            self.modules.setdefault(mod_name, analysis)
        for cls in analysis.classes.values():
            self.classes_by_name.setdefault(cls.name, []).append(cls)
        for key, info in analysis.functions.items():
            if info.class_name is None:
                self.functions_by_name.setdefault(info.name, []).append(info)
            else:
                self.methods_by_name.setdefault(info.name, []).append(info)

    # -- 唯一性查找（多候选不猜，返回 None）--

    def unique_function(self, name):
        infos = self.functions_by_name.get(name) or []
        return infos[0] if len(infos) == 1 else None

    def unique_method(self, name):
        infos = self.methods_by_name.get(name) or []
        return infos[0] if len(infos) == 1 else None

    def unique_class(self, name):
        infos = self.classes_by_name.get(name) or []
        return infos[0] if len(infos) == 1 else None

    def find_class(self, name, prefer_mod=None):
        infos = self.classes_by_name.get(name) or []
        if not infos:
            return None
        if prefer_mod:
            prefer_prefix = prefer_mod
            for info in infos:
                if module_name_of(info.file) == prefer_prefix:
                    return info
        return infos[0] if len(infos) == 1 else None

    def resolve_module(self, dotted):
        """模块名解析：精确优先；src 布局用唯一后缀匹配（src.pkg.mod 尾部匹配 pkg.mod）。"""
        module = self.modules.get(dotted)
        if module is not None:
            return module
        suffix = '.' + dotted
        matches = [m for name, m in self.modules.items() if name.endswith(suffix)]
        return matches[0] if len(matches) == 1 else None

    def resolve_module_callable(self, mod_name, attrs, prefer_rel=None):
        """pkg.f(...) / pkg.Cls.m(...) / pkg.sub.f(...) → FunctionInfo；解析不到返回 None。"""
        parts = mod_name.split('.') + list(attrs)
        # 最长模块前缀
        best = None
        for i in range(len(parts), 0, -1):
            candidate = '.'.join(parts[:i])
            if self.resolve_module(candidate) is not None:
                best = i
                break
        if best is None:
            return None
        rest = parts[best:]
        module = self.resolve_module('.'.join(parts[:best]))
        if not rest:
            return None
        if len(rest) == 1:
            return module.functions.get(rest[0])
        if len(rest) == 2:
            cls = module.classes.get(rest[0])
            if cls is None:
                found = self.find_class(rest[0], prefer_mod=module_name_of(module.rel))
                cls = found
            if cls is not None:
                info = cls.methods.get(rest[1])
                if info is not None:
                    return info
                # 基类链
                analysis = self.by_rel.get(cls.file)
                if analysis is not None:
                    return analysis._method_in_hierarchy(cls, rest[1])
        return None

    def resolve_dotted_class(self, chain, prefer_rel=None):
        """'pkg.mod.Cls' / 'Cls' → ClassInfo（receiver/注解类型解析）。"""
        parts = chain.split('.')
        best = None
        for i in range(len(parts), 0, -1):
            candidate = '.'.join(parts[:i])
            if self.resolve_module(candidate) is not None:
                best = i
                break
        rest = parts[best:] if best is not None else parts
        if len(rest) == 1:
            return self.find_class(rest[0], prefer_mod=module_name_of(prefer_rel) if prefer_rel else None)
        if len(rest) == 2:
            module = self.resolve_module('.'.join(parts[:best])) if best is not None else None
            if module is not None:
                return module.classes.get(rest[0]) or self.find_class(rest[0], prefer_mod=module_name_of(module.rel))
        return None


# ---- 模块结构索引 -----------------------------------------------------------

class ModuleIndexer(ast.NodeVisitor):
    """pass0：收集 import / 类与方法 / 函数 / 路由与新增入口 / 模块级污点变量 / 符号与调用。"""

    HTTP_DECORATOR_FUNCS = {'route', 'get', 'post', 'put', 'delete', 'patch', 'head', 'options'}
    WEBSOCKET_DECORATOR_FUNCS = {'websocket', 'websocket_route'}
    CELERY_DECORATOR_FUNCS = {'task', 'shared_task', 'periodic_task'}
    GRAPHQL_BASE_LEAF_NAMES = {'ObjectType', 'Mutation', 'Subscription',
                               'InputObjectType', 'Interface'}
    GRAPHQL_DECORATOR_FUNCS = {'field', 'mutation', 'subscription'}

    def __init__(self, analysis):
        self.a = analysis
        self.scope_stack = []   # 类名栈（方法归属与限定名）
        self.func_stack = []    # 嵌套函数的外层函数名栈（只在登记嵌套函数时非空）

    def run(self, tree):
        self.visit(tree)
        # 模块级污点变量：request 源赋值（data = request.args / DATA = request.GET['x']）
        for node in tree.body:
            self._index_module_assign(node)
        self._assign_entry_kinds()
        for info in self.a.functions.values():
            self._mark_handler(info)

    # -- 模块体 --

    def visit_Import(self, node):
        self.a.register_import(node)

    def visit_ImportFrom(self, node):
        self.a.register_import(node)

    def visit_FunctionDef(self, node):
        self._register_function(node)
        # C8：函数体内（缩进的）import 也登记（文件级可见名）
        for sub in ast.walk(node):
            if isinstance(sub, (ast.Import, ast.ImportFrom)) and sub is not node:
                self.a.register_import(sub)
        self._register_nested(node)

    visit_AsyncFunctionDef = visit_FunctionDef

    def _register_nested(self, parent):
        """函数体内的嵌套 def（含 if / try / with 等语句块里的）按「外层限定名.内层名」入符号表：
        有边界事实、能作调用边终点。函数体不在这里分析——由外层函数在调用点内联展开
        （FunctionAnalyzer.stmt_FunctionDef）。函数体内再嵌套的类不登记（保持原状）。"""
        self.func_stack.append(parent.name)
        try:
            for stmt in parent.body:
                self._scan_nested(stmt)
        finally:
            self.func_stack.pop()

    def _scan_nested(self, stmt):
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            self._register_function(stmt, nested=True)
            self._register_nested(stmt)  # 嵌套里再嵌套的同样登记
            return
        for field in ('body', 'orelse', 'finalbody'):
            for child in getattr(stmt, field, None) or ():
                self._scan_nested(child)
        for handler in getattr(stmt, 'handlers', None) or ():
            for child in handler.body:
                self._scan_nested(child)

    def visit_ClassDef(self, node):
        base_leaves = []
        for base in node.bases:
            if isinstance(base, ast.Name):
                base_leaves.append(base.id)
            elif isinstance(base, ast.Attribute):
                base_leaves.append(base.attr)
        cls = ClassInfo(node.name, self.a.rel, base_leaves, node)
        self.a.classes[node.name] = cls
        self.scope_stack.append(node.name)
        for stmt in node.body:
            self.visit(stmt)
        self.scope_stack.pop()

    def _register_function(self, node, nested=False):
        args = node.args
        positional = [a.arg for a in args.posonlyargs + args.args]
        kwonly = [a.arg for a in args.kwonlyargs]
        vararg = args.vararg.arg if args.vararg else None
        kwarg = args.kwarg.arg if args.kwarg else None
        # Request 载体形参别名登记（调研 §10-2）：def v(req: Request) 的 req 视同 request 单例
        for arg in args.posonlyargs + args.args + args.kwonlyargs:
            if _annotation_kind(arg.annotation) == 'request':
                self.a.request_aliases.add(arg.arg)
        # 嵌套函数不是类成员：方法里再定义的函数归属外层函数，不归属方法所在的类
        class_name = self.scope_stack[-1] if self.scope_stack and not self.func_stack else None
        owner_qual = '.'.join(self.scope_stack + self.func_stack)
        qual = '.'.join(self.scope_stack + self.func_stack + [node.name])
        logical_id = 'python:%s#%s' % (self.a.rel, qual)
        info = FunctionInfo(node.name, node, logical_id, node.decorator_list, self.a.rel,
                            class_name=class_name, positional_params=positional,
                            kwonly_params=kwonly, vararg=vararg, kwarg=kwarg,
                            nested_parent='python:%s#%s' % (self.a.rel, owner_qual) if nested else None)
        if nested:
            self.a.nested_functions.append(info)
            self.a.nested_by_parent.setdefault(info.nested_parent, {})[node.name] = info
        else:
            # A1 修复：方法以 'Class::method' 为键登记（此前只按裸名登记，'Class::m' 查询
            # 永远落空，且同名函数/方法互相覆盖）。
            key = ('%s::%s' % (class_name, node.name)) if class_name else node.name
            self.a.functions[key] = info
            if class_name:
                cls = self.a.classes.get(class_name)
                if cls is not None:
                    cls.methods[node.name] = info
        sig_parts = list(positional)
        if vararg:
            sig_parts.append('*' + vararg)
        for name in kwonly:
            sig_parts.append(name + '=')
        if kwarg:
            sig_parts.append('**' + kwarg)
        self.a.symbols.append({
            'kind': 'function',
            'name': qual,
            'logicalId': logical_id,
            'file': self.a.rel,
            'startLine': _lineno(node),
            'signature': '%s(%s)' % (node.name, ', '.join(sig_parts)),
            'sourceBoundary': self.a.method_boundary(node, qual),
        })

    # ---- 入口形态判定（B6）---------------------------------------------------

    def _assign_entry_kinds(self):
        """装饰器与类继承 → 入口形态。收集完 import 后统一判定（信号可用）。
        同一函数多个路由装饰器照旧各登记一条 route（@app.get('/a') + @app.post('/b')）。"""
        for info in self.a.functions.values():
            for dec in info.decorators:
                self._entry_from_decorator(info, dec)
        for cls in self.a.classes.values():
            self._entry_from_class(cls)

    def _decorator_chain(self, dec):
        if isinstance(dec, ast.Call):
            return self.a.attr_chain(dec.func) or ''
        if isinstance(dec, ast.Attribute):
            return self.a.attr_chain(dec) or ''
        if isinstance(dec, ast.Name):
            return dec.id
        return ''

    def _entry_from_decorator(self, info, dec):
        name = self._decorator_chain(dec)
        leaf = name.rsplit('.', 1)[-1] if name else ''
        head = name.split('.', 1)[0] if name else ''

        # websocket：@app.websocket('/x') / @sock.route('/x')（flask-sock）/ @app.websocket_route
        if leaf in self.WEBSOCKET_DECORATOR_FUNCS or (leaf == 'route' and head == 'sock'):
            return self._mark_entry(info, 'websocket', 'WEBSOCKET',
                                    self._decorator_path(dec), entry_type='WEBSOCKET')
        # celery：@shared_task / @app.task / @task / @periodic_task（需 celery import 信号）
        if leaf in self.CELERY_DECORATOR_FUNCS and self.a.has_celery_signal():
            return self._mark_entry(info, 'celery', 'TASK', info.name,
                                    entry_type='CELERY_TASK')
        # GraphQL strawberry：@strawberry.field / @strawberry.mutation（resolver 形参播种）
        if leaf in self.GRAPHQL_DECORATOR_FUNCS and self._has_graphql_signal():
            return self._mark_entry(info, 'graphql', 'GRAPHQL',
                                    '%s.%s' % (info.class_name or '', info.name),
                                    entry_type='GRAPHQL')
        # HTTP 路由（原有逻辑）
        method = None
        path = None
        if isinstance(dec, ast.Call):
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
            if leaf in self.HTTP_DECORATOR_FUNCS:
                method = 'route' if leaf == 'route' else leaf.upper()
        if method:
            return self._mark_entry(info, 'http', method if method != 'route' else 'GET',
                                    path or '/', framework_guess=name)
        return False

    def _decorator_path(self, dec):
        if isinstance(dec, ast.Call) and dec.args and isinstance(dec.args[0], ast.Constant):
            return str(dec.args[0].value)
        return '/'

    def _has_graphql_signal(self):
        for full in list(self.a.from_imports.values()) + list(self.a.imports.values()):
            if full in ('graphene', 'strawberry') or full.startswith(('graphene.', 'strawberry.')):
                return True
        return False

    def _entry_from_class(self, cls):
        """类继承入口：gRPC servicer（B6）与 graphene ObjectType resolver。"""
        grpc = any(leaf.endswith('Servicer') for leaf in cls.base_leaf_names)
        graphql = any(leaf in self.GRAPHQL_BASE_LEAF_NAMES for leaf in cls.base_leaf_names) \
            and self._has_graphql_signal()
        for info in cls.methods.values():
            if grpc and len(info.positional_params) >= 2 \
                    and info.positional_params[1] == 'request':
                self._mark_entry(info, 'grpc', 'GRPC', '%s/%s' % (cls.name, info.name),
                                 entry_type='GRPC')
            elif graphql and info.name.startswith('resolve_'):
                self._mark_entry(info, 'graphql', 'GRAPHQL', '%s.%s' % (cls.name, info.name),
                                 entry_type='GRAPHQL')

    def _mark_entry(self, info, entry_kind, route_method, route_path,
                    entry_type=None, framework_guess=None):
        info.is_handler = True
        info.entry_kind = entry_kind
        info.route_method = route_method
        info.route_path = route_path or '/'
        if framework_guess is not None:
            info.framework = ('flask' if 'app' in framework_guess or 'flask' in framework_guess
                              else 'fastapi'
                              if 'router' in framework_guess or 'api' in framework_guess else 'web')
        elif entry_kind == 'websocket' and self.a.is_fastapi_file():
            info.framework = 'fastapi'
        if info.framework or entry_kind != 'http':
            self.a.framework_hints.add(info.framework or entry_kind or 'web')
        self.a.routes.append({
            'method': info.route_method,
            'path': info.route_path,
            'handlerLogicalId': info.logical_id,
        })
        return True

    def _mark_handler(self, info):
        """django 视图无装饰器：收窄为「文件有 django import 信号 + 模块级函数 + 公开名 +
        首参 request（或 Request 载体别名）」（B6 修复：此前任何首参名为 request 的函数——
        包括各处 helper 与方法——都被登记为路径 '/' 的入口）。"""
        if info.is_handler:
            return
        if not self.a.has_django_signal():
            return
        if info.class_name is not None:
            return  # 类方法（middleware __call__ 等）不是 URL 视图，经 request.* 链照常识别源
        if info.node.name.startswith('_'):
            return
        if info.positional_params and (info.positional_params[0] == 'request'
                                       or info.positional_params[0] in self.a.request_aliases):
            self._mark_entry(info, 'http', 'ANY', '/')

    def _index_module_assign(self, node):
        if not isinstance(node, (ast.Assign, ast.AnnAssign)):
            return
        targets = node.targets if isinstance(node, ast.Assign) else [node.target]
        value = node.value
        if value is None:
            return
        # 模块级 receiver 类型推断：DATA_REPO = UserRepository()
        if isinstance(value, ast.Call):
            cls_name = self.a.resolve_class_ref(value.func)
            if cls_name:
                for target in targets:
                    if isinstance(target, ast.Name):
                        self.a.module_types[target.id] = cls_name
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

    env: {var_name -> Taint|SanitizedTaint}；types: {var -> 项目类名}（receiver 类型推断）。
    symbolic=True 时为 round1 摘要模式：sink 命中记 param 命中（不发 finding）。
    """

    def __init__(self, analysis, logical_id, functions, env, call_stack=None,
                 caller_info=None, symbolic=False, budget=None):
        self.a = analysis
        self.logical_id = logical_id
        self.functions = functions  # 同文件函数表（'Class::m' 键；摘要查询兜底）
        self.env = dict(env)
        self.types = dict(analysis.module_types)
        self.type_files = {}      # 接收者变量 -> 其类型解析自哪个文件（同名类取对）
        self.call_stack = call_stack or []
        self.caller_info = caller_info
        self.symbolic = symbolic
        self.budget = budget
        # 嵌套函数（函数体内 def）：当前作用域直接定义的 {名: FunctionInfo}；定义点只记环境快照，
        # 调用点按当时环境内联展开；本作用域走完仍未被调用的按快照走一遍（见 stmt_FunctionDef）。
        self.local_nested = {}
        self.pending_nested = []   # [(FunctionInfo | None, node, env 快照, types 快照)]
        self.inlined_defs = set()  # 已在调用点展开过的嵌套函数节点
        self.inlined_sigs = {}     # 内联签名 -> 返回污点（同签名调用点不重复展开）
        self.nested_stack = []     # 正在内联的嵌套函数（直接自递归不展开）
        self._nested_return = None
        # 收集面
        self.local_calls = []      # 函数体内全部调用（calls facts）
        self.sink_findings = []    # 本作用域 sink findings
        self.symbolic_sink_hits = []  # (origin_param, rule, line, expr) round1 直达 sink
        self.propagated = []       # (origin_param, hit) round1 跨函数传播命中（带链）
        self.return_taints = []    # return 语句污点（摘要：returns_params / direct source / 净化后返回）
        self.returns_taint = None
        self.resolved_callees = []  # 解析到的被调方（摘要不动点 call graph）

    # ---- 驱动 ----

    def analyze_function(self, node, param_taints):
        for name, taint in param_taints.items():
            if taint:
                self.env[name] = taint
        self.local_nested = dict(self.a.nested_by_parent.get(self.logical_id, {}))
        if self.caller_info is not None:
            # 形参类型注解 → receiver 类型推断（u: UserRepository）
            args = node.args
            for arg in args.posonlyargs + args.args + args.kwonlyargs:
                if arg.annotation is not None:
                    cls_name = self.a.resolve_class_ref(arg.annotation)
                    if cls_name:
                        self.types[arg.arg] = cls_name
                        self._note_type_file(arg.arg, arg.annotation)
        for stmt in node.body:
            self.exec_stmt(stmt)
        self._finish_nested()
        return self

    def analyze_module_scope(self, body):
        for stmt in body:
            self.exec_stmt(stmt)

    # ---- 语句 ----

    def exec_stmt(self, stmt):
        if self.budget is not None:
            self.budget.charge()
        method = getattr(self, 'stmt_' + type(stmt).__name__, None)
        if method:
            method(stmt)
            return
        self._generic_stmt(stmt)

    def _generic_stmt(self, stmt):
        # 通用：遍历子节点表达式（保证 sink 检查覆盖 return/raise 等）
        for child in ast.iter_child_nodes(stmt):
            if isinstance(child, ast.expr):
                self.eval_taint(child)
            elif isinstance(child, ast.stmt):
                self.exec_stmt(child)

    def stmt_FunctionDef(self, stmt):
        """函数体内的嵌套 def：定义点只记环境快照，不在这里展开函数体。

        展开时机在调用点（_inline_nested）：闭包变量在定义之后才拿到污点、或以污点实参
        调用的嵌套函数都能覆盖——此前只在定义点按当时环境走一遍，这两种情况直接漏报。
        本函数体走完仍未被调用的（工厂 / 装饰器返回、当回调传出去），在 _finish_nested
        里按快照走一遍，与整改前定义点直接下钻的结果一致。
        模块作用域（caller_info 为空）保持「定义点按当时环境走一遍函数体」，但走完后恢复环境：
        函数体（含嵌套函数）里的赋值是函数局部变量，不得留在外层环境里——否则嵌套函数里
        给 name 赋了请求值，外层同名的干净变量会被当成污点（误报）。
        """
        if self.caller_info is None:
            # 快照必须拷贝：下钻里的赋值是原地改 self.env，存引用等于没恢复
            saved = (dict(self.env), dict(self.types), dict(self.type_files), self.local_nested)
            info = self.local_nested.get(stmt.name)
            if info is None:
                info = self.a.functions.get(stmt.name)   # 顶层函数（方法不在模块作用域）
            try:
                if info is not None:
                    # 下钻时带上这一层的嵌套函数表：局部 def 遮蔽模块级同名函数
                    self.local_nested = dict(self.local_nested)
                    self.local_nested.update(self.a.nested_by_parent.get(info.logical_id, {}))
                self._generic_stmt(stmt)
            finally:
                self.env, self.types, self.type_files, self.local_nested = saved
            return
        self.pending_nested.append((self.local_nested.get(stmt.name), stmt,
                                    dict(self.env), dict(self.types), dict(self.type_files)))

    stmt_AsyncFunctionDef = stmt_FunctionDef

    @staticmethod
    def _taint_key(taint):
        """内联签名用的污点状态键（Taint / SanitizedTaint 都可散列）。"""
        if isinstance(taint, SanitizedTaint):
            return ('sanitized', taint.sanitizer, taint.line, taint.origin.expr if taint.origin else None)
        return ('taint', taint.source_kind, taint.source_category, taint.line, taint.expr)

    def _inline_nested(self, call_node, target, arg_taints, kw_taints, snapshot=None):
        """在调用点展开嵌套函数体：形参按实参绑定，其余可见变量取调用时的外层环境（闭包捕获），
        函数体的 return 值作为调用表达式的值。

        - 同一嵌套函数、可见变量的污点状态相同 → 不重复展开（结果缓存）。
        - 正在展开的嵌套函数再被调用（直接自递归 / 互相递归）不展开。
        - 展开前后的外层 env / types / 局部函数表原样恢复：嵌套函数体里的局部赋值不外泄。
        - 命中与链帧归属外层函数（与整改前定义点下钻的归属一致），行号是函数体里的真实行。
        - snapshot 给定时以定义点快照代替当前环境（从未被调用的嵌套函数：工厂 / 装饰器返回）。
        """
        if target.logical_id in self.nested_stack:
            return None
        bound = self._bind_incoming(target, arg_taints, kw_taints)
        env = dict(self.env if snapshot is None else snapshot[0])
        env.update(bound)
        signature = (target.logical_id, tuple(sorted(
            (name, self._taint_key(taint)) for name, taint in env.items() if taint is not None)))
        if signature in self.inlined_sigs:
            return self.inlined_sigs[signature]
        self.inlined_sigs[signature] = None  # 先占位：递归路径读到 None
        self.inlined_defs.add(id(target.node))
        saved = (self.env, self.types, self.type_files, self.local_nested)
        self.nested_stack.append(target.logical_id)
        self.env = env
        self.types = dict(self.types if snapshot is None else snapshot[1])
        self.type_files = dict(self.type_files if snapshot is None else snapshot[2])
        # 嵌套函数体里可见的嵌套函数 = 同层的（含兄弟）+ 它自己体内定义的
        self.local_nested = dict(self.local_nested)
        self.local_nested.update(self.a.nested_by_parent.get(target.logical_id, {}))
        try:
            base = len(self.pending_nested)  # 只收本次展开期间新增的定义，同层其它待办留给外层
            for stmt in target.node.body:
                self.exec_stmt(stmt)
            self._finish_nested(base)
            result = self._nested_return
        finally:
            self.env, self.types, self.type_files, self.local_nested = saved
            self.nested_stack.pop()
            self._nested_return = None
        self.inlined_sigs[signature] = result
        return result

    def _finish_nested(self, since=0):
        """本作用域走完仍未在调用点展开的嵌套函数：按定义时的环境快照走一遍函数体
        （与整改前定义点直接下钻的结果一致，覆盖工厂 / 装饰器返回、当回调传出去的嵌套函数）。
        since 限定只处理下标不小于它的待办项。"""
        while len(self.pending_nested) > since:
            info, node, env, types, type_files = self.pending_nested.pop(since)
            if id(node) in self.inlined_defs:
                continue
            if info is not None:
                self._inline_nested(None, info, [], {}, snapshot=(env, types, type_files))
                continue
            # 没登记成符号的 def：按快照环境直接走函数体
            saved = (self.env, self.types, self.type_files, self.local_nested)
            self.env, self.types, self.type_files = dict(env), dict(types), dict(type_files)
            try:
                for stmt in node.body:
                    self.exec_stmt(stmt)
            finally:
                self.env, self.types, self.type_files, self.local_nested = saved

    def _note_type_file(self, var, node):
        info = self.a.resolve_class_info(node)
        if info is not None:
            self.type_files[var] = info.file

    def stmt_Assign(self, stmt):
        taint = self.eval_taint(stmt.value)
        if isinstance(stmt.value, ast.Call):
            cls_name = self.a.resolve_class_ref(stmt.value.func)
            if cls_name:
                for target in stmt.targets:
                    if isinstance(target, ast.Name):
                        self.types[target.id] = cls_name
                        self._note_type_file(target.id, stmt.value.func)
        for target in stmt.targets:
            self._assign_target(target, taint)

    def stmt_AnnAssign(self, stmt):
        if stmt.value is not None:
            taint = self.eval_taint(stmt.value)
            if isinstance(stmt.value, ast.Call):
                cls_name = self.a.resolve_class_ref(stmt.value.func)
                if cls_name and isinstance(stmt.target, ast.Name):
                    self.types[stmt.target.id] = cls_name
                    self._note_type_file(stmt.target.id, stmt.value.func)
            self._assign_target(stmt.target, taint)
        elif isinstance(stmt.target, ast.Name) and stmt.annotation is not None:
            cls_name = self.a.resolve_class_ref(stmt.annotation)
            if cls_name:
                self.types[stmt.target.id] = cls_name
                self._note_type_file(stmt.target.id, stmt.annotation)

    def stmt_AugAssign(self, stmt):
        current = self.eval_taint(stmt.target)
        added = self.eval_taint(stmt.value)
        if added or current:
            taint = added or current
            self._assign_target(stmt.target, taint.derive(_lineno(stmt), _expr_text(stmt)))

    def _assign_target(self, target, taint):
        """写绑定：Name / Tuple / List / Starred（原有）+ 属性写与下标写（C9）。

        `self.x = tainted`、`d['k'] = tainted` 落 env 键（'self.x'、"d['k']"），
        后续读取（expr_Attribute / expr_Subscript）按键取污点；写干净值则清键。
        """
        if isinstance(target, ast.Name):
            if taint is not None:
                self.env[target.id] = taint  # Taint 或 SanitizedTaint 均随值存储
            else:
                self.env.pop(target.id, None)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for elt in target.elts:
                self._assign_target(elt, taint)  # 元组解包：保守同污
        elif isinstance(target, ast.Starred):
            self._assign_target(target.value, taint)
        else:
            key = self._env_key(target)
            if key is not None:
                if taint is not None:
                    self.env[key] = taint  # SanitizedTaint 一并存储（sink 处出净化证据）
                else:
                    self.env.pop(key, None)

    def _env_key(self, node):
        """写/读目标的 env 键：Name / Name 起始属性链 / 常量下标链；其余 None。"""
        if isinstance(node, ast.Name):
            return node.id
        if isinstance(node, ast.Attribute):
            base = self._env_key(node.value)
            return (base + '.' + node.attr) if base else None
        if isinstance(node, ast.Subscript):
            base = self._env_key(node.value)
            if base and isinstance(node.slice, ast.Constant):
                return '%s[%r]' % (base, node.slice.value)
            return None
        return None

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

    def stmt_AsyncFor(self, stmt):
        # C9：async for 的循环目标绑定（`async for chunk in resp.aiter()` 等）
        self.stmt_For(stmt)

    def stmt_With(self, stmt):
        for item in stmt.items:
            taint = self.eval_taint(item.context_expr)
            if item.optional_vars is not None:
                self._assign_target(item.optional_vars, taint)
        for branch in stmt.body:
            self.exec_stmt(branch)

    def stmt_AsyncWith(self, stmt):
        # C9：async with 的 as 绑定与 with 同语义
        self.stmt_With(stmt)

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
        if stmt.value is None:
            return
        if isinstance(stmt.value, (ast.Tuple, ast.List)):
            # 多值返回：逐个元素记返回污点（各记各的源头形参）。只记首个元素不够——
            # `return opts, args` 里先出现的 opts 若来自别的形参，调用方按 args 传入的污点就接不上。
            values = [taint for taint in (self.eval_taint(elt) for elt in stmt.value.elts)
                      if taint is not None]
        else:
            value = self.eval_taint(stmt.value)
            values = [value] if value is not None else []
        if self.nested_stack:
            self._nested_return = self._first_taint(values)  # 嵌套函数体的 return：作为内联调用的返回值
            return
        self.returns_taint = self._first_taint(values)
        for value in values:
            self.return_taints.append(value)  # Taint；SanitizedTaint 记「形参净化后流出」

    @staticmethod
    def _first_taint(values):
        """一组污点标记里取代表值：先 Taint，其次 SanitizedTaint；都没有返回 None。"""
        for value in values:
            if isinstance(value, Taint):
                return value
        for value in values:
            if isinstance(value, SanitizedTaint):
                return value
        return None

    def stmt_Expr(self, stmt):
        self.eval_taint(stmt.value)

    # ---- 表达式污点求值 ----

    def eval_taint(self, node):
        if node is None:
            return None
        if self.budget is not None:
            self.budget.charge()
        method = getattr(self, 'expr_' + type(node).__name__, None)
        if method:
            return method(node)
        # 未知表达式：遍历子表达式保证 sink 覆盖，污点保守为 None
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.expr):
                self.eval_taint(child)
        return None

    def expr_Name(self, node):
        value = self.env.get(node.id)
        if value is not None:
            return value  # Taint 或 SanitizedTaint（净化标记随值流动，sink 处补证据）
        return self.a.module_env.get(node.id)

    def expr_Constant(self, node):
        return None

    # 注意：不给元组 / 列表字面量整体赋污点。`subprocess.run(['ping', host])` 这类列表实参里
    # 污点只是其中一个 argv 元素，整体当污点会是误报；多值返回的逐元素传播只在 stmt_Return 里做。

    def expr_Attribute(self, node):
        value_taint = self.eval_taint(node.value)
        if isinstance(value_taint, Taint):
            return value_taint
        if isinstance(value_taint, SanitizedTaint):
            return value_taint  # escape(x).attr 仍是净化值
        # C9：属性读（self.x / obj.attr）按 env 键取此前写入的污点
        key = self._env_key(node)
        if key is not None:
            value = self.env.get(key)
            if value is None:
                value = self.a.module_env.get(key)
            if value is not None:
                return value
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
        if isinstance(value_taint, (Taint, SanitizedTaint)):
            return value_taint
        # C9：下标读（d['k']）按 env 键取此前写入的污点
        key = self._env_key(node)
        if key is not None:
            value = self.env.get(key)
            if value is None:
                value = self.a.module_env.get(key)
            if value is not None:
                return value
        return None

    def expr_BinOp(self, node):
        left = self.eval_taint(node.left)
        right = self.eval_taint(node.right)
        if isinstance(left, SanitizedTaint) or isinstance(right, SanitizedTaint):
            # 净化值参与拼接仍是净化值（证据保留，不重新变成污点）
            return left if isinstance(left, SanitizedTaint) else right
        if left or right:
            taint = left or right
            return taint.derive(_lineno(node), _expr_text(node))
        return None

    def expr_JoinedStr(self, node):
        for value in node.values:
            if isinstance(value, ast.FormattedValue):
                inner = self.eval_taint(value.value)
                if isinstance(inner, SanitizedTaint):
                    return inner
                if inner:
                    return inner.derive(_lineno(node), _expr_text(node))
        return None

    def expr_BoolOp(self, node):
        for value in node.values:
            taint = self.eval_taint(value)
            if isinstance(taint, (Taint, SanitizedTaint)):
                return taint
        return None

    def expr_IfExp(self, node):
        self.eval_taint(node.test)
        body = self.eval_taint(node.body)
        orelse = self.eval_taint(node.orelse)
        if isinstance(body, (Taint, SanitizedTaint)):
            return body
        return orelse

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
        resolved_name = self.a.resolve_call_name(node)
        resolved = self.a.resolve_callable(self.caller_info, self.types, node.func, self.type_files)
        local = self.local_nested.get(node.func.id) if isinstance(node.func, ast.Name) else None
        if local is not None:
            resolved = (local, 'EXACT')  # 局部 def 遮蔽模块级同名函数（Python 作用域规则）
        receiver_taint = self.eval_taint(node.func) if isinstance(node.func, ast.Attribute) else None
        arg_taints = [self.eval_taint(arg) for arg in node.args]
        kw_taints = {}
        for kw in node.keywords:
            kw_taints[kw.arg] = self.eval_taint(kw.value)

        # 记录 calls facts（跨文件/实例方法解析 calleeLogicalId；resolution 标注解析置信）
        callee_logical = resolved[0].logical_id if resolved and resolved[0] else None
        self.local_calls.append({
            'callerLogicalId': self.logical_id,
            'calleeLogicalId': callee_logical,
            'kind': 'call',
            'line': _lineno(node),
            'file': self.a.rel,
            'calleeText': _expr_text(node.func),
            'resolution': resolved[1] if resolved else None,
        })

        result_taint = self._propagate_call_taint(node, resolved, resolved_name,
                                                   arg_taints, kw_taints, receiver_taint)
        self._check_sink(node, resolved_name, arg_taints, kw_taints)
        return result_taint

    def _bind_incoming(self, target, arg_taints, kw_taints):
        """实参 → 形参绑定（C7）：多余位置实参进 *args，多余/未知关键字实参进 **kwargs。

        返回 {形参名: Taint}。方法调用（self.m(x)）首参不吃实参。
        """
        offset = target.method_arg_offset()
        positional = target.positional_params[offset:]
        incoming = {}
        for idx, taint in enumerate(arg_taints):
            if not taint:
                continue
            if idx < len(positional):
                incoming[positional[idx]] = taint
            elif target.vararg:
                incoming.setdefault(target.vararg, taint)
        kw_names = set(positional) | set(target.kwonly_params)
        for kw_name, taint in kw_taints.items():
            if not taint:
                continue
            if kw_name in kw_names:
                incoming[kw_name] = taint
            elif target.kwarg:
                incoming.setdefault(target.kwarg, taint)
        return incoming

    def _propagate_call_taint(self, node, resolved, resolved_name, arg_taints, kw_taints,
                              receiver_taint):
        # sanitizer：净化（C10：保留一步净化证据，不再静默丢弃）
        if resolved_name and resolved_name in sink_catalog.SANITIZER_FUNCS:
            origin = None
            for taint in list(arg_taints) + list(kw_taints.values()):
                if isinstance(taint, Taint):
                    return SanitizedTaint(taint, resolved_name, _lineno(node))
                if isinstance(taint, SanitizedTaint) and origin is None:
                    origin = taint
            return origin  # 已净化值再净化：保留最早证据
        # receiver 污点保持（tainted.get('x') / tainted.format(...)）
        if receiver_taint:
            return receiver_taint.derive(_lineno(node), _expr_text(node))
        if isinstance(receiver_taint, SanitizedTaint):
            return receiver_taint
        target = resolved[0] if resolved else None
        exactness = resolved[1] if resolved else None
        if target is not None:
            self.resolved_callees.append(target)
            if target.nested_parent is not None:
                # 嵌套函数没有独立摘要（闭包变量不是形参）：在调用点按当前环境内联展开
                return self._inline_nested(node, target, arg_taints, kw_taints)
            if target.logical_id in self.call_stack:
                return None  # 直接自递归：交由摘要不动点按深度帽收敛
            incoming = self._bind_incoming(target, arg_taints, kw_taints)
            # 实参污点触达被调函数摘要内的 sink：跨函数 finding（A3/A4：多跳真链）
            for param_name, taint in incoming.items():
                if not isinstance(taint, Taint):
                    continue  # SanitizedTaint 不再作为污点进入被调方
                for hit in target.param_sinks.get(param_name, ()):
                    if 1 + int(hit.get('depth', 0)) > self.a.max_call_depth:
                        # D13：maxCallDepth 是真实跳数上限——截断显式留债
                        self.a.debts.append('CALL_DEPTH_LIMIT:' + self.a.rel)
                        if self.caller_info is not None:
                            self.caller_info.depth_capped = True
                        continue
                    if self.symbolic:
                        if taint.source_kind == 'SYMBOLIC':
                            extended = self._extend_hit(hit, node, exactness)
                            if extended is not None:
                                self.propagated.append((taint.expr, extended))
                    else:
                        self._emit_interprocedural_finding(target, hit, taint, node, exactness)
            # 返回污点继承（按摘要：直接源返回 / 指定形参流出到返回值）
            if target.returns_direct_source:
                for taint in incoming.values():
                    if isinstance(taint, Taint):
                        return taint.derive(_lineno(node), _expr_text(node))
                # helper 返回 request 污点但实参干净：以 helper 内源为源（无法直接取帧，行号用调用点）
                return Taint('WEB_REQUEST', 'helper-return', _lineno(node),
                             _expr_text(node), [
                                 {'kind': 'source', 'line': _lineno(node),
                                  'expr': (resolved_name or target.name) + '()'},
                             ])
            ret_params = target.returns_params
            if ret_params:
                for param_name, taint in incoming.items():
                    if param_name in ret_params and isinstance(taint, Taint):
                        return taint.derive(_lineno(node), _expr_text(node))
            # 过程间净化链：被调方把形参净化后原样返回 → 调用方拿到 SanitizedTaint，sink 处出
            # SANITIZED 证据（此前摘要不带这一项，调用方只看到「未知」，证据静默丢失）。
            # 该形参另有未净化的返回路径时上面已按污点返回，到不了这里：未净化路径优先，不把污点洗白。
            for param_name, taint in incoming.items():
                if isinstance(taint, Taint) and param_name in target.returns_sanitized_params:
                    return SanitizedTaint(taint, '%s -> %s' % (target.qual_name(),
                                                               target.returns_sanitized_params[param_name]),
                                          _lineno(node))
            return None
        # 未知函数：保守传播（污点入 → 污点出），覆盖 str()/join()/os.path.join 等包装；
        # 净化值经未知包装（str(join) 等）仍是净化值。
        for taint in list(arg_taints) + list(kw_taints.values()):
            if isinstance(taint, Taint):
                return taint.derive(_lineno(node), _expr_text(node))
            if isinstance(taint, SanitizedTaint):
                return taint
        return None

    def _extend_hit(self, hit, call_node, exactness):
        """摘要链外延一帧（round1）：当前函数调用帧 + 被调方已有链；深度/链长帽约束。"""
        frame = {'logicalId': self.logical_id, 'methodName': self._frame_method_name(),
                 'file': self.a.rel, 'line': _lineno(call_node),
                 'expr': _expr_text(call_node.func) or ''}
        chain = [frame] + list(hit.get('chain', []))
        depth = 1 + int(hit.get('depth', 0))
        if depth > self.a.max_call_depth or len(chain) > MAX_CHAIN_FRAMES:
            self.a.debts.append('CALL_DEPTH_LIMIT:' + self.a.rel)
            if self.caller_info is not None:
                self.caller_info.depth_capped = True
            return None
        resolution = 'BY_NAME' if (exactness == 'BY_NAME'
                                   or hit.get('resolution') == 'BY_NAME') else 'EXACT'
        return {'ruleCode': hit['ruleCode'], 'line': hit['line'], 'expr': hit.get('expr'),
                'chain': chain, 'depth': depth, 'resolution': resolution}

    def _frame_method_name(self):
        if self.caller_info is not None:
            return self.caller_info.qual_name()
        return self.logical_id.rsplit('#', 1)[-1] if '#' in self.logical_id else self.logical_id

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
            if not self._weak_crypto_hit(node, resolved):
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
        sink = None
        for sink in sink_catalog.SINKS:
            if sink['rule_code'] != rule_code:
                continue
            positions = sink['arg_positions']
            if positions is None:
                break  # 模式规则（weak-crypto 已特判）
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
            if self.symbolic and taint.source_kind == 'SYMBOLIC':
                # round1 摘要：记录形参直达 sink（taint.expr 保留源头形参名），不出 finding
                self.symbolic_sink_hits.append((taint.expr, rule_code, line, expr_text))
                return
            self._emit_finding(rule_code, node, line, expr_text, taint, 'PROVEN')
            return
        # C10：净化值到达 sink 参数位 → SANITIZED finding（保留一步净化证据）
        sanitized = self._pick_sanitized(sink, arg_taints, kw_taints)
        if sanitized is not None and not self.symbolic:
            self._emit_sanitized_finding(rule_code, node, line, expr_text, sanitized)
            return

        # 高危无污形态 → CANDIDATE（round1 摘要模式不出）
        if self.symbolic:
            return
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

    def _pick_sanitized(self, sink, arg_taints, kw_taints):
        """sink 危险参数位上的净化标记（C10）；无则 None。"""
        if sink is None or sink.get('arg_positions') is None:
            return None
        positions = sink['arg_positions']

        def scan(candidates):
            for t in candidates:
                if isinstance(t, SanitizedTaint):
                    return t
            return None

        if positions:
            for pos in positions:
                if pos < len(arg_taints) and isinstance(arg_taints[pos], SanitizedTaint):
                    return arg_taints[pos]
                if pos == 0 and isinstance(kw_taints.get('url'), SanitizedTaint):
                    return kw_taints['url']
            return None
        return scan(list(arg_taints) + list(kw_taints.values()))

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

    def _weak_crypto_hit(self, node, resolved=None):
        """hashlib.md5/sha1 直接命中；hashlib.new('md5') 检查首参字面量。"""
        if resolved is None:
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

    def _finding_base(self, rule_code, file_rel, line, verdict, confidence, method_logical_id,
                      message, trace, chains, taint):
        vtype, severity, title, fix = rule_meta(rule_code)
        source_kind = coarse_source_kind(taint.source_kind) if taint is not None else 'UNKNOWN'
        source_category = fine_source_category(taint.source_kind, taint.source_category) \
            if taint is not None else None
        return {
            'ruleCode': rule_code,
            'type': vtype,
            'severity': severity,
            'file': file_rel,
            'line': line,
            'verdict': verdict,
            'confidence': confidence,
            'methodName': method_logical_id,
            'message': message,
            'fix': fix,
            'trace': trace,
            'chains': chains,
            'sanitizers': [],
            'sourceKind': source_kind,
            'sourceCategory': source_category,
            'scoreBreakdown': {
                'score': confidence,
                'basePercent': base_percent_for(source_kind),
                'propagationRatio': 1.0 if verdict == 'PROVEN' else 0.0,
                'gapCreditRatio': 0.0,
                'sinkConfirmed': verdict == 'PROVEN',
                'totalChains': 1,
                'completedChains': 1,
                'sinkConfirmedChains': 1 if verdict == 'PROVEN' else 0,
                'formula': 'staticVerdict',
                'sourceKind': source_kind,
                'sourceCategory': source_category,
            },
        }

    def _emit_finding(self, rule_code, node, line, expr_text, taint, verdict):
        trace = list(taint.steps)
        trace.append({'kind': 'sink', 'line': line, 'expr': expr_text})
        normalized_trace = [{'kind': step['kind'], 'file': self.a.rel,
                             'line': step['line'], 'logicalId': self.logical_id,
                             'expr': step['expr']} for step in trace]
        entry = self._entry()
        node_name = self.logical_id.split('#')[-1]
        chain = {
            'entry': entry,
            'nodes': [{'logicalId': self.logical_id,
                       'name': node_name,
                       'methodName': self._frame_method_name(),
                       'file': self.a.rel, 'line': line}],
            'edges': [],
            'verdict': verdict,
            'coverage': {'status': 'COMPLETE'},
        }
        confidence = _VERDICT_CONFIDENCE[verdict]
        finding = self._finding_base(rule_code, self.a.rel, line, verdict, confidence,
                                     self.logical_id, '%s：%s' % (
                                         rule_meta(rule_code)[2], expr_text),
                                     normalized_trace, [chain], taint)
        self.sink_findings.append(finding)

    # ---- 过程间 finding（A3/A4：真实多跳调用路径，帧位各归其主）--------------

    def _emit_interprocedural_finding(self, target, hit, taint, call_node, exactness):
        sink_frame = hit['chain'][-1]
        resolution = 'BY_NAME' if (exactness == 'BY_NAME'
                                   or hit.get('resolution') == 'BY_NAME') else 'EXACT'
        verdict = 'PROVEN' if resolution == 'EXACT' else 'CANDIDATE'
        confidence = _VERDICT_CONFIDENCE[verdict]
        call_line = _lineno(call_node)
        rule_code = hit['ruleCode']
        vtype, severity, title, fix = rule_meta(rule_code)

        # frames：入口/当前函数帧 → 摘要链帧（中间函数 + sink 帧）
        caller_frame = {'logicalId': self.logical_id,
                        'methodName': self._frame_method_name(),
                        'name': self.logical_id.split('#')[-1],
                        'file': self.a.rel, 'line': call_line}
        frames = [caller_frame] + [dict(f) for f in hit['chain']]
        # 链帧补充 name 字段（logicalId 后缀），sink 帧已有
        for frame in frames:
            frame.setdefault('name', frame['logicalId'].split('#')[-1])
            frame.setdefault('methodName', frame['name'])
        nodes = [{'logicalId': f['logicalId'], 'name': f['name'],
                  'methodName': f['methodName'], 'file': f['file'], 'line': f['line']}
                 for f in frames]
        edges = [{'from': frames[i]['logicalId'], 'to': frames[i + 1]['logicalId'],
                  'kind': 'call', 'line': frames[i]['line']}
                 for i in range(len(frames) - 1)]

        entry = self._entry()
        chain = {
            'entry': entry,
            'nodes': nodes,
            'edges': edges,
            'verdict': verdict,
            'coverage': {'status': 'COMPLETE'},
            'resolution': resolution,
        }
        # trace：源/传播步（当前函数，归一带 file/logicalId）+ 链帧（中间 propagation 帧 + sink 帧）
        trace = [{'kind': step['kind'], 'file': self.a.rel, 'line': step['line'],
                  'logicalId': self.logical_id, 'expr': step['expr']}
                 for step in taint.steps]
        for idx, frame in enumerate(frames):
            is_sink = idx == len(frames) - 1
            trace.append({'kind': 'sink' if is_sink else 'propagation',
                          'file': frame['file'], 'line': frame['line'],
                          'logicalId': frame['logicalId'],
                          'expr': hit.get('expr') if is_sink else frame.get('expr')})
        sink_logical = sink_frame['logicalId']
        finding = self._finding_base(rule_code, sink_frame['file'], hit['line'], verdict,
                                     confidence, sink_logical,
                                     '%s（过程间：%s）' % (title, ' → '.join(
                                         f['name'] for f in frames)),
                                     trace, [chain], taint)
        finding['fix'] = fix
        self.sink_findings.append(finding)

    def _emit_sanitized_finding(self, rule_code, node, line, expr_text, marker):
        """C10：净化值到达 sink —— SANITIZED verdict + sanitizers 证据（不静默丢弃）。"""
        origin = marker.origin
        vtype, severity, title, fix = rule_meta(rule_code)
        trace = list(origin.steps)
        trace.append({'kind': 'sanitizer', 'line': marker.line, 'expr': marker.sanitizer})
        trace.append({'kind': 'sink', 'line': line, 'expr': expr_text})
        normalized_trace = [{'kind': step['kind'], 'file': self.a.rel,
                             'line': step['line'], 'logicalId': self.logical_id,
                             'expr': step['expr']} for step in trace]
        chain = {
            'entry': self._entry(),
            'nodes': [{'logicalId': self.logical_id,
                       'name': self.logical_id.split('#')[-1],
                       'methodName': self._frame_method_name(),
                       'file': self.a.rel, 'line': line}],
            'edges': [],
            'verdict': 'SANITIZED',
            'coverage': {'status': 'COMPLETE'},
        }
        finding = self._finding_base(rule_code, self.a.rel, line, 'SANITIZED', SANITIZED,
                                     self.logical_id,
                                     '%s：%s（输入经 %s 净化）' % (title, expr_text,
                                                                marker.sanitizer),
                                     normalized_trace, [chain], origin)
        finding['sanitizers'] = [{'name': marker.sanitizer, 'line': marker.line}]
        self.sink_findings.append(finding)

    def _entry(self):
        info = self.caller_info
        if info is None:
            for candidate in self.a.functions.values():
                if candidate.logical_id == self.logical_id:
                    info = candidate
                    break
        if info is not None and info.is_handler:
            return self._entry_of(info)
        return {'type': 'UNKNOWN'}

    @staticmethod
    def _entry_of(info):
        kind = info.entry_kind or 'http'
        if kind == 'http':
            return {'type': 'HTTP_ROUTE',
                    'ref': '%s %s' % (info.route_method or 'GET', info.route_path or '/'),
                    'logicalId': info.logical_id}
        if kind == 'websocket':
            return {'type': 'WEBSOCKET', 'ref': 'WS %s' % (info.route_path or '/'),
                    'logicalId': info.logical_id}
        if kind == 'grpc':
            return {'type': 'GRPC', 'ref': '%s %s' % (info.route_method or 'GRPC',
                                                      info.route_path or info.name),
                    'logicalId': info.logical_id}
        if kind == 'graphql':
            return {'type': 'GRAPHQL', 'ref': info.route_path or info.name,
                    'logicalId': info.logical_id}
        if kind == 'celery':
            return {'type': 'CELERY_TASK', 'ref': info.name,
                    'logicalId': info.logical_id}
        return {'type': 'UNKNOWN'}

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
                           'methodName': self._frame_method_name(),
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


# ---- 摘要引擎（round1 不动点）-------------------------------------------------

class SummaryEngine(object):
    """round1：符号参数摘要 + worklist 不动点迭代（A4 跨多跳；D13 终止性保证）。

    - param_sinks[param] = [hit]，hit 携带真实调用链帧（从本函数到 sink）。
    - 不动点：某函数摘要变化后，下一轮只重算调用过它的函数（单调增长，必收敛；
      MAX_SUMMARY_ROUNDS 与链长帽双保险，超限显式留债）。
    - candidateSinkMethods（D11）仅用于同轮内优先探索，绝不据此产 finding。
    """

    def __init__(self, index, options, budget):
        self.index = index
        self.budget = budget
        self.callees = {}  # caller logical_id -> set(callee logical_id)
        self.callers = {}  # callee logical_id -> set(caller logical_id)（工作表入队用）

    def _targets_after_change(self, all_infos, changed):
        targets = []
        for info in all_infos:
            callees = self.callees.get(info.logical_id)
            if callees and callees & changed:
                targets.append(info)
        return targets

    def _order(self, infos):
        candidates = self.index.candidates
        if not candidates:
            return infos
        hit = [i for i in infos if i.name in candidates
               or i.qual_name() in candidates
               or (i.class_name and '%s.%s' % (i.class_name, i.name) in candidates)]
        rest = [i for i in infos if i not in hit]
        return hit + rest

    @staticmethod
    def _signature(info):
        hits = tuple(sorted(
            (param, h['ruleCode'], h['line'], _chain_key(h))
            for param, plist in info.param_sinks.items() for h in plist))
        return hits, frozenset(info.returns_params), info.returns_direct_source, \
            tuple(sorted(info.returns_sanitized_params.items()))

    def _merge(self, info, analyzer):
        for origin_param, hit in analyzer.propagated:
            bucket = info.param_sinks.setdefault(origin_param, [])
            key = (hit['ruleCode'], hit['line'], _chain_key(hit))
            if not any((h['ruleCode'], h['line'], _chain_key(h)) == key for h in bucket):
                bucket.append(hit)
        for origin_param, rule_code, line, expr in analyzer.symbolic_sink_hits:
            sink_frame = {'logicalId': info.logical_id, 'methodName': info.qual_name(),
                          'file': info.file, 'line': line, 'expr': expr}
            hit = {'ruleCode': rule_code, 'line': line, 'expr': expr,
                   'chain': [sink_frame], 'depth': 0, 'resolution': 'EXACT'}
            bucket = info.param_sinks.setdefault(origin_param, [])
            key = (hit['ruleCode'], hit['line'], _chain_key(hit))
            if not any((h['ruleCode'], h['line'], _chain_key(h)) == key for h in bucket):
                bucket.append(hit)
        for taint in analyzer.return_taints:
            if isinstance(taint, SanitizedTaint):
                # 形参经 sanitizer 后原样返回：记「净化后流出」，调用方拿 SanitizedTaint
                origin = taint.origin
                if isinstance(origin, Taint) and origin.source_kind == 'SYMBOLIC':
                    info.returns_sanitized_params.setdefault(origin.expr, taint.sanitizer)
                continue
            if taint.source_kind == 'SYMBOLIC':
                info.returns_params.add(taint.expr)
            else:
                info.returns_direct_source = True
        for callee in analyzer.resolved_callees:
            self.callees.setdefault(info.logical_id, set()).add(callee.logical_id)
            self.callers.setdefault(callee.logical_id, set()).add(info.logical_id)

    def _summarize(self, analysis, info):
        param_taints = {}
        line = _lineno(info.node)
        for i, param in enumerate(info.all_param_names()):
            if param in ('self', 'cls'):
                continue  # self/cls 是对象本身不是输入污点：播种会吞掉 self.m() 的过程间传播
            param_taints[param] = Taint('SYMBOLIC', 'param:%d' % i, line, param,
                                        [{'kind': 'source', 'line': line, 'expr': param}])
        analyzer = FunctionAnalyzer(analysis, info.logical_id, analysis.functions, {},
                                    call_stack=[], caller_info=info, symbolic=True,
                                    budget=self.budget)
        analyzer.analyze_function(info.node, param_taints)
        return analyzer

    def run(self):
        all_infos = []
        for analysis in self.index.by_rel.values():
            all_infos.extend(analysis.functions.values())
        by_id = {info.logical_id: info for info in all_infos}
        changed = None
        rounds = 0
        hit_cap = False
        while rounds < MAX_SUMMARY_ROUNDS:
            if changed is None:
                initial = list(all_infos)
            else:
                if not changed:
                    break
                initial = self._targets_after_change(all_infos, changed)
                if not initial:
                    break
            changed = self._drain(self._order(initial), by_id)
            rounds += 1
            if changed and rounds >= MAX_SUMMARY_ROUNDS:
                hit_cap = True
        if hit_cap:
            # D13：不动点未收敛即到轮数帽——显式留债，不静默截断
            for analysis in self.index.by_rel.values():
                analysis.debts.append('SUMMARY_FIXED_POINT_LIMIT')

    def _drain(self, initial, by_id):
        """一轮内的工作表：某函数的摘要变了，它的调用方当场入队、同一轮内继续重算。

        此前调用方一律排到下一轮：线性调用链（f1→f2→…→sink）一轮只推进一跳，
        16 轮帽下超过 16 跳的链必然触顶，留下一份其实是排序造成的 SUMMARY_FIXED_POINT_LIMIT。
        摘要只增不减（命中、流出形参、净化流出都只增），工作表必然收敛；
        MAX_SUMMARY_ROUNDS 仍是外层保险，此时触顶才真的是没收敛（环上持续增长）。
        """
        todo = collections.deque(initial)
        queued = set(id(info) for info in initial)
        changed = set()
        while todo:
            info = todo.popleft()
            queued.discard(id(info))
            analysis = self.index.by_rel[info.file]
            before = self._signature(info)
            analyzer = self._summarize(analysis, info)
            self._merge(info, analyzer)
            if self._signature(info) != before:
                changed.add(info.logical_id)
                for caller_id in self.callers.get(info.logical_id, ()):
                    caller = by_id.get(caller_id)
                    if caller is not None and id(caller) not in queued:
                        todo.append(caller)
                        queued.add(id(caller))
        return changed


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

def _prepare_file(rel, source, options, authorization):
    """解析 + pass0 索引（含 authorization 收集）→ (analysis, parse_errors)。"""
    analysis = FileAnalysis(rel, options)
    analysis.source_bytes = source.encode('utf-8')
    analysis.source_sha256 = hashlib.sha256(analysis.source_bytes).hexdigest()
    offset = 0
    for source_line in analysis.source_bytes.split(b'\n'):
        analysis.line_byte_offsets.append(offset)
        offset += len(source_line) + 1
    try:
        tree = ast.parse(source, filename=rel)
    except SyntaxError as err:
        analysis.debts.append('PARSE_ERROR:' + rel)
        return analysis, [{'file': rel, 'message': 'SyntaxError: %s (line %s)' % (err.msg, err.lineno)}]
    except Exception as err:  # noqa: BLE001 - 任意解析异常都要转 parseErrors
        analysis.debts.append('PARSE_ERROR:' + rel)
        return analysis, [{'file': rel, 'message': 'ParseError: %s' % err}]

    analysis.decorator_tokens = [token.start for token in tokenize.generate_tokens(io.StringIO(source).readline)
                                 if token.type == tokenize.OP and token.string == '@']
    if authorization is not None:
        authorization.collect(rel, source, tree, analysis)
    indexer = ModuleIndexer(analysis)
    indexer.run(tree)
    analysis._tree = tree
    analysis._module_body = tree.body
    return analysis, []


def analyze_files(entries, options=None, authorization=None):
    """分析一批文件（项目级过程间分析）。

    entries: [(rel, source, is_third_party)]。第三方文件只入索引与摘要（识别 sink、
    参与跨文件解析），不产 findings/routes/calls（D12 口径）。
    返回 (analyses, parse_errors)。
    """
    options = options or {}
    budget = StepBudget()
    index = ProjectIndex()
    index.candidates = {str(name).strip() for name in (options.get('candidateSinkMethods') or [])
                        if str(name).strip()}
    analyses = []
    parse_errors = []
    for entry in entries:
        rel, source = entry[0], entry[1]
        is_third_party = bool(entry[2]) if len(entry) > 2 else False
        analysis, errors = _prepare_file(rel, source, options,
                                         None if is_third_party else authorization)
        analysis.is_third_party = is_third_party
        analyses.append(analysis)
        parse_errors.extend(errors)
        index.add(analysis)
        analysis.project = index

    # round1：项目级摘要不动点（第三方文件同入摘要——其 sink 作为链终点参与识别）
    summary = SummaryEngine(index, options, budget)
    try:
        summary.run()
    except BudgetExceeded:
        for analysis in analyses:
            analysis.debts.append('ANALYSIS_WORK_LIMIT')

    # round2：真实污点正式分析（仅项目文件；第三方文件不产 finding）
    project_analyses = [a for a in analyses if not a.is_third_party]
    try:
        for analysis in project_analyses:
            _analyze_real_taint(analysis, budget)
    except BudgetExceeded:
        for analysis in project_analyses:
            analysis.debts.append('ANALYSIS_WORK_LIMIT:' + analysis.rel)

    # 第三方 sink 命中：链终点在第三方文件——不产 finding（D12 口径），显式留债
    by_rel = {a.rel: a for a in analyses}
    for analysis in project_analyses:
        kept = []
        for finding in analysis.findings:
            sink_analysis = by_rel.get(finding.get('file'))
            if sink_analysis is not None and sink_analysis.is_third_party:
                analysis.debts.append('THIRD_PARTY_SINK_SUPPRESSED:' + finding['file'])
                continue
            kept.append(finding)
        analysis.findings = kept

    # 全局去重：同 (rule,file,line) 跨文件保留 verdict 最强者（多个入口命中同一 sink 时
    # 不重复产出），并归还到 sink 所在文件的 analysis（pipeline 按 analysis 聚合）。
    _dedup_findings_global(project_analyses, by_rel)
    return analyses, parse_errors


def _dedup_findings_global(analyses, by_rel):
    """跨文件去重（同规则同文件同行保留更强 verdict：过程间 PROVEN 不被同点 CANDIDATE 遮蔽）。

    被去重方的 chains 并入保留方（不同入口到达同一 sink 的链都算真实证据，帽 8 条）。
    """
    rank = {'PROVEN': 3, 'CANDIDATE': 2, 'SANITIZED': 1, 'INCONCLUSIVE': 0}
    seen = {}
    producers = {}
    for analysis in analyses:
        for finding in analysis.findings:
            key = (finding['ruleCode'], finding['file'], finding['line'])
            existing = seen.get(key)
            if existing is None:
                if key not in seen:
                    producers[key] = analysis
                seen[key] = finding
                continue
            rank_new = rank.get(finding['verdict'], 0)
            rank_old = rank.get(existing['verdict'], 0)
            _merge_chains(existing, finding)
            if rank_new > rank_old:
                _merge_chains(finding, existing)
                seen[key] = finding
    for analysis in analyses:
        analysis.findings = []
    for key, finding in seen.items():
        owner = by_rel.get(finding.get('file')) or producers[key]
        owner.findings.append(finding)


def _merge_chains(target, donor, cap=8):
    """把 donor 的 chains 并入 target（按 entry+首帧逻辑 ID 去重，帽 cap 条）。"""
    if not donor.get('chains'):
        return
    existing_keys = set()
    for chain in target.get('chains') or []:
        entry = chain.get('entry') or {}
        first = (chain.get('nodes') or [{}])[0]
        existing_keys.add((entry.get('ref'), entry.get('logicalId'),
                           first.get('logicalId'), len(chain.get('nodes') or [])))
    for chain in donor.get('chains') or []:
        entry = chain.get('entry') or {}
        first = (chain.get('nodes') or [{}])[0]
        key = (entry.get('ref'), entry.get('logicalId'),
               first.get('logicalId'), len(chain.get('nodes') or []))
        if key in existing_keys or len(target.get('chains') or []) >= cap:
            continue
        existing_keys.add(key)
        target.setdefault('chains', []).append(chain)
        target['scoreBreakdown']['totalChains'] = len(target['chains'])
        target['scoreBreakdown']['completedChains'] = len(target['chains'])


def _analyze_real_taint(analysis, budget=None):
    """round2 + 模块级 + 模式规则（单文件内循环，摘要来自 SummaryEngine）。"""
    if analysis._tree is None:
        return  # 解析失败：无 AST，round2 跳过（parseErrors 已留痕）
    for info in analysis.functions.values():
        analyzer = FunctionAnalyzer(analysis, info.logical_id, analysis.functions,
                                    {}, call_stack=[info.logical_id], caller_info=info,
                                    budget=budget)
        # 调研 §10-2：FastAPI query/body/path 形参、路由模板变量、Request 载体播种；
        # B6：websocket 连接对象 / gRPC request / GraphQL resolver 参数 / Celery 消息播种
        analyzer.analyze_function(info.node, handler_param_taints(analysis, info))
        analysis.findings.extend(analyzer.sink_findings)
        analysis.calls.extend(analyzer.local_calls)

    # 模块级语句（file-scope sink 调用）
    module_analyzer = FunctionAnalyzer(analysis, 'python:%s#file-scope' % analysis.rel,
                                       analysis.functions, {}, budget=budget)
    module_analyzer.analyze_module_scope(analysis._module_body)
    analysis.findings.extend(module_analyzer.sink_findings)
    analysis.calls.extend(module_analyzer.local_calls)

    # 模式规则
    pattern = PatternDetector(analysis)
    analysis.findings.extend(pattern.run(analysis._tree))


def analyze_file(rel, source, options=None, authorization=None):
    """分析单个 .py 文件 → (analysis, parse_errors)。

    单文件入口保持旧签名；过程间能力由 analyze_files（项目级）提供，
    单文件时 ProjectIndex 退化为本文件索引（同文件跨函数照常解析）。
    """
    analyses, parse_errors = analyze_files([(rel, source, False)], options, authorization)
    return analyses[0], parse_errors
