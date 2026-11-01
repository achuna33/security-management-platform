# PYTHON_SAST sink/source/sanitizer 目录。
# 形态对齐 go-analysis-worker 的 catalog（危险参数位 + 关键字危险位），
# 匹配基于 import 解析后的全限定名（"os.system" / "system"）。
#
# 约定：
# - func_names 命中即候选 sink；arg_positions 为空表示任一实参污点均命中；
# - kwargs_danger 描述关键字字面量风险（如 subprocess shell=True）；
# - constant_ok=True 时即使无污点也产出 CANDIDATE（eval 常量/shell=True 本身高危）；
# - method_attr 仅用于 SQL execute 系列（receiver 不可静态解析的 cursor/conn 场景，
#   误报可控）；命令注入/SSRF 不做方法名匹配，避免任意 obj.run()/obj.get() 误报。

SINKS = [
    # ---- SQL 注入：DB-API 原生 execute 拼接 ----
    {
        'rule_code': 'python-sql-injection-raw-execute',
        'func_names': {
            'cursor.execute', 'conn.execute', 'connection.execute', 'session.execute',
            'db.execute', 'database.execute', 'conn.query', 'cursor.executemany',
        },
        'method_attr': {'execute', 'executemany', 'query'},
        'arg_positions': [0],
        'kwargs_danger': {},
        'constant_ok': False,
    },
    # ---- SQL 注入：SQLAlchemy text() / engine.execute ----
    {
        'rule_code': 'python-sql-injection-sqlalchemy-text',
        'func_names': {'sqlalchemy.text', 'text'},
        'method_attr': set(),
        'arg_positions': [0],
        'kwargs_danger': {},
        'constant_ok': False,
    },
    # ---- 命令注入 ----
    {
        'rule_code': 'python-command-injection',
        'func_names': {
            'os.system', 'os.popen', 'system', 'popen',
            'subprocess.run', 'subprocess.call', 'subprocess.check_call',
            'subprocess.check_output', 'subprocess.Popen',
            'os.execv', 'os.execve', 'os.spawnv', 'commands.getoutput', 'commands.getstatusoutput',
        },
        'method_attr': set(),
        'arg_positions': [],  # 任一实参污点均命中（含 list 元素逐项判定）
        'kwargs_danger': {'shell': True},
        'constant_ok': True,
    },
    # ---- 代码执行 ----
    {
        'rule_code': 'python-code-execution',
        'func_names': {'eval', 'exec', 'compile', '__import__', 'builtins.eval', 'builtins.exec'},
        'method_attr': set(),
        'arg_positions': [0],
        'kwargs_danger': {},
        'constant_ok': True,
    },
    # ---- 路径穿越：污点路径入文件系统 API ----
    {
        'rule_code': 'python-path-traversal',
        'func_names': {
            'open', 'os.remove', 'os.unlink', 'os.rmdir', 'os.removedirs', 'os.mkdir',
            'os.listdir', 'os.chmod', 'os.chown', 'os.rename', 'os.stat',
            'shutil.rmtree', 'shutil.copy', 'shutil.copyfile', 'shutil.move', 'send_file',
            'send_from_directory',
        },
        'method_attr': set(),
        'arg_positions': [0],
        'kwargs_danger': {},
        'constant_ok': False,
    },
    # ---- pickle 反序列化 ----
    {
        'rule_code': 'python-pickle-deserialization',
        'func_names': {
            'pickle.loads', 'pickle.load', 'cPickle.loads', 'cPickle.load',
            'dill.loads', 'shelve.open',
        },
        'method_attr': set(),
        'arg_positions': [0],
        'kwargs_danger': {},
        'constant_ok': True,
    },
    # ---- yaml 反序列化（yaml.load 非 SafeLoader，SafeLoader 白名单见 engine）----
    {
        'rule_code': 'python-yaml-deserialization',
        'func_names': {'yaml.load', 'yaml.unsafe_load', 'yaml.full_load'},
        'method_attr': set(),
        'arg_positions': [0],
        'kwargs_danger': {},
        'constant_ok': True,
    },
    # ---- SSRF ----
    {
        'rule_code': 'python-ssrf',
        'func_names': {
            'requests.get', 'requests.post', 'requests.put', 'requests.delete',
            'requests.head', 'requests.patch', 'requests.request',
            'urllib.request.urlopen', 'urlopen', 'urllib2.urlopen',
            'httpx.get', 'httpx.post', 'httpx.request',
        },
        'method_attr': set(),
        'arg_positions': [0],
        'kwargs_danger': {},
        'constant_ok': False,
    },
    # ---- XSS：模板 raw 输出 ----
    {
        'rule_code': 'python-xss-template',
        'func_names': {
            'flask.Markup', 'markupsafe.Markup', 'Markup',
            'render_template_string', 'flask.render_template_string',
            'django.utils.safestring.mark_safe', 'mark_safe',
        },
        'method_attr': set(),
        'arg_positions': [0],
        'kwargs_danger': {},
        'constant_ok': False,
    },
    # ---- XXE ----
    {
        'rule_code': 'python-xxe',
        'func_names': {
            'xml.etree.ElementTree.fromstring', 'xml.etree.ElementTree.XML',
            'xml.etree.ElementTree.parse', 'xml.dom.minidom.parseString',
            'xml.dom.minidom.parse', 'lxml.etree.fromstring', 'lxml.etree.XML',
            'xml.sax.parse', 'xml.sax.parseString',
        },
        'method_attr': set(),
        'arg_positions': [0],
        'kwargs_danger': {},
        'constant_ok': False,
    },
    # ---- 开放重定向 ----
    {
        'rule_code': 'python-open-redirect',
        'func_names': {
            'flask.redirect', 'redirect', 'werkzeug.utils.redirect',
            'django.shortcuts.redirect', 'shortcuts.redirect',
        },
        'method_attr': set(),
        'arg_positions': [0],
        'kwargs_danger': {},
        'constant_ok': False,
    },
    # ---- 弱加密（模式规则：调用即报，无污点要求；usedforsecurity=False 免报）----
    {
        'rule_code': 'python-weak-crypto',
        'func_names': {'hashlib.md5', 'hashlib.sha1', 'md5', 'sha1', 'hashlib.new'},
        'method_attr': set(),
        'arg_positions': None,  # None=模式规则（constant 语义），由 engine 特判 new('md5')
        'kwargs_danger': {},
        'constant_ok': True,
    },
]

# sanitizer 目录：入参污点在返回值中被净化（强转/转义/白名单化）。
SANITIZER_FUNCS = {
    'int', 'float', 'bool', 'len', 'abs', 'round',
    'html.escape', 'escape',
    'markupsafe.escape',
    'markupsafe.Markup.escape',
    'flask.Markup.escape',
    'bleach.clean',
    'shlex.quote',
    'os.path.basename', 'basename',
    'werkzeug.utils.secure_filename', 'secure_filename',
    'uuid.UUID',
    're.escape',
}

# 方法形态 sanitizer（tainted.format(...) 之类不净化，但 tainted.get(...) 保持污点——见 engine）。
SANITIZER_METHODS = {
    ('markupsafe.Markup', 'escape'),
}

# 污点源目录：flask / django / fastapi(starlette) 请求面 + CLI。
# 匹配基于属性链前缀（request.args、request.GET 等）；
# entry_kind 用于 routes 入口识别，source_kind/source_category 进 finding 首步 attributes。
TAINT_SOURCE_PREFIXES = [
    # flask（request 为模块单例，from flask import request 或 flask.request）
    ('request.args', 'HTTP_PARAMETER', 'flask.request.args'),
    ('request.form', 'HTTP_BODY', 'flask.request.form'),
    ('request.values', 'HTTP_PARAMETER', 'flask.request.values'),
    ('request.json', 'HTTP_BODY', 'flask.request.json'),
    ('request.data', 'HTTP_BODY', 'flask.request.data'),
    ('request.get_data', 'HTTP_BODY', 'flask.request.get_data'),
    ('request.files', 'FILE_UPLOAD', 'flask.request.files'),
    ('request.cookies', 'COOKIE', 'flask.request.cookies'),
    ('request.headers', 'HTTP_HEADER', 'flask.request.headers'),
    ('request.get_json', 'HTTP_BODY', 'flask.request.get_json'),
    # django view 参数
    ('request.GET', 'HTTP_PARAMETER', 'django.request.GET'),
    ('request.POST', 'HTTP_BODY', 'django.request.POST'),
    ('request.body', 'HTTP_BODY', 'django.request.body'),
    ('request.COOKIES', 'COOKIE', 'django.request.COOKIES'),
    ('request.META', 'HTTP_HEADER', 'django.request.META'),
    # fastapi / starlette
    ('request.query_params', 'HTTP_PARAMETER', 'fastapi.request.query_params'),
    ('request.path_params', 'HTTP_PARAMETER', 'fastapi.request.path_params'),
    ('request.query', 'HTTP_PARAMETER', 'starlette.request.query'),
    # CLI
    ('sys.argv', 'CLI_ARG', 'sys.argv'),
]
