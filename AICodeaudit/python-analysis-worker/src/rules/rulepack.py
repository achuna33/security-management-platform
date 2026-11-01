# PYTHON_SAST 规则元数据：ruleCode → (type, severity, title, fix)。
# 与主控 PythonSastRuleConfigMigration 的种子表一一对应（ruleName=ruleCode 入 sast_rules）。
from __future__ import annotations

RULES = {
    'python-sql-injection-raw-execute': {
        'type': 'SQL_INJECTION', 'severity': 'high',
        'title': 'SQL 注入（原生 execute 拼接）',
        'fix': '使用参数化查询：cursor.execute(sql, (param,))，禁止对 SQL 文本做 %/format/f-string 拼接。',
    },
    'python-sql-injection-sqlalchemy-text': {
        'type': 'SQL_INJECTION', 'severity': 'high',
        'title': 'SQL 注入（SQLAlchemy text 拼接）',
        'fix': 'SQLAlchemy 使用绑定参数 text("... :name") 并以 dict 传参，避免把外部输入拼进 text()。',
    },
    'python-command-injection': {
        'type': 'COMMAND_INJECTION', 'severity': 'critical',
        'title': '命令注入',
        'fix': '避免 shell=True；使用参数列表形式 subprocess.run([cmd, arg])，外部输入先经 shlex.quote 或白名单校验。',
    },
    'python-code-execution': {
        'type': 'CODE_EXECUTION', 'severity': 'critical',
        'title': '动态代码执行（eval/exec）',
        'fix': '禁止对外部输入执行 eval/exec/compile；改用 json.loads、ast.literal_eval 或显式映射表。',
    },
    'python-path-traversal': {
        'type': 'PATH_TRAVERSAL', 'severity': 'high',
        'title': '路径穿越',
        'fix': '对用户输入先 os.path.basename 或 werkzeug secure_filename 白名单化，再拼路径并校验 realpath 前缀。',
    },
    'python-pickle-deserialization': {
        'type': 'INSECURE_DESERIALIZATION', 'severity': 'critical',
        'title': '不安全反序列化（pickle）',
        'fix': 'pickle/shelve 反序列化不可信数据可致 RCE；改用 JSON 等结构化格式或带签名的信封。',
    },
    'python-yaml-deserialization': {
        'type': 'INSECURE_DESERIALIZATION', 'severity': 'high',
        'title': '不安全反序列化（yaml.load）',
        'fix': '使用 yaml.load(data, Loader=yaml.SafeLoader) 或 yaml.safe_load，禁止 FullLoader/默认 Loader。',
    },
    'python-ssrf': {
        'type': 'SSRF', 'severity': 'high',
        'title': '服务端请求伪造（SSRF）',
        'fix': '对外部输入的 URL 做协议/主机白名单校验，禁内网地址段，必要时走代理并限制重定向。',
    },
    'python-xss-template': {
        'type': 'XSS', 'severity': 'high',
        'title': '反射/存储型 XSS（模板 raw 输出）',
        'fix': '保持模板自动转义；移除 |safe、Markup、mark_safe，或在输出前用 html.escape 显式净化。',
    },
    'python-xxe': {
        'type': 'XXE', 'severity': 'high',
        'title': 'XXE（XML 外部实体注入）',
        'fix': '解析不可信 XML 时禁用外部实体与 DTD：defusedxml，或 lxml/ElementTree 配置 resolve_entities=False。',
    },
    'python-open-redirect': {
        'type': 'OPEN_REDIRECT', 'severity': 'medium',
        'title': '开放重定向',
        'fix': '重定向前校验目标属于允许域白名单，禁止直接透传用户输入的绝对 URL。',
    },
    'python-hardcoded-secret': {
        'type': 'HARDCODED_CREDENTIAL', 'severity': 'medium',
        'title': '硬编码密钥/口令',
        'fix': '密钥移至环境变量或密管系统；仓库中仅保留占位符，轮换已泄露凭据。',
    },
    'python-weak-crypto': {
        'type': 'WEAK_CRYPTO', 'severity': 'medium',
        'title': '弱哈希算法（MD5/SHA1）',
        'fix': '口令存储使用 bcrypt/scrypt/argon2 或 hashlib.sha256+盐；MD5/SHA1 不得用于安全场景。',
    },
    'python-debug-enabled': {
        'type': 'DEBUG_ENABLED', 'severity': 'medium',
        'title': '调试模式开启',
        'fix': '生产环境关闭 Flask debug 与 Django DEBUG=True，避免 Werkzeug 调试器 RCE 与堆栈泄露。',
    },
}

RULE_CODES = list(RULES.keys())


def rule_meta(rule_code):
    meta = RULES.get(rule_code)
    if meta:
        return meta['type'], meta['severity'], meta['title'], meta['fix']
    return 'SECURITY_ISSUE', 'medium', rule_code, '按规则建议修复。'


def filter_findings(findings, options):
    """rulePack.enabledRules / ruleCodes 过滤（主控规则启停下发口径）。"""
    if not findings:
        return findings
    enabled = None
    pack = (options or {}).get('rulePack') or {}
    if isinstance(pack, dict) and pack.get('enabledRules'):
        enabled = set(pack['enabledRules'])
    raw_codes = (options or {}).get('ruleCodes')
    if enabled is None and raw_codes:
        enabled = set(raw_codes)
    if enabled is None:
        return findings
    return [f for f in findings if f.get('ruleCode') in enabled]
