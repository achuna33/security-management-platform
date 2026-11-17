# CPP_SAST 规则元数据：ruleCode → (type, severity, title, fix)。
# 与主控 CppSastRuleConfigMigration 的种子表一一对应（ruleName=ruleCode 入 sast_rules）。
from __future__ import annotations

RULES = {
    'cpp-command-injection': {
        'type': 'COMMAND_INJECTION', 'severity': 'critical',
        'title': '命令注入',
        'fix': '使用 execv 族传参数列表避免 shell 拼接；外部输入先做白名单校验或转义，禁止直接拼入 system/popen/execl 的命令字符串。',
    },
    'cpp-format-string': {
        'type': 'FORMAT_STRING', 'severity': 'high',
        'title': '格式化字符串漏洞',
        'fix': 'printf 族格式串必须使用字符串字面量（printf("%s", user)），禁止把外部输入直接作为格式参数（printf(user)）。',
    },
    'cpp-buffer-overflow': {
        'type': 'BUFFER_OVERFLOW', 'severity': 'critical',
        'title': '缓冲区溢出（无界拷贝）',
        'fix': '改用带长度限制的安全函数：strcpy→strncpy/snprintf、strcat→strncat、sprintf→snprintf，且长度取 sizeof(dest) 而非攻击者可控值。',
    },
    'cpp-memory-copy-tainted-size': {
        'type': 'BUFFER_OVERFLOW', 'severity': 'high',
        'title': '内存拷贝长度/目标受控',
        'fix': 'memcpy/memmove 的长度必须来自服务端常量或经上限校验（len = min(len, sizeof(dest))），禁止直接使用外部输入的长度字段。',
    },
    'cpp-scanf-unbounded': {
        'type': 'BUFFER_OVERFLOW', 'severity': 'high',
        'title': 'scanf 族无宽度限制',
        'fix': 'scanf 格式串使用宽度限制（%31s 而非 %s），或改用 fgets + 手工解析；%[ 同样需要宽度。',
    },
    'cpp-path-traversal': {
        'type': 'PATH_TRAVERSAL', 'severity': 'high',
        'title': '路径穿越',
        'fix': '对外部输入的路径先 realpath 校验前缀（必须在允许目录内），或只取 basename；禁止直接拼接 ../ 可控路径打开/删除文件。',
    },
    'cpp-sql-injection': {
        'type': 'SQL_INJECTION', 'severity': 'high',
        'title': 'SQL 注入',
        'fix': '使用预编译与参数绑定：mysql_stmt_prepare/mysql_stmt_bind_param、sqlite3_prepare_v2 + sqlite3_bind_*，禁止 sprintf 拼接 SQL。',
    },
    'cpp-use-after-free': {
        'type': 'USE_AFTER_FREE', 'severity': 'high',
        'title': '释放后使用（UAF）',
        'fix': 'free/delete 后立即置空（p = NULL），避免悬挂指针再次解引用；生命周期结束前不要重复使用已释放内存。',
    },
    'cpp-integer-truncation-alloc': {
        'type': 'INTEGER_OVERFLOW', 'severity': 'medium',
        'title': '分配长度受控（整数截断）',
        'fix': '对外部长度先做范围校验（上限 + 类型宽度匹配 size_t），分配后再校验实际可用大小，防止整数溢出导致小分配大拷贝。',
    },
    'cpp-insecure-temp-file': {
        'type': 'INSECURE_TEMP_FILE', 'severity': 'medium',
        'title': '不安全临时文件',
        'fix': 'mktemp/tmpnam 存在竞态可被抢占；改用 mkstemp（O_EXCL 原子创建）并设置 0600 权限，用完及时 unlink。',
    },
    'cpp-insecure-random': {
        'type': 'INSECURE_RANDOM', 'severity': 'medium',
        'title': '不安全随机数（安全场景）',
        'fix': '安全令牌/密钥/会话标识不得使用 rand()/random()；改用 CSPRNG：getrandom(2)、/dev/urandom 或 RAND_bytes。',
    },
    'cpp-weak-crypto': {
        'type': 'WEAK_CRYPTO', 'severity': 'medium',
        'title': '弱加密算法（MD5/SHA1/DES）',
        'fix': '安全场景禁用 MD5/SHA1/DES/3DES；改用 SHA-256 及以上哈希与 AES-GCM/ChaCha20，口令存储用 bcrypt/scrypt/argon2。',
    },
    'cpp-hardcoded-secret': {
        'type': 'HARDCODED_CREDENTIAL', 'severity': 'medium',
        'title': '硬编码密钥/口令',
        'fix': '密钥移至环境变量或密管系统；仓库中仅保留占位符，轮换已泄露凭据。',
    },
    'cpp-dangerous-api': {
        'type': 'SECURITY_ISSUE', 'severity': 'high',
        'title': '禁用危险 API（gets）',
        'fix': 'gets 无长度上限必然可溢出，C11 已删除该函数；改用 fgets(buf, sizeof(buf), stdin)。',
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
