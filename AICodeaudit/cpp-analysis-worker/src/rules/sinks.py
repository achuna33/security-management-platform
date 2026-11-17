# CPP_SAST 汇聚点 / 净化器 / 污点源目录。
# 语义：
#   SINKS 条目 {rule_code, func_names(全限定名集合，含 std:: 前缀), arg_positions}
#     arg_positions=[n,...]  只检查这些实参位（格式串/路径/SQL 等）
#     arg_positions=[]       检查任一实参（命令拼接类）
#   特殊 sink（受控长度/无界 %s/分配）在 engine.py 有规则专属判定，目录只负责名字路由。
from __future__ import annotations

# ---- 污点源 -----------------------------------------------------------------

# getenv 常量实参命中 → WEB_REQUEST（CGI 模型：Web 服务器注入的请求环境变量）
CGI_ENV_VARS = {
    'QUERY_STRING': ('WEB_REQUEST', 'HTTP_PARAMETER'),
    'REQUEST_METHOD': ('WEB_REQUEST', 'SERVER_META'),
    'REQUEST_URI': ('WEB_REQUEST', 'SERVER_META'),
    'PATH_INFO': ('WEB_REQUEST', 'PATH_VARIABLE'),
    'PATH_TRANSLATED': ('WEB_REQUEST', 'PATH_VARIABLE'),
    'CONTENT_LENGTH': ('WEB_REQUEST', 'SERVER_META'),
    'CONTENT_TYPE': ('WEB_REQUEST', 'HTTP_HEADER'),
    'REMOTE_ADDR': ('WEB_REQUEST', 'SERVER_META'),
    'REMOTE_HOST': ('WEB_REQUEST', 'SERVER_META'),
}
# HTTP_USER_AGENT/HTTP_COOKIE/HTTP_* 前缀 → 请求头（engine 按前缀判定）

# 返回值即污点的读取函数（stdin 家族 → CLI 档；裸 fd/socket → UNKNOWN 档）
STDIN_READ_FUNCS = {'fgets', 'getline', 'getchar', 'getc', 'fgetc', 'gets', 'scanf',
                    'fscanf', 'sscanf', 'vscanf', 'read'}
IO_READ_FUNCS = {'recv', 'recvfrom', 'recvmsg', 'fread', 'pread', 'readv'}

# 出参写入污点的实参位（写入缓冲区本身成为污点数据）
OUT_PARAM_SOURCES = {
    'fgets': (0,), 'getline': (0,), 'gets': (0,),
    'read': (1,), 'recv': (1,), 'recvfrom': (1,), 'fread': (0,), 'pread': (1,),
}

# 格式化写入函数：arg[pos] 为输出缓冲区，实参（fmt/变参）污点写入其中
# （sprintf(sql, "...%s", uid) 的 sql 成为污点 → 下游 mysql_query 出证）
FMT_OUT_WRITERS = {
    'sprintf': 0, 'snprintf': 0, 'vsprintf': 0, 'vsnprintf': 0, 'swprintf': 1,
}

# rand 家族：返回值带 rand 标记（流入安全令牌上下文才报 insecure-random）
RANDOM_FUNCS = {'rand', 'random', 'rand_r', 'random_r'}

# ---- 净化器 -----------------------------------------------------------------

# 返回值视为干净（数值化 / 路径规范化 / 绑定参数）
SANITIZER_FUNCS = {
    'strtol', 'strtoul', 'strtoll', 'strtoull', 'atoi', 'atol', 'atoll', 'atof',
    'abs', 'realpath', 'basename',
}

# ---- 汇聚点 -----------------------------------------------------------------

SINKS = [
    # 命令注入：任一实参污点
    {'rule_code': 'cpp-command-injection', 'arg_positions': [],
     'func_names': {
         'system', 'popen', '_popen', '_wsystem', 'execl', 'execlp', 'execle',
         'execlpe', 'execv', 'execvp', 'execvpe', 'posix_spawn', 'posix_spawnp',
         'std::system',
     }},
    # 格式化字符串：格式实参位
    {'rule_code': 'cpp-format-string',
     'arg_positions': [0],
     'func_names': {'printf', 'vprintf', 'syslog', 'err', 'errx', 'warn', 'warnx'},
     'fmt_positions': {'fprintf': 1, 'dprintf': 1, 'vfprintf': 1, 'vdprintf': 1,
                       'sprintf': 1, 'snprintf': 2, 'vsprintf': 1, 'vsnprintf': 2,
                       'swprintf': 2},
     },
    # 缓冲区溢出：src 实参位（strcpy/strcat）；sprintf 复用 fmt=1；strncpy/strncat 看受控长度
    {'rule_code': 'cpp-buffer-overflow', 'arg_positions': [],
     'func_names': {
         'strcpy', 'strcat', 'stpcpy', 'wcscpy', 'wcscat',
         'strncpy', 'strncat', 'wcsncpy', 'wcsncat',
         'sprintf', 'swprintf', 'vsprintf',
     }},
    # 内存拷贝：size 实参位（engine 另查 dest=0 污点）
    {'rule_code': 'cpp-memory-copy-tainted-size',
     'arg_positions': [2],
     'func_names': {'memcpy', 'memmove', 'mempcpy', 'bcopy'}},
    # scanf 族：fmt 实参位（engine 解析 %s/%[ 宽度）
    {'rule_code': 'cpp-scanf-unbounded',
     'arg_positions': [0],
     'func_names': {'scanf', 'vscanf'},
     'fmt_positions': {'fscanf': 1, 'sscanf': 1, 'vfscanf': 1, 'vsscanf': 1}},
    # 路径穿越：路径实参位
    {'rule_code': 'cpp-path-traversal',
     'arg_positions': [0],
     'func_names': {
         'fopen', 'fopen64', 'freopen', 'open', 'open64', 'creat',
         'unlink', 'unlinkat', 'remove', 'rename', 'renameat',
         'chmod', 'fchmodat', 'mkdir', 'rmdir', 'stat', 'lstat', 'truncate',
     }},
    # SQL 注入：SQL 文本实参位
    {'rule_code': 'cpp-sql-injection',
     'arg_positions': [1],
     'func_names': {
         'mysql_query', 'mysql_real_query', 'sqlite3_exec',
         'sqlite3_prepare', 'sqlite3_prepare_v2', 'sqlite3_prepare16',
         'PQexec', 'PQexecParams', 'PQprepare',
     },
     'fmt_positions': {'OCIStmtExecute': 2}},
    # 分配长度受控：size 实参位
    {'rule_code': 'cpp-integer-truncation-alloc',
     'arg_positions': [0],
     'func_names': {'malloc', 'alloca'},
     'fmt_positions': {'calloc': 1, 'realloc': 1}},
]

# 规则名 → 格式串实参位映射（供 engine 查 fmt_positions 合并；缺省用 arg_positions[0]）
FORMAT_STRING_FUNCS = {'printf', 'fprintf', 'dprintf', 'sprintf', 'snprintf', 'vprintf',
                       'vfprintf', 'vdprintf', 'vsprintf', 'vsnprintf', 'syslog',
                       'err', 'errx', 'warn', 'warnx'}

# 受长度保护的拷贝（bound 为常量时视为安全；bound 污点走 cpp-buffer-overflow）
BOUNDED_COPY_FUNCS = {'strncpy', 'strncat', 'wcsncpy', 'wcsncat', 'snprintf', 'vsnprintf'}

# 弱加密（OpenSSL 风格 + 裸名；PatternDetector 无污点判定）
WEAK_CRYPTO_FUNCS = {
    'MD5', 'MD5_Init', 'MD5_Update', 'MD5_Final',
    'MD4', 'MD4_Init', 'MD4_Update', 'MD4_Final',
    'SHA1', 'SHA1_Init', 'SHA1_Update', 'SHA1_Final',
    'DES_set_key', 'DES_set_key_unchecked', 'DES_ecb_encrypt',
    'EVP_des_ecb', 'EVP_des_cbc', 'EVP_des_ede3_ecb',
}
WEAK_CRYPTO_DIGEST_LITERALS = {'md5', 'md4', 'sha1', 'sha', 'sm3', 'des', '3des'}

# 不安全临时文件（API 已废除，无条件 PROVEN）
INSECURE_TEMP_FUNCS = {'mktemp', 'tmpnam', 'tmpnam_r', 'tempnam', '_mktemp'}

# 禁用危险 API：gets 无条件报（污点链命中时由 cpp-buffer-overflow 承接 PROVEN）
BANNED_APIS = {'gets'}

# 释放内存（UAF 追踪）
FREE_FUNCS = {'free', 'cfree', 'g_free', 'SDL_free'}
# delete / delete[] 在 C++ 文法中是 delete_expression 节点，engine 直接识别

# 硬编码密钥：变量/宏名模式
SECRET_NAME_PATTERNS = (
    'secret', 'password', 'passwd', 'pwd', 'token', 'api_key', 'apikey',
    'access_key', 'private_key', 'auth_key', 'credentials', 'appkey', 'app_secret',
)
SECRET_PLACEHOLDER_MARKERS = (
    'change', 'changeme', 'xxx', 'example', 'placeholder', 'your', '${',
    'todo', 'fixme', 'to-be', 'dummy', 'sample', 'insert', 'redacted', '<',
    '...', 'none', 'null', 'dev', 'gettext', 'tr(',
)

# 不安全随机：目标变量名模式（rand 结果流入这些名字才算安全场景）
RANDOM_SINK_NAME_PATTERNS = (
    'token', 'secret', 'password', 'passwd', 'pwd', 'key', 'nonce',
    'session', 'salt', 'otp', 'captcha', 'rand_seed', 'seed',
)
