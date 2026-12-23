<?php

declare(strict_types=1);

namespace AICodeaudit\PhpAnalysisWorker\Taint;

/**
 * PHP 污点规则表（Source / Sink / Sanitizer）。
 *
 * 口径与 docs/php-commercial-grade-sast-execution-guide.md §6.5 对齐：
 * - Sanitizer 只信任三类强约束（参数绑定、整数化、严格白名单）；
 *   转义类（addslashes/mysqli_real_escape_string）任何上下文不算有效过滤；
 *   htmlspecialchars 仅对 XSS 有效；basename 仅对文件上下文有效。
 * - assert（php7+ 不执行字符串）、create_function（php8 移除）降级为条件命中。
 */
final class TaintRules
{
    /**
     * 超全局 Source：$_GET/$_POST/... 任意下标取值即污点（数组粗粒度）。统一小写比较。
     * TODO-205/P1：$argv（register_argc_argv CLI 参数）——裸变量引用即污点（CLI 输入面）。
     * M-defect2：$_ENV（环境变量，taxonomy 归 SERVER_META 档，非 WEB 请求面）；
     * $GLOBALS（暴露全部超全局——裸读粗粒度污点；`$GLOBALS['key']` 精确键读与写入
     * 由 TaintEngine 的引擎级全局污点存储接管，见 walkStmt/assignTo/evalExpr）。
     */
    public const SUPER_GLOBALS = ['_get', '_post', '_request', '_cookie', '_files', '_server', '_env', 'argv', 'globals'];

    /**
     * 方法调用 Source：接收者变量名（小写，含 $this->request 属性链）=> 允许的方法名（小写）。
     * Laravel：$request->input/get/query/post/all/only/except；
     * ThinkPHP：request()/param()/get()/post()；
     * CI3：$this->input->post/get/get_post/cookie/server/user_agent（M-P2）；
     * CI4：$this->request->getPost/getPostGet（M-P2）。
     */
    public const REQUEST_VAR_METHODS = [
        'request' => ['input', 'get', 'query', 'post', 'all', 'only', 'except', 'param',
            'getpost', 'getpostget',
            // TODO-205/P2：Laravel Request::json($key) 直接调用形态（此前只有 ->json bag 后缀形态）
            'json'],
        // TODO-205/P2：常见短名 $req（调研 §3.3-2「$req->input() 变量名不匹配即漏」——
        // 检出可经参数播种兜住但档位落 UNKNOWN 20，源识别命中后升 WEB_REQUEST 50）
        'req' => ['input', 'get', 'query', 'post', 'all', 'only', 'except', 'param',
            'getpost', 'getpostget', 'json'],
        'input' => ['post', 'get', 'get_post', 'cookie', 'server', 'user_agent'],
    ];

    /**
     * Symfony request bag Source（§6.5 一期 Source 表）：$request->query->get() 等属性包读取。
     * 后缀匹配接收者文本（$request->query / $this->request->attributes …），方法取输入读取族。
     */
    public const REQUEST_BAG_SUFFIXES = [
        '->query', '->attributes', '->request', '->cookies', '->server', '->headers', '->json',
    ];
    public const REQUEST_BAG_METHODS = ['get', 'all', 'getstring', 'getint', 'getboolean'];

    /**
     * 全局函数 Source（小写函数名；ThinkPHP input()/param()，Laravel 助手 request()；
     * TODO-138：getallheaders()/apache_request_headers() 返回全部 HTTP 请求头，Header 是一等 Web 输入源）。
     */
    public const SOURCE_FUNCTIONS = ['request', 'input', 'param', 'getallheaders', 'apache_request_headers',
        // TODO-205/P1：filter_input(INPUT_*, key) 任何 INPUT_* 都读外部输入——无条件源
        'filter_input'];

    /**
     * TODO-205/P1 CLI 条件源：函数名 => 须有实参为 STDIN 常量（fgets($fh) 普通文件读非源）。
     * 与 SOURCE_FUNCTIONS 的区别：非无条件——实参无 STDIN 时按普通调用处理。
     */
    public const STDIN_SOURCE_CALLS = ['fgets', 'stream_get_contents', 'fread', 'stream_get_line'];

    /**
     * 高阶函数表（T-02）：fn => [回调实参下标, 数据实参下标]。
     * 回调为闭包字面量时数据实参污点内联绑定到回调首形参；回调为 'func' 字符串
     * 字面量时按 Phase B 登记绑定调用点；回调不可解析维持现状（盲区登记，不产出）。
     */
    public const HOF_CALLBACKS = [
        'array_map' => [0, 1],
        'array_filter' => [0, 0],
        'array_walk' => [0, 0],
        'usort' => [0, 0],
        'uasort' => [0, 0],
        'array_reduce' => [1, 0],
    ];

    /**
     * 已知标量变换（小写函数名）：返回值为 int/bool/定长哈希等非攻击者可控载荷，
     * 透传污点在此截断（评测集 syn-safe-general 暴露的 strlen 透传误报）。
     * 与 Sanitizer 表互补：Sanitizer 按「档位清除」记录证据，本表直接判净。
     */
    public const SAFE_TRANSFORMS = [
        'strlen', 'count', 'sizeof', 'md5', 'sha1', 'crc32', 'abs', 'time',
        'ip2long', 'preg_match', 'preg_match_all', 'strtotime', 'is_numeric', 'ctype_digit',
    ];

    /**
     * Sink 表：调用目标（小写，"class::method" 或函数名）=> 规则。
     * argFilter 缺省表示任一参数污点即命中；sqlNumericClean 由 Sanitizer 上下文处理。
     * sqlFirstArg/sqlSecondArg（M1 参数绑定语义）：只检查 SQL 文本实参位，其余实参
     * 为绑定参数/驱动选项——绑定数组带源时产出 SANITIZED 证据行（bind-param-position）
     * 而非 PROVEN（buildadmin 实测 4 条 SQL 误报的根因修复）。
     */
    private const SINKS = [
        // SQL 注入（P0）。SQL 文本位：mysqli_query 过程式形态在 args[1]（链接在 args[0]），其余均在 args[0]
        'mysqli_query' => ['rule' => 'php-sql-injection-raw-query', 'type' => 'SQL_INJECTION', 'severity' => 'high',
            'argFilter' => 'sqlSecondArg'],
        'mysqli::query' => ['rule' => 'php-sql-injection-raw-query', 'type' => 'SQL_INJECTION', 'severity' => 'high',
            'argFilter' => 'sqlFirstArg'],
        'mysqli::real_query' => ['rule' => 'php-sql-injection-raw-query', 'type' => 'SQL_INJECTION', 'severity' => 'high',
            'argFilter' => 'sqlFirstArg'],
        'pdo::query' => ['rule' => 'php-sql-injection-raw-query', 'type' => 'SQL_INJECTION', 'severity' => 'high',
            'argFilter' => 'sqlFirstArg'],
        'pdo::exec' => ['rule' => 'php-sql-injection-raw-query', 'type' => 'SQL_INJECTION', 'severity' => 'high',
            'argFilter' => 'sqlFirstArg'],
        'db::select' => ['rule' => 'php-sql-injection-raw-query', 'type' => 'SQL_INJECTION', 'severity' => 'high',
            'argFilter' => 'sqlFirstArg'],
        'db::statement' => ['rule' => 'php-sql-injection-raw-query', 'type' => 'SQL_INJECTION', 'severity' => 'high',
            'argFilter' => 'sqlFirstArg'],
        'db::unprepared' => ['rule' => 'php-sql-injection-raw-query', 'type' => 'SQL_INJECTION', 'severity' => 'high',
            'argFilter' => 'sqlFirstArg'],
        'db::raw' => ['rule' => 'php-sql-injection-raw-query', 'type' => 'SQL_INJECTION', 'severity' => 'high',
            'argFilter' => 'sqlFirstArg'],
        '->whereraw' => ['rule' => 'php-sql-injection-raw-query', 'type' => 'SQL_INJECTION', 'severity' => 'high',
            'argFilter' => 'sqlFirstArg'],
        '->orwhereraw' => ['rule' => 'php-sql-injection-raw-query', 'type' => 'SQL_INJECTION', 'severity' => 'high',
            'argFilter' => 'sqlFirstArg'],
        '->selectraw' => ['rule' => 'php-sql-injection-raw-query', 'type' => 'SQL_INJECTION', 'severity' => 'high',
            'argFilter' => 'sqlFirstArg'],
        '->orderbyraw' => ['rule' => 'php-sql-injection-raw-query', 'type' => 'SQL_INJECTION', 'severity' => 'high',
            'argFilter' => 'sqlFirstArg'],
        '->havingraw' => ['rule' => 'php-sql-injection-raw-query', 'type' => 'SQL_INJECTION', 'severity' => 'high',
            'argFilter' => 'sqlFirstArg'],
        'db::query' => ['rule' => 'php-sql-injection-raw-query', 'type' => 'SQL_INJECTION', 'severity' => 'high',
            'argFilter' => 'sqlFirstArg'],
        'db::execute' => ['rule' => 'php-sql-injection-raw-query', 'type' => 'SQL_INJECTION', 'severity' => 'high',
            'argFilter' => 'sqlFirstArg'],
        'schema::raw' => ['rule' => 'php-sql-injection-raw-query', 'type' => 'SQL_INJECTION', 'severity' => 'high',
            'argFilter' => 'sqlFirstArg',
            'note' => 'Laravel Schema::raw 原生表达式（M-P2 Facade 别名补全）'],
        '->whereexp' => ['rule' => 'php-sql-injection-raw-query', 'type' => 'SQL_INJECTION', 'severity' => 'high',
            'argFilter' => 'sqlFirstArg'],
        '->query' => ['rule' => 'php-sql-injection-raw-query', 'type' => 'SQL_INJECTION', 'severity' => 'high',
            'argFilter' => 'sqlFirstArg'],
        '->exec' => ['rule' => 'php-sql-injection-raw-query', 'type' => 'SQL_INJECTION', 'severity' => 'high',
            'argFilter' => 'sqlFirstArg'],

        // 命令执行（P0）
        'system' => ['rule' => 'php-command-injection', 'type' => 'COMMAND_INJECTION', 'severity' => 'critical'],
        'exec' => ['rule' => 'php-command-injection', 'type' => 'COMMAND_INJECTION', 'severity' => 'critical'],
        'shell_exec' => ['rule' => 'php-command-injection', 'type' => 'COMMAND_INJECTION', 'severity' => 'critical'],
        'passthru' => ['rule' => 'php-command-injection', 'type' => 'COMMAND_INJECTION', 'severity' => 'critical'],
        'popen' => ['rule' => 'php-command-injection', 'type' => 'COMMAND_INJECTION', 'severity' => 'critical'],
        'proc_open' => ['rule' => 'php-command-injection', 'type' => 'COMMAND_INJECTION', 'severity' => 'critical'],
        'pcntl_exec' => ['rule' => 'php-command-injection', 'type' => 'COMMAND_INJECTION', 'severity' => 'critical'],

        // 代码执行（P0；eval/shell 反引号在引擎 AST 层处理）。
        // sinkHit=true：§7.3「Sink 命中即报，污点命中升高置信度」——无污点形态产出 CANDIDATE（medium）
        'create_function' => ['rule' => 'php-code-execution', 'type' => 'CODE_EXECUTION', 'severity' => 'critical', 'sinkHit' => true],
        'preg_replace' => ['rule' => 'php-code-execution', 'type' => 'CODE_EXECUTION', 'severity' => 'high',
            'argFilter' => 'pregE', 'sinkHit' => true, 'note' => 'preg_replace /e 修饰符（PHP<7）'],
        'assert' => ['rule' => 'php-code-execution', 'type' => 'CODE_EXECUTION', 'severity' => 'high',
            'sinkHit' => true, 'note' => 'PHP7+ 默认不执行字符串，条件命中'],

        // 文件包含（P0；include/require 在 AST 层处理）
        // 文件读/写（P1）；file_get_contents 带 URL scheme 证据时改判 php-ssrf（fgcScheme 过滤器）
        // 类型码对齐 Java SimpleAuditEngine：PATH_TRAVERSAL / ARBITRARY_FILE_WRITE
        'file_get_contents' => ['rule' => 'php-path-traversal-read', 'type' => 'PATH_TRAVERSAL', 'severity' => 'high',
            'argFilter' => 'fgcScheme'],
        'readfile' => ['rule' => 'php-path-traversal-read', 'type' => 'PATH_TRAVERSAL', 'severity' => 'high'],
        'fopen' => ['rule' => 'php-path-traversal-read', 'type' => 'PATH_TRAVERSAL', 'severity' => 'high'],
        'file_put_contents' => ['rule' => 'php-path-traversal-write', 'type' => 'ARBITRARY_FILE_WRITE', 'severity' => 'high'],
        'unlink' => ['rule' => 'php-path-traversal-write', 'type' => 'ARBITRARY_FILE_WRITE', 'severity' => 'high'],
        'move_uploaded_file' => ['rule' => 'php-path-traversal-write', 'type' => 'ARBITRARY_FILE_WRITE', 'severity' => 'high'],

        // ORM/查询构造器原生 SQL（M-P2：Doctrine createQuery/createNativeQuery、Yii createCommand、CI db）
        '->createquery' => ['rule' => 'php-sql-injection-raw-query', 'type' => 'SQL_INJECTION', 'severity' => 'high',
            'argFilter' => 'sqlFirstArg',
            'note' => 'Doctrine createQuery DQL 拼接'],
        '->createnativequery' => ['rule' => 'php-sql-injection-raw-query', 'type' => 'SQL_INJECTION', 'severity' => 'high',
            'argFilter' => 'sqlFirstArg',
            'note' => 'Doctrine createNativeQuery'],
        '->createcommand' => ['rule' => 'php-sql-injection-raw-query', 'type' => 'SQL_INJECTION', 'severity' => 'high',
            'argFilter' => 'sqlFirstArg',
            'note' => 'Yii Yii::$app->db->createCommand 原生 SQL'],
        '->rawsql' => ['rule' => 'php-sql-injection-raw-query', 'type' => 'SQL_INJECTION', 'severity' => 'high',
            'argFilter' => 'sqlFirstArg',
            'note' => '查询构造器 rawSql 形态'],

        // 反序列化（P0）
        'unserialize' => ['rule' => 'php-unserialize-tainted', 'type' => 'UNSAFE_DESERIALIZATION', 'severity' => 'critical'],

        // SSRF（P1）。静态类名匹配取短名（staticClassName 去命名空间），故 Guzzle 键为 client::request；
        // 实例形态 $client->request('GET', $url) 走 ->request（receiver 无关，污点门控，与 ->query 同风格）。
        // curl_init→curl_exec 链经「未知内置函数返回值按实参污点透传」语义天然贯通，无需句柄建模。
        'curl_exec' => ['rule' => 'php-ssrf', 'type' => 'SSRF', 'severity' => 'high'],
        'curl_setopt' => ['rule' => 'php-ssrf', 'type' => 'SSRF', 'severity' => 'high', 'argFilter' => 'curloptUrl'],
        'fsockopen' => ['rule' => 'php-ssrf', 'type' => 'SSRF', 'severity' => 'high'],
        'client::request' => ['rule' => 'php-ssrf', 'type' => 'SSRF', 'severity' => 'high',
            'argFilter' => 'httpClientUrl'],
        '->request' => ['rule' => 'php-ssrf', 'type' => 'SSRF', 'severity' => 'high',
            'argFilter' => 'httpClientUrl'],

        // XXE（P1）；$dom = new DOMDocument(); $dom->loadXML($x) 实例形态走 ->loadxml
        'simplexml_load_string' => ['rule' => 'php-xxe', 'type' => 'XXE', 'severity' => 'high'],
        'simplexml_load_file' => ['rule' => 'php-xxe', 'type' => 'XXE', 'severity' => 'high'],
        'domdocument::loadxml' => ['rule' => 'php-xxe', 'type' => 'XXE', 'severity' => 'high'],
        'domdocument::load' => ['rule' => 'php-xxe', 'type' => 'XXE', 'severity' => 'high'],
        '->loadxml' => ['rule' => 'php-xxe', 'type' => 'XXE', 'severity' => 'high'],
    ];

    /**
     * Sanitizer 表（小写调用名 => 上下文类型）：
     * numeric = SQL 数字上下文强约束；int_cast 同类；
     * xss = 仅 HTML 文本输出；cmd = 仅命令参数；file = 仅文件路径；
     * whitelist = in_array(..., true) 严格白名单（AST 层识别）。
     */
    private const SANITIZERS = [
        'intval' => 'numeric',
        'floatval' => 'numeric',
        'filter_var' => 'filterNumeric',
        'escapeshellarg' => 'cmd',
        'escapeshellcmd' => 'cmd',
        'htmlspecialchars' => 'xss',
        'htmlentities' => 'xss',
        'basename' => 'file',
    ];

    /** XSS 输出 Sink（echo/print，AST 层处理；Blade 模板不在 worker 范围）。 */
    public const XSS_RULE = ['rule' => 'php-xss-raw-output', 'type' => 'XSS', 'severity' => 'medium'];

    /** @var array<string, true> */
    private static array $overlaySinks = [];

    /** @var array<string, string> Sanitizer 覆盖层（M1.4：仅新增键，内置优先） */
    private static array $overlaySanitizers = [];

    /** 规则包覆盖层注入（RulePack::apply 校验后调用；每 run 重置防跨 run 泄漏）。 */
    public static function setOverlaySinks(array $overlay): void
    {
        self::$overlaySinks = $overlay;
    }

    /** Sanitizer 覆盖层注入（M1.4：客户侧私有净化函数；内置键不可覆盖）。 */
    public static function setOverlaySanitizers(array $overlay): void
    {
        self::$overlaySanitizers = $overlay;
    }

    /** Sanitizer 覆盖层合法上下文档位（fail-closed 白名单，与 evalCall 的 match 分支对齐）。 */
    public const SANITIZER_CONTEXTS = ['numeric', 'filterNumeric', 'xss', 'cmd', 'file'];

    /** 内置 Sanitizer 键集合（「内置优先防降级」判定用）。 @return array<string, true> */
    public static function BUILTIN_SANITIZER_KEYS(): array
    {
        $keys = [];
        foreach (self::SANITIZERS as $key => $_) {
            $keys[$key] = true;
        }
        return $keys;
    }

    /** 内置 Sink 键集合（规则包「内置优先防降级」判定用）。 @return array<string, true> */
    public static function BUILTIN_SINK_KEYS(): array
    {
        $keys = [];
        foreach (self::SINKS as $key => $_) {
            $keys[$key] = true;
        }
        return $keys;
    }

    /** @return array<string, array<string, mixed>>|null */
    public static function sinkFor(string $target): ?array
    {
        $key = strtolower($target);
        $rule = self::SINKS[$key] ?? self::$overlaySinks[$key] ?? null;
        if ($rule !== null) {
            return $rule;
        }
        // P2 召回修正：全限定门面/类静态调用（\think\facade\Db::query）按短类名回退——
        // SINKS 键以 'db::query' 短形态登记（use 导入主形态），FQCN 形态此前静默漏检
        $sep = strpos($key, '::');
        if ($sep !== false) {
            $classPart = substr($key, 0, $sep);
            if (str_contains($classPart, '\\')) {
                $short = substr($classPart, (int) strrpos($classPart, '\\') + 1) . '::' . substr($key, $sep + 2);
                return self::SINKS[$short] ?? self::$overlaySinks[$short] ?? null;
            }
        }
        return null;
    }

    /** @return string|null 上下文类型（numeric/xss/cmd/file/...）或 null（非 sanitizer） */
    public static function sanitizerContext(string $callName): ?string
    {
        $key = strtolower($callName);
        return self::SANITIZERS[$key] ?? self::$overlaySanitizers[$key] ?? null;
    }

    public static function isSink(string $target): bool
    {
        $key = strtolower($target);
        return isset(self::SINKS[$key]) || isset(self::$overlaySinks[$key]);
    }
}
