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
    /** 超全局 Source：$_GET/$_POST/... 任意下标取值即污点（数组粗粒度）。统一小写比较。 */
    public const SUPER_GLOBALS = ['_get', '_post', '_request', '_cookie', '_files', '_server'];

    /**
     * 方法调用 Source：接收者变量名（小写，含 $this->request 属性链）=> 允许的方法名（小写）。
     * Laravel：$request->input/get/query/post/all/only/except；
     * ThinkPHP：request()/param()/get()/post()。
     */
    public const REQUEST_VAR_METHODS = [
        'request' => ['input', 'get', 'query', 'post', 'all', 'only', 'except', 'param'],
    ];

    /** 全局函数 Source（小写函数名；ThinkPHP input()/param()，Laravel 助手 request()）。 */
    public const SOURCE_FUNCTIONS = ['request', 'input', 'param'];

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
     */
    private const SINKS = [
        // SQL 注入（P0）
        'mysqli_query' => ['rule' => 'php-sql-injection-raw-query', 'type' => 'SQL_INJECTION', 'severity' => 'high'],
        'mysqli::query' => ['rule' => 'php-sql-injection-raw-query', 'type' => 'SQL_INJECTION', 'severity' => 'high'],
        'mysqli::real_query' => ['rule' => 'php-sql-injection-raw-query', 'type' => 'SQL_INJECTION', 'severity' => 'high'],
        'pdo::query' => ['rule' => 'php-sql-injection-raw-query', 'type' => 'SQL_INJECTION', 'severity' => 'high'],
        'pdo::exec' => ['rule' => 'php-sql-injection-raw-query', 'type' => 'SQL_INJECTION', 'severity' => 'high'],
        'db::select' => ['rule' => 'php-sql-injection-raw-query', 'type' => 'SQL_INJECTION', 'severity' => 'high'],
        'db::statement' => ['rule' => 'php-sql-injection-raw-query', 'type' => 'SQL_INJECTION', 'severity' => 'high'],
        'db::unprepared' => ['rule' => 'php-sql-injection-raw-query', 'type' => 'SQL_INJECTION', 'severity' => 'high'],
        'db::raw' => ['rule' => 'php-sql-injection-raw-query', 'type' => 'SQL_INJECTION', 'severity' => 'high'],
        '->whereraw' => ['rule' => 'php-sql-injection-raw-query', 'type' => 'SQL_INJECTION', 'severity' => 'high'],
        '->orwhereraw' => ['rule' => 'php-sql-injection-raw-query', 'type' => 'SQL_INJECTION', 'severity' => 'high'],
        '->selectraw' => ['rule' => 'php-sql-injection-raw-query', 'type' => 'SQL_INJECTION', 'severity' => 'high'],
        '->orderbyraw' => ['rule' => 'php-sql-injection-raw-query', 'type' => 'SQL_INJECTION', 'severity' => 'high'],
        '->havingraw' => ['rule' => 'php-sql-injection-raw-query', 'type' => 'SQL_INJECTION', 'severity' => 'high'],
        'db::query' => ['rule' => 'php-sql-injection-raw-query', 'type' => 'SQL_INJECTION', 'severity' => 'high'],
        'db::execute' => ['rule' => 'php-sql-injection-raw-query', 'type' => 'SQL_INJECTION', 'severity' => 'high'],
        '->whereexp' => ['rule' => 'php-sql-injection-raw-query', 'type' => 'SQL_INJECTION', 'severity' => 'high'],
        '->query' => ['rule' => 'php-sql-injection-raw-query', 'type' => 'SQL_INJECTION', 'severity' => 'high'],
        '->exec' => ['rule' => 'php-sql-injection-raw-query', 'type' => 'SQL_INJECTION', 'severity' => 'high'],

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
        'file_get_contents' => ['rule' => 'php-path-traversal-read', 'type' => 'PATH_TRAVERSAL_READ', 'severity' => 'high',
            'argFilter' => 'fgcScheme'],
        'readfile' => ['rule' => 'php-path-traversal-read', 'type' => 'PATH_TRAVERSAL_READ', 'severity' => 'high'],
        'fopen' => ['rule' => 'php-path-traversal-read', 'type' => 'PATH_TRAVERSAL_READ', 'severity' => 'high'],
        'file_put_contents' => ['rule' => 'php-path-traversal-write', 'type' => 'PATH_TRAVERSAL_WRITE', 'severity' => 'high'],
        'unlink' => ['rule' => 'php-path-traversal-write', 'type' => 'PATH_TRAVERSAL_WRITE', 'severity' => 'high'],
        'move_uploaded_file' => ['rule' => 'php-path-traversal-write', 'type' => 'PATH_TRAVERSAL_WRITE', 'severity' => 'high'],

        // 反序列化（P0）
        'unserialize' => ['rule' => 'php-unserialize-tainted', 'type' => 'DESERIALIZATION', 'severity' => 'critical'],

        // SSRF（P1）。静态类名匹配取短名（staticClassName 去命名空间），故 Guzzle 键为 client::request；
        // 实例形态 $client->request('GET', $url) 走 ->request（receiver 无关，污点门控，与 ->query 同风格）。
        // curl_init→curl_exec 链经「未知内置函数返回值按实参污点透传」语义天然贯通，无需句柄建模。
        'curl_exec' => ['rule' => 'php-ssrf', 'type' => 'SSRF', 'severity' => 'high'],
        'curl_setopt' => ['rule' => 'php-ssrf', 'type' => 'SSRF', 'severity' => 'high', 'argFilter' => 'curloptUrl'],
        'fsockopen' => ['rule' => 'php-ssrf', 'type' => 'SSRF', 'severity' => 'high'],
        'client::request' => ['rule' => 'php-ssrf', 'type' => 'SSRF', 'severity' => 'high'],
        '->request' => ['rule' => 'php-ssrf', 'type' => 'SSRF', 'severity' => 'high'],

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

    /** @return array<string, array<string, mixed>>|null */
    public static function sinkFor(string $target): ?array
    {
        return self::SINKS[strtolower($target)] ?? null;
    }

    /** @return string|null 上下文类型（numeric/xss/cmd/file/...）或 null（非 sanitizer） */
    public static function sanitizerContext(string $callName): ?string
    {
        return self::SANITIZERS[strtolower($callName)] ?? null;
    }

    public static function isSink(string $target): bool
    {
        return isset(self::SINKS[strtolower($target)]);
    }
}
