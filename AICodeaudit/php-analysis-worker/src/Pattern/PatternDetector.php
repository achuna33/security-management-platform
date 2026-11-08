<?php

declare(strict_types=1);

namespace AICodeaudit\PhpAnalysisWorker\Pattern;

use PhpParser\Node;
use AICodeaudit\PhpAnalysisWorker\Ast\CallArgs;
use PhpParser\NodeFinder;
use PhpParser\NodeTraverser;
use PhpParser\NodeVisitorAbstract;
use PhpParser\PrettyPrinter\Standard;

/**
 * P2 Pattern 规则检测器（执行方案 §7.3：php-weak-crypto / php-hardcoded-secret）。
 *
 * 纯 AST 结构匹配（非文本正则）：与污点引擎共用单次解析的 AST（§13 性能约束）。
 * 产出 verdict=CANDIDATE（0.45，对齐 go-deep v2 直接模式静态兜底）、severity=medium；
 * 无 Source→Sink 值流声明，§10.1 红线天然满足（不报 HIGH/PROVEN）。
 * 类型规则：php-weak-crypto「Pattern 即可」；php-hardcoded-secret「Pattern + 熵检测」。
 */
final class PatternDetector
{
    /** 口令类变量/下标名（弱哈希场景：md5/sha1 用于口令散列才视为弱加密）。 */
    private const PASSWORD_NAME_RE = '~(?:pass(?:word|wd)?|pwd|secret|token)~i';

    /** 弱对称算法特征（openssl cipher 名或 mcrypt 调用）。 */
    private const WEAK_CIPHER_RE = '~(?:ecb|des|rc4|rc2|blowfish)~i';

    /** 密钥类赋值目标名（hardcoded-secret 场景）。 */
    public const SECRET_NAME_RE = '~(?:api[_-]?key|secret|token|passwd|password|private[_-]?key|access[_-]?key|access[_-]?token|auth[_-]?key|client[_-]?secret|signing[_-]?key)~i';

    /** 明显占位值（不作为硬编码密钥报告）。 */
    private const PLACEHOLDERS = [
        '', 'changeme', 'change-me', 'your_api_key', 'your-api-key', 'your-secret',
        'xxx', 'test', 'placeholder', 'secret', 'password', 'todo', 'fixme', 'example', 'dummy',
    ];

    /** 最短密钥长度与最低香农熵（bit/char）。 */
    private const MIN_SECRET_LENGTH = 16;
    private const MIN_SECRET_ENTROPY = 3.5;

    public function __construct(private readonly Standard $printer = new Standard())
    {
    }

    /**
     * @param array<string, array<Node\Stmt>> $asts 绝对路径 => AST
     * @return list<array<string, mixed>> php-facts findings（CANDIDATE）
     */
    public function detect(array $asts, string $projectPath): array
    {
        $findings = [];
        foreach ($asts as $file => $stmts) {
            if (!is_array($stmts) || $stmts === []) {
                continue;
            }
            $relative = self::relativePath((string) $file, $projectPath);
            $visitor = new PatternVisitor($relative, $this->printer);
            $traverser = new NodeTraverser();
            $traverser->addVisitor($visitor);
            $traverser->traverse($stmts);
            foreach ($visitor->findings() as $finding) {
                $findings[] = $finding;
            }
        }
        return $findings;
    }

    /** @param list<Node\Arg> $args */
    public static function argTouchesPassword(array $args): bool
    {
        foreach ($args as $arg) {
            if (self::exprTouchesPassword($arg->value)) {
                return true;
            }
        }
        return false;
    }

    private static function exprTouchesPassword(Node $expr): bool
    {
        if ($expr instanceof Node\Expr\Variable && is_string($expr->name)) {
            return preg_match(self::PASSWORD_NAME_RE, $expr->name) === 1;
        }
        if ($expr instanceof Node\Expr\ArrayDimFetch && $expr->dim instanceof Node\Scalar\String_) {
            return preg_match(self::PASSWORD_NAME_RE, $expr->dim->value) === 1;
        }
        foreach ($expr->getSubNodeNames() as $name) {
            $sub = $expr->$name;
            if ($sub instanceof Node && self::exprTouchesPassword($sub)) {
                return true;
            }
            if (is_array($sub)) {
                foreach ($sub as $item) {
                    if ($item instanceof Node && self::exprTouchesPassword($item)) {
                        return true;
                    }
                }
            }
        }
        return false;
    }

    /**
     * P2 Config Rule（§7.3 php-debug-enabled）：根 `.env` APP_DEBUG，以及 ThinkPHP
     * `application/config.php` / `config/app.php` 的 `app_debug => true`。
     * `.env.example` / `.env.testing` 不报。`.env` 与 config 同时开启只报一条（优先 `.env`）。
     *
     * @return list<array<string, mixed>>
     */
    public function detectEnvDebug(string $projectPath): array
    {
        $root = rtrim(str_replace('\\', '/', $projectPath), '/');
        $envHit = $this->detectDotEnvDebug($root);
        $configHit = $this->detectThinkPhpAppDebug($root);
        if ($envHit !== null && $configHit !== null) {
            $envHit['message'] .= ' 同时 ' . $configHit['file'] . ' 开启 app_debug。';
            return [$envHit];
        }
        if ($envHit !== null) {
            return [$envHit];
        }
        if ($configHit !== null) {
            return [$configHit];
        }
        return [];
    }

    /** @return array<string, mixed>|null */
    private function detectDotEnvDebug(string $root): ?array
    {
        $envFile = $root . '/.env';
        if (!is_file($envFile)) {
            return null;
        }
        $lines = @file($envFile, FILE_IGNORE_NEW_LINES);
        if ($lines === false) {
            return null;
        }
        foreach ($lines as $index => $line) {
            if (preg_match('~^\s*APP_DEBUG\s*=\s*(true|1|on|yes)\s*(?:#.*)?$~i', $line, $m) === 1) {
                return PatternDetector::makeFinding(
                    'php-debug-enabled',
                    'DEBUG_ENABLED',
                    '.env',
                    $index + 1,
                    'APP_DEBUG=' . $m[1],
                    '.env 开启 APP_DEBUG：异常堆栈与环境变量泄露面（生产环境必须关闭）。',
                    '生产环境 APP_DEBUG=false；调试仅限本地环境且 .env 不入库。'
                );
            }
        }
        return null;
    }

    /** @return array<string, mixed>|null */
    private function detectThinkPhpAppDebug(string $root): ?array
    {
        foreach (['application/config.php', 'config/app.php'] as $rel) {
            $path = $root . '/' . $rel;
            if (!is_file($path)) {
                continue;
            }
            $hit = $this->thinkPhpAppDebugInFile($path, $rel);
            if ($hit !== null) {
                return $hit;
            }
        }
        return null;
    }

    /** @return array<string, mixed>|null */
    private function thinkPhpAppDebugInFile(string $path, string $relative): ?array
    {
        $code = @file_get_contents($path);
        if (!is_string($code) || $code === '') {
            return null;
        }
        $fromAst = $this->thinkPhpAppDebugFromAst($code);
        if ($fromAst !== null) {
            if ($fromAst['enabled'] === false) {
                return null;
            }
            return PatternDetector::makeFinding(
                'php-debug-enabled',
                'DEBUG_ENABLED',
                $relative,
                $fromAst['line'],
                "app_debug=>true",
                $relative . ' 开启 app_debug：异常堆栈与环境变量泄露面（生产环境必须关闭）。不得将本规则升格为 RCE。',
                '生产环境 app_debug => false；调试仅限本地。'
            );
        }
        if (preg_match('~[\'"]app_debug[\'"]\s*=>\s*(true|1)\b~i', $code, $m) !== 1) {
            return null;
        }
        $line = 1;
        foreach (preg_split("/\r\n|\n|\r/", $code) ?: [] as $i => $text) {
            if (preg_match('~[\'"]app_debug[\'"]\s*=>\s*(true|1)\b~i', $text) === 1) {
                $line = $i + 1;
                break;
            }
        }
        return PatternDetector::makeFinding(
            'php-debug-enabled',
            'DEBUG_ENABLED',
            $relative,
            $line,
            'app_debug=>' . $m[1],
            $relative . ' 开启 app_debug：异常堆栈与环境变量泄露面（生产环境必须关闭）。不得将本规则升格为 RCE。',
            '生产环境 app_debug => false；调试仅限本地。'
        );
    }

    /**
     * @return array{enabled: bool, line: int}|null  null = 未解析或无键
     */
    private function thinkPhpAppDebugFromAst(string $code): ?array
    {
        try {
            $parser = \AICodeaudit\PhpAnalysisWorker\Ast\CompatiblePhpParser::create();
            $stmts = $parser->parse($code);
        } catch (\Throwable) {
            return null;
        }
        if (!is_array($stmts)) {
            return null;
        }
        $finder = new NodeFinder();
        foreach ($finder->findInstanceOf($stmts, Node\Expr\ArrayItem::class) as $item) {
            if (!$item instanceof Node\Expr\ArrayItem || $item->key === null) {
                continue;
            }
            $key = null;
            if ($item->key instanceof Node\Scalar\String_) {
                $key = strtolower($item->key->value);
            }
            if ($key !== 'app_debug') {
                continue;
            }
            $line = max(1, (int) $item->getStartLine());
            return ['enabled' => $this->isTruthyDebugValue($item->value), 'line' => $line];
        }
        return null;
    }

    private function isTruthyDebugValue(Node $expr): bool
    {
        if ($expr instanceof Node\Expr\ConstFetch) {
            $name = strtolower($expr->name->toString());
            return $name === 'true';
        }
        if ($expr instanceof Node\Scalar\LNumber) {
            return $expr->value === 1;
        }
        return false;
    }

    /**
     * M-P2 模板原样输出（Blade/Twig，§6.6）：`{!! $var !!}` 与 Twig `{{ x|raw }}`
     * 为未转义输出 Sink（CANDIDATE——模板变量污点来自控制器传参，跨语言不可证）；
     * `{{ $var }}` 默认转义不报。
     *
     * @param list<string> $templateFiles
     * @return list<array<string, mixed>>
     */
    public function detectTemplateRawOutputs(array $templateFiles, string $projectPath): array
    {
        $findings = [];
        foreach ($templateFiles as $file) {
            $relative = self::templateRelativePath((string) $file, $projectPath);
            $lines = @file((string) $file, FILE_IGNORE_NEW_LINES);
            if ($lines === false) {
                continue;
            }
            foreach ($lines as $index => $line) {
                $isBlade = str_ends_with(strtolower(basename((string) $file)), '.blade.php');
                if ($isBlade) {
                    // Blade 注释 {{-- --}} 内的字面量不是输出
                    $line = (string) preg_replace('~\{\{--.*?--\}\}~', '', $line);
                }
                $hit = false;
                $exprText = '';
                if ($isBlade) {
                    if (preg_match('~\{!!\s*(.+?)\s*!!\}~', $line, $m) === 1) {
                        $hit = true;
                        $exprText = '{!! ' . $m[1] . ' !!}';
                    }
                } elseif (preg_match('~\{\{\s*(.+?)\s*\}\}~', $line, $m) === 1
                    && preg_match('~\|\s*raw\b~i', $m[1]) === 1) {
                    $hit = true;
                    $exprText = '{{ ' . $m[1] . ' }}';
                }
                if (!$hit) {
                    continue;
                }
                $findings[] = PatternDetector::makeFinding(
                    'php-xss-raw-output',
                    'XSS',
                    $relative,
                    $index + 1,
                    $exprText,
                    '模板原样输出（' . ($isBlade ? 'Blade {!! !!}' : 'Twig |raw') . '）：不经转义直出，控制器传参可控时构成 XSS。',
                    'Blade 使用 {{ }}（默认转义）；Twig 移除 |raw 修饰或启用自动转义沙箱。'
                );
            }
        }
        return $findings;
    }

    private static function templateRelativePath(string $file, string $projectPath): string
    {
        $normalized = str_replace('\\', '/', $file);
        $root = rtrim(str_replace('\\', '/', $projectPath), '/');
        if ($root !== '' && str_starts_with($normalized, $root . '/')) {
            return substr($normalized, strlen($root) + 1);
        }
        return basename($normalized);
    }

    /** 硬编码密钥判定：长度 + 非占位 + 非 URL/DSN + 香农熵。 */
    public static function qualifiesAsHardcodedSecret(string $value): bool
    {
        $value = trim($value);
        if (strlen($value) < self::MIN_SECRET_LENGTH) {
            return false;
        }
        $lower = strtolower($value);
        if (in_array($lower, self::PLACEHOLDERS, true)) {
            return false;
        }
        if (preg_match('~^(?:https?|ftp|mailto|mysql|redis|pgsql|mongodb(?::|\+)?)://~i', $value) === 1) {
            return false; // URL/DSN 连接串不是密钥
        }
        if (preg_match('~\$\{[a-z0-9_.-]+\}~i', $value) === 1) {
            return false; // 模板变量占位（${ENV_NAME}）
        }
        return self::shannonEntropy($value) >= self::MIN_SECRET_ENTROPY;
    }

    private static function shannonEntropy(string $value): float
    {
        $len = strlen($value);
        if ($len === 0) {
            return 0.0;
        }
        $entropy = 0.0;
        foreach (count_chars($value, 1) as $count) {
            $p = $count / $len;
            $entropy -= $p * log($p, 2);
        }
        return $entropy;
    }

    /** @param array<Node\Stmt> $stmts */
    private static function relativePath(string $file, string $projectPath): string
    {
        $normalized = str_replace('\\', '/', $file);
        $root = rtrim(str_replace('\\', '/', $projectPath), '/');
        if ($root !== '' && str_starts_with($normalized, $root . '/')) {
            return substr($normalized, strlen($root) + 1);
        }
        return basename($normalized);
    }

    /** @return array<string, mixed> */
    public static function makeFinding(
        string $ruleCode,
        string $type,
        string $relative,
        int $line,
        string $exprText,
        string $message,
        string $fix
    ): array {
        $logicalId = 'php:' . $relative . '#file-scope';
        return [
            'ruleCode' => $ruleCode,
            'type' => $type,
            'severity' => 'medium',
            'verdict' => 'CANDIDATE',
            'confidence' => \AICodeaudit\PhpAnalysisWorker\Taint\ConfidenceScale::CANDIDATE,
            'file' => $relative,
            'line' => $line,
            'logicalId' => $logicalId,
            'methodName' => 'file-scope',
            'message' => $message,
            'fix' => $fix,
            'sanitizers' => [],
            'trace' => [
                [
                    'kind' => 'sink',
                    'file' => $relative,
                    'line' => $line,
                    'expr' => $exprText,
                    'logicalId' => $logicalId,
                ],
            ],
            'scoreBreakdown' => [
                'score' => \AICodeaudit\PhpAnalysisWorker\Taint\ConfidenceScale::CANDIDATE,
                // TODO-203 档位元数据：模式规则（无污点声明）固定 UNKNOWN 20（与四轨对齐）
                'basePercent' => \AICodeaudit\PhpAnalysisWorker\Taint\TaintEngine::SOURCE_KIND_BASE_PERCENT['UNKNOWN'],
                'sourceKind' => 'UNKNOWN',
                'propagationRatio' => 0.0,
                'gapCreditRatio' => 0.0,
                'sinkConfirmed' => false,
                'totalChains' => 1,
                'completedChains' => 0,
                'sinkConfirmedChains' => 0,
                'formula' => 'staticVerdict',
            ],
        ];
    }
}

/**
 * 单文件模式访问者：弱加密调用 / 硬编码密钥赋值。
 */
final class PatternVisitor extends NodeVisitorAbstract
{
    /** @var list<array<string, mixed>> */
    private array $findings = [];

    public function __construct(
        private readonly string $relative,
        private readonly Standard $printer
    ) {
    }

    /** @return list<array<string, mixed>> */
    public function findings(): array
    {
        return $this->findings;
    }

    public function enterNode(Node $node)
    {
        if ($node instanceof Node\Expr\FuncCall) {
            $this->checkFuncCall($node);
            return null;
        }
        if ($node instanceof Node\Expr\Assign && $node->var instanceof Node\Expr\Variable) {
            $this->checkSecretAssign($node->var, $node->expr, $node->getStartLine());
            return null;
        }
        if ($node instanceof Node\Const_) {
            $this->checkSecretConst($node->name->toString(), $node->value, $node->getStartLine());
            return null;
        }
        if ($node instanceof Node\Stmt\PropertyProperty) {
            $this->checkSecretConst($node->name->toString(), $node->default, $node->getStartLine());
            return null;
        }
        return null;
    }

    private function checkFuncCall(Node\Expr\FuncCall $node): void
    {
        if (!$node->name instanceof Node\Name) {
            return;
        }
        $short = strtolower($node->name->getLast());
        $args = CallArgs::of($node);
        $line = $node->getStartLine();
        $exprText = $this->printer->prettyPrintExpr($node);

        if ($short === 'phpinfo') {
            $this->findings[] = PatternDetector::makeFinding(
                'php-phpinfo-leak',
                'INFO_LEAK',
                $this->relative,
                $line,
                $exprText,
                'phpinfo() 会暴露 PHP 版本、路径、环境变量与扩展配置，属于信息泄露。',
                '删除 phpinfo() 调试入口；生产环境禁止输出完整 phpinfo。'
            );
            return;
        }

        // 弱哈希用于口令：md5($password) / sha1($_POST['password'])
        if (($short === 'md5' || $short === 'sha1') && PatternDetector::argTouchesPassword($args)) {
            $this->findings[] = PatternDetector::makeFinding(
                'php-weak-crypto',
                'INSECURE_ENCRYPTION',
                $this->relative,
                $line,
                $exprText,
                "弱哈希 {$short}() 用于口令类数据散列，易被彩虹表/暴力破解还原。",
                '口令散列改用 password_hash/password_verify（bcrypt/argon2）；非口令场景如需可逆映射请评估 HMAC。'
            );
            return;
        }
        // ECB/弱算法：openssl_encrypt($data, 'aes-128-ecb', $key)
        if (($short === 'openssl_encrypt' || $short === 'openssl_decrypt')
            && isset($args[1]) && $args[1]->value instanceof Node\Scalar\String_
            && preg_match('~(?:ecb|des|rc4|rc2|blowfish)~i', $args[1]->value->value) === 1) {
            $this->findings[] = PatternDetector::makeFinding(
                'php-weak-crypto',
                'INSECURE_ENCRYPTION',
                $this->relative,
                $line,
                $exprText,
                '对称加密使用 ECB/DES/RC4 等弱算法或弱模式（确定性密文、无完整性）。',
                '改用 AES-256-GCM/CBC + 每次随机 IV；密钥来自密钥管理而非硬编码。'
            );
            return;
        }
        // mcrypt 系列（PHP 7.2 移除，算法面弱）
        if ($short === 'mcrypt_encrypt' || $short === 'mcrypt_generic') {
            $this->findings[] = PatternDetector::makeFinding(
                'php-weak-crypto',
                'INSECURE_ENCRYPTION',
                $this->relative,
                $line,
                $exprText,
                '使用已废弃的 mcrypt 系列加密（PHP 7.2 移除，缺乏认证加密）。',
                '迁移到 openssl_encrypt（AES-GCM）或 sodium_crypto_aead。'
            );
            return;
        }
        // define('API_KEY', '<secret>')
        if ($short === 'define' && isset($args[0], $args[1])
            && $args[0]->value instanceof Node\Scalar\String_
            && $args[1]->value instanceof Node\Scalar\String_) {
            $this->checkSecretConst($args[0]->value->value, $args[1]->value, $line, $exprText);
        }
    }

    private function checkSecretAssign(Node\Expr\Variable $var, Node\Expr $value, int $line): void
    {
        if (!is_string($var->name) || preg_match(PatternDetector::SECRET_NAME_RE, $var->name) !== 1) {
            return;
        }
        $this->emitSecretIfQualified((string) $var->name, $value, $line, '$' . $var->name . ' = …');
    }

    private function checkSecretConst(string $name, ?Node\Expr $value, int $line, ?string $exprText = null): void
    {
        if ($value === null || preg_match(PatternDetector::SECRET_NAME_RE, $name) !== 1) {
            return;
        }
        $this->emitSecretIfQualified($name, $value, $line, $exprText ?? ($name . ' = …'));
    }

    private function emitSecretIfQualified(string $name, Node\Expr $value, int $line, string $exprText): void
    {
        if (!$value instanceof Node\Scalar\String_) {
            return; // env()/getenv() 等动态取值不是硬编码
        }
        if (!PatternDetector::qualifiesAsHardcodedSecret($value->value)) {
            return;
        }
        $this->findings[] = PatternDetector::makeFinding(
            'php-hardcoded-secret',
            'HARDCODED_CREDENTIALS',
            $this->relative,
            $line,
            $exprText,
            "变量/常量 {$name} 存在高熵硬编码密钥（长度与熵达标），泄露面随代码仓库扩散。",
            '密钥移入环境变量或密钥管理服务，仓库中只保留读取逻辑；轮换已入库的密钥。'
        );
    }
}
