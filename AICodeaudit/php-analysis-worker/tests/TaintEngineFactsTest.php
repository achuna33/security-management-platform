<?php

declare(strict_types=1);

namespace AICodeaudit\PhpAnalysisWorker\Tests;

use AICodeaudit\PhpAnalysisWorker\CliApplication;
use PHPUnit\Framework\TestCase;

/**
 * 污点引擎全链路测试（docs/php-commercial-grade-sast-execution-guide.md §12.2 用例矩阵）。
 *
 * 经 CliApplication 跑真实 fixture 项目，断言 findings 的
 * verdict/severity/trace 与误报对照（false-positive fixtures 不产生 PROVEN）。
 */
final class TaintEngineFactsTest extends TestCase
{
    /** @var array<string, array<string, mixed>> */
    private static array $factsCache = [];

    /**
     * @return array<string, mixed>
     */
    private static function factsFor(string $fixture): array
    {
        if (!isset(self::$factsCache[$fixture])) {
            $project = __DIR__ . '/fixtures/' . $fixture;
            $output = sys_get_temp_dir() . '/php-facts-' . uniqid('', true) . '.json';
            $code = (new CliApplication())->run([
                'php-analyze',
                '--project',
                $project,
                '--output',
                $output,
                '--framework',
                'auto',
            ]);
            self::assertSame(0, $code, "worker 对 {$fixture} 执行失败");
            self::assertFileExists($output);
            self::$factsCache[$fixture] = json_decode((string) file_get_contents($output), true);
        }
        return self::$factsCache[$fixture];
    }

    /**
     * @param list<array<string, mixed>> $findings
     * @return list<array<string, mixed>>
     */
    private static function provenFor(array $findings, string $file): array
    {
        return array_values(array_filter($findings, static function (array $f) use ($file): bool {
            return ($f['verdict'] ?? '') === 'PROVEN' && ($f['file'] ?? '') === $file;
        }));
    }

    public function testVanillaSqlInjectionProvenWithTrace(): void
    {
        $facts = self::factsFor('vanilla/sql-injection');
        $proven = self::provenFor($facts['findings'], 'index.php');
        self::assertCount(1, $proven);
        $finding = $proven[0];
        self::assertSame('php-sql-injection-raw-query', $finding['ruleCode']);
        self::assertSame('high', $finding['severity']);
        self::assertSame(5, $finding['line']);
        $kinds = array_column($finding['trace'], 'kind');
        self::assertContains('source', $kinds);
        self::assertContains('sink', $kinds);
    }

    public function testVanillaCommandInjectionProven(): void
    {
        $facts = self::factsFor('vanilla/command-injection');
        $proven = self::provenFor($facts['findings'], 'run.php');
        self::assertCount(1, $proven);
        self::assertSame('php-command-injection', $proven[0]['ruleCode']);
        self::assertSame('critical', $proven[0]['severity']);
    }

    public function testVanillaUnserializeProven(): void
    {
        $facts = self::factsFor('vanilla/unserialize');
        $proven = self::provenFor($facts['findings'], 'data.php');
        self::assertCount(1, $proven);
        self::assertSame('php-unserialize-tainted', $proven[0]['ruleCode']);
    }

    public function testVanillaFileIncludeProven(): void
    {
        $facts = self::factsFor('vanilla/file-include');
        $proven = self::provenFor($facts['findings'], 'page.php');
        self::assertCount(1, $proven);
        self::assertSame('php-file-inclusion', $proven[0]['ruleCode']);
    }

    public function testVanillaSsrfCurlSetoptProven(): void
    {
        $facts = self::factsFor('vanilla/ssrf');
        // 真实形态 curl_setopt($ch, CURLOPT_URL, $url)：选项 args[1] 常量、URL args[2]
        $proven = self::provenFor($facts['findings'], 'curl-setopt.php');
        self::assertCount(1, $proven);
        self::assertSame('php-ssrf', $proven[0]['ruleCode']);
        self::assertSame('high', $proven[0]['severity']);
        self::assertSame(5, $proven[0]['line']);
    }

    public function testVanillaSsrfCurlInitTaintedProven(): void
    {
        $facts = self::factsFor('vanilla/ssrf');
        // curl_init(污点) → 句柄返回值透传 → curl_exec 命中
        $proven = self::provenFor($facts['findings'], 'curl-init-tainted.php');
        self::assertCount(1, $proven);
        self::assertSame('php-ssrf', $proven[0]['ruleCode']);
        self::assertSame(4, $proven[0]['line']);
    }

    public function testVanillaSsrfFileGetContentsProven(): void
    {
        $facts = self::factsFor('vanilla/ssrf');
        // @ 抑制 + 中转变量 + scheme 默认值证据 → 判 php-ssrf 而非路径读取
        $proven = self::provenFor($facts['findings'], 'file-get-contents.php');
        self::assertCount(1, $proven);
        self::assertSame('php-ssrf', $proven[0]['ruleCode']);
        self::assertSame(4, $proven[0]['line']);
        $kinds = array_column($proven[0]['trace'], 'kind');
        self::assertContains('source', $kinds);
        self::assertContains('sink', $kinds);
    }

    public function testVanillaSsrfFsockopenProven(): void
    {
        $facts = self::factsFor('vanilla/ssrf');
        $proven = self::provenFor($facts['findings'], 'fsockopen.php');
        self::assertCount(1, $proven);
        self::assertSame('php-ssrf', $proven[0]['ruleCode']);
    }

    public function testVanillaSsrfSafeProducesNoFindings(): void
    {
        $facts = self::factsFor('vanilla/ssrf');
        $forFile = array_values(array_filter($facts['findings'], static fn(array $f): bool => ($f['file'] ?? '') === 'safe.php'));
        self::assertSame([], $forFile, '严格白名单守卫后的 SSRF 安全对照不应产生任何 finding');
    }

    public function testVanillaXxeSimplexmlProven(): void
    {
        $facts = self::factsFor('vanilla/xxe');
        // @ 抑制 + stripslashes 透传（stripslashes 非 Sanitizer）
        $proven = self::provenFor($facts['findings'], 'simplexml.php');
        self::assertCount(1, $proven);
        self::assertSame('php-xxe', $proven[0]['ruleCode']);
        self::assertSame('high', $proven[0]['severity']);
        self::assertSame(4, $proven[0]['line']);
    }

    public function testVanillaXxeDomDocumentInstanceProven(): void
    {
        $facts = self::factsFor('vanilla/xxe');
        // 实例形态 $doc->loadXML($xml)（->loadxml 键），区别于静态 DOMDocument::loadXML
        $proven = self::provenFor($facts['findings'], 'domdocument.php');
        self::assertCount(1, $proven);
        self::assertSame('php-xxe', $proven[0]['ruleCode']);
        self::assertSame(5, $proven[0]['line']);
    }

    public function testVanillaErrorSuppressSinksProven(): void
    {
        // @ 抑制符透传回归：三类 @-Sink 不因错误抑制逃逸（靶场 ssrf/xxe/fileinclude 漏检根因）
        $include = self::factsFor('vanilla/error-suppress');
        $proven = self::provenFor($include['findings'], 'at-include.php');
        self::assertCount(1, $proven);
        self::assertSame('php-file-inclusion', $proven[0]['ruleCode']);
        self::assertSame(4, $proven[0]['line']);

        $proven = self::provenFor($include['findings'], 'at-unserialize.php');
        self::assertCount(1, $proven);
        self::assertSame('php-unserialize-tainted', $proven[0]['ruleCode']);

        $proven = self::provenFor($include['findings'], 'at-file-read.php');
        self::assertCount(1, $proven);
        self::assertSame('php-path-traversal-read', $proven[0]['ruleCode']);
    }

    public function testVanillaPathTraversalConcatPrefixProven(): void
    {
        $facts = self::factsFor('vanilla/path-traversal');
        // 两跳中转（$_GET → $file → 常量前缀拼接 $full），无 scheme 证据判路径读取
        $proven = self::provenFor($facts['findings'], 'concat-prefix.php');
        self::assertCount(1, $proven);
        self::assertSame('php-path-traversal-read', $proven[0]['ruleCode']);
        self::assertSame(6, $proven[0]['line']);
    }

    public function testVanillaPatternWeakCryptoCandidate(): void
    {
        $facts = self::factsFor('vanilla/pattern');
        $hits = array_values(array_filter($facts['findings'], static fn(array $f): bool =>
            ($f['file'] ?? '') === 'weak-crypto.php' && ($f['verdict'] ?? '') === 'CANDIDATE'));
        self::assertCount(2, $hits);
        foreach ($hits as $hit) {
            self::assertSame('php-weak-crypto', $hit['ruleCode']);
            self::assertSame('medium', $hit['severity']);
            self::assertSameWithDeltaTaint(0.45, (float) $hit['confidence']);
        }
        // md5 口令散列（行 5）与 ECB 模式（行 8）各一条
        $lines = array_map(static fn(array $f): int => $f['line'], $hits);
        sort($lines);
        self::assertSame([5, 8], $lines);
    }

    public function testVanillaPatternHardcodedSecretCandidate(): void
    {
        $facts = self::factsFor('vanilla/pattern');
        $hits = array_values(array_filter($facts['findings'], static fn(array $f): bool =>
            ($f['file'] ?? '') === 'hardcoded-secret.php' && ($f['verdict'] ?? '') === 'CANDIDATE'));
        self::assertCount(3, $hits);
        foreach ($hits as $hit) {
            self::assertSame('php-hardcoded-secret', $hit['ruleCode']);
            self::assertSame('medium', $hit['severity']);
        }
    }

    public function testVanillaPatternSafeProducesNoFindings(): void
    {
        $facts = self::factsFor('vanilla/pattern');
        $forFile = array_values(array_filter($facts['findings'], static fn(array $f): bool => ($f['file'] ?? '') === 'safe.php'));
        self::assertSame([], $forFile, '安全对照（password_hash/env/占位值/GCM/非口令 md5）不应产生任何 finding');
    }

    public function testVanillaCodeExecSinkHitCandidate(): void
    {
        // §7.3「Sink 命中即报，污点命中升高置信度」：固定代码 eval / assert 字符串 → CANDIDATE medium
        $facts = self::factsFor('vanilla/code-exec-sinkhit');
        $eval = array_values(array_filter($facts['findings'], static fn(array $f): bool =>
            ($f['file'] ?? '') === 'eval-fixed.php' && ($f['verdict'] ?? '') === 'CANDIDATE'));
        self::assertCount(1, $eval);
        self::assertSame('php-code-execution', $eval[0]['ruleCode']);
        self::assertSame('medium', $eval[0]['severity']);
        self::assertSame(4, $eval[0]['line']);

        $assert = array_values(array_filter($facts['findings'], static fn(array $f): bool =>
            ($f['file'] ?? '') === 'assert-string.php' && ($f['verdict'] ?? '') === 'CANDIDATE'));
        self::assertCount(1, $assert);
        self::assertSame('php-code-execution', $assert[0]['ruleCode']);
    }

    public function testVanillaFirstClassCallableDoesNotCrashRun(): void
    {
        // 真实 Laravel/ThinkPHP 暴露：foo(...) 一等公民可调用触发 getArgs() 断言致整 run FAILED
        $facts = self::factsFor('vanilla/fcc');
        $forFile = array_values(array_filter($facts['findings'], static fn(array $f): bool => ($f['file'] ?? '') === 'first-class-callable.php'));
        self::assertSame([], $forFile, '一等公民可调用是函数值引用，不应产出 finding 也不应中断分析');
    }

    private static function assertSameWithDeltaTaint(float $expected, float $actual): void
    {
        self::assertTrue(abs($expected - $actual) <= 0.0001, "confidence expect={$expected} actual={$actual}");
    }

    public function testVanillaXssEchoProven(): void
    {
        $facts = self::factsFor('vanilla/xss-echo');
        $proven = self::provenFor($facts['findings'], 'name.php');
        self::assertCount(1, $proven);
        self::assertSame('php-xss-raw-output', $proven[0]['ruleCode']);
        self::assertSame('medium', $proven[0]['severity']);
    }

    public function testLaravelRawSqlProven(): void
    {
        $facts = self::factsFor('laravel-demo');
        $proven = self::provenFor($facts['findings'], 'app/Http/Controllers/UserController.php');
        self::assertCount(1, $proven);
        self::assertSame('php-sql-injection-raw-query', $proven[0]['ruleCode']);
        self::assertSame('php:app/Http/Controllers/UserController.php#show', $proven[0]['logicalId']);
    }

    public function testLaravelCrossMethodProvenViaParamPropagation(): void
    {
        $facts = self::factsFor('laravel-demo');
        // Sink 在 Repository，污点经 Controller 静态调用实参传播（Phase B）
        $proven = self::provenFor($facts['findings'], 'app/Repositories/OrderRepository.php');
        self::assertCount(1, $proven);
        $trace = $proven[0]['trace'];
        $paramSteps = array_values(array_filter($trace, static fn(array $s): bool => ($s['kind'] ?? '') === 'param'));
        self::assertNotEmpty($paramSteps, '跨方法链路必须包含 param 步');
        self::assertSame('php:app/Http/Controllers/OrderController.php#store', $paramSteps[0]['logicalId']);
    }

    public function testThinkPhpInputToDbQueryProven(): void
    {
        $facts = self::factsFor('thinkphp/input-param');
        $proven = self::provenFor($facts['findings'], 'app/controller/Index.php');
        self::assertCount(1, $proven);
        self::assertSame('php-sql-injection-raw-query', $proven[0]['ruleCode']);
    }

    public function testTraitMethodResolvedAndProven(): void
    {
        $facts = self::factsFor('vanilla/trait-helper');
        // trait 方法 runRaw 内 Sink 命中，$this->runRaw 经 trait 合并解析
        $proven = self::provenFor($facts['findings'], 'Helper.php');
        self::assertCount(1, $proven);
        self::assertSame('php-sql-injection-raw-query', $proven[0]['ruleCode']);

        // 类符号 traits 已传播（V2 修复点）
        $reportRepo = null;
        foreach ($facts['symbols'] as $symbol) {
            if (($symbol['kind'] ?? null) === 'class' && ($symbol['fqcn'] ?? '') === 'App\Support\ReportRepo') {
                $reportRepo = $symbol;
            }
        }
        self::assertNotNull($reportRepo, 'ReportRepo 类符号缺失');
        self::assertContains('App\Support\SqlHelper', $reportRepo['traits']);
    }

    public function testIntvalNumericSanitizedNotProven(): void
    {
        $facts = self::factsFor('vanilla/false-positive');
        $proven = self::provenFor($facts['findings'], 'intval-numeric.php');
        self::assertSame([], $proven, 'intval 数字上下文不得报 PROVEN/HIGH');
    }

    public function testPdoPreparedNoProven(): void
    {
        $facts = self::factsFor('vanilla/false-positive');
        $proven = self::provenFor($facts['findings'], 'pdo-prepared.php');
        self::assertSame([], $proven, 'PDO 参数绑定不得报 PROVEN');
    }

    public function testHtmlspecialcharsDoesNotClearSqlContext(): void
    {
        $facts = self::factsFor('vanilla/false-positive');
        $proven = self::provenFor($facts['findings'], 'escaped-html-not-sql.php');
        self::assertCount(1, $proven, 'htmlspecialchars 对 SQL 场景无效，必须仍报 SQL 注入');
        self::assertSame('php-sql-injection-raw-query', $proven[0]['ruleCode']);
    }

    public function testEscapedXssNotProven(): void
    {
        $facts = self::factsFor('vanilla/false-positive');
        $proven = self::provenFor($facts['findings'], 'escaped-xss.php');
        self::assertSame([], $proven, '已转义输出不得报 PROVEN XSS');
    }

    public function testReturnValueFromInternalSourceProven(): void
    {
        // 返回值传播：被调函数 return 内部 Source（$_GET），调用方赋值变量继承污点
        $facts = self::factsFor('vanilla/return-propagation');
        $proven = self::provenFor($facts['findings'], 'internal_source_return.php');
        self::assertCount(1, $proven);
        self::assertSame('php-xss-raw-output', $proven[0]['ruleCode']);
    }

    public function testReturnValueChainedReturnFixpointProven(): void
    {
        // return 链（outer→inner，inner 返回 $_POST）：fixpoint 判 outer 返回污点
        $facts = self::factsFor('vanilla/return-propagation');
        $proven = self::provenFor($facts['findings'], 'chained_return.php');
        self::assertCount(1, $proven);
        self::assertSame('php-command-injection', $proven[0]['ruleCode']);
    }

    public function testArgTaintThroughReturnRegression(): void
    {
        // 回归锁定：实参污点经被调返回值透传（wrap($_GET['q']) → mysqli_query）
        $facts = self::factsFor('vanilla/return-propagation');
        $proven = self::provenFor($facts['findings'], 'arg_taint_return.php');
        self::assertCount(1, $proven);
        self::assertSame('php-sql-injection-raw-query', $proven[0]['ruleCode']);
    }

    public function testArrayLiteralSlotIsolation(): void
    {
        // 下标敏感：数组字面量按字面键分槽污染——id 槽 PROVEN，mode 槽对照不报
        $facts = self::factsFor('vanilla/array-index');
        $proven = self::provenFor($facts['findings'], 'mixed_literal.php');
        self::assertCount(1, $proven, '仅 id 槽命中，mode 槽（字面量常量）不得互相污染');
        self::assertSame('php-sql-injection-raw-query', $proven[0]['ruleCode']);
        self::assertSame(4, $proven[0]['line'], '命中行必须是 id 槽的 Sink');
    }

    public function testElementWriteSlotIsolation(): void
    {
        // 下标敏感：$row['name']=$_POST 污染 name 槽；$row['limit']=10 对照槽不报
        $facts = self::factsFor('vanilla/array-index');
        $proven = self::provenFor($facts['findings'], 'element_write.php');
        self::assertCount(1, $proven, '仅 name 槽 Sink 命中，limit 槽不得污染');
        self::assertSame('php-sql-injection-raw-query', $proven[0]['ruleCode']);
        self::assertSame(6, $proven[0]['line']);
    }

    public function testWholeArrayCopyFromSuperglobalTaintsAnyIndex(): void
    {
        // 正控：整组拷贝自超全局 → 任意下标读均污染
        $facts = self::factsFor('vanilla/array-index');
        $proven = self::provenFor($facts['findings'], 'whole_copy.php');
        self::assertCount(1, $proven);
        self::assertSame('php-sql-injection-raw-query', $proven[0]['ruleCode']);
    }

    public function testDynamicIndexWriteIsConservative(): void
    {
        // 保守性：动态下标写入（[*] 标记）→ 字面槽读取仍命中（不漏报）
        $facts = self::factsFor('vanilla/array-index');
        $proven = self::provenFor($facts['findings'], 'dynamic_write.php');
        self::assertCount(1, $proven);
        self::assertSame('php-sql-injection-raw-query', $proven[0]['ruleCode']);
    }

    public function testPathSensitiveNotReachableDowngradesUnreachableSink(): void
    {
        // 路径敏感：同文件内公开路由方法（index）Sink 保持 PROVEN；
        // 无调用方的私有方法（legacyQuery）Sink 降级 NOT_REACHABLE 证据行
        $facts = self::factsFor('laravel-demo');
        $auditFindings = array_values(array_filter($facts['findings'], static function (array $f): bool {
            return ($f['file'] ?? '') === 'app/Http/Controllers/AuditController.php';
        }));
        self::assertCount(2, $auditFindings, 'index 与 legacyQuery 各应产出一条');

        $proven = array_values(array_filter($auditFindings, static fn(array $f): bool => ($f['verdict'] ?? '') === 'PROVEN'));
        self::assertCount(1, $proven);
        self::assertSame(13, $proven[0]['line'], 'PROVEN 必须落在 index（路由可达）的 Sink 行');
        self::assertSame('high', $proven[0]['severity']);

        $notReachable = array_values(array_filter($auditFindings,
            static fn(array $f): bool => ($f['verdict'] ?? '') === 'NOT_REACHABLE'));
        self::assertCount(1, $notReachable);
        self::assertSame(19, $notReachable[0]['line'], 'NOT_REACHABLE 必须落在 legacyQuery（私有无调用方）的 Sink 行');
        self::assertSame('low', $notReachable[0]['severity']);
        self::assertLessThanOrEqual(0.4, $notReachable[0]['confidence']);
    }

    public function testRouteEntryKeepsRoutedActionReachable(): void
    {
        // 路由 facts 驱动入口：/audit/{id} → AuditController@index 保持 PROVEN（上一用例覆盖断言行号），
        // 此处断言既有路由可达方法不因可达性改造回归
        $facts = self::factsFor('laravel-demo');
        $proven = self::provenFor($facts['findings'], 'app/Http/Controllers/UserController.php');
        self::assertCount(1, $proven, '路由可达的 UserController::show 不得被降级');
        $orderProven = self::provenFor($facts['findings'], 'app/Repositories/OrderRepository.php');
        self::assertCount(1, $orderProven, '经 OrderController::store（控制器公开方法入口）调用的 findRaw 不得被降级');
    }

    public function testCallsCarryResolvedLogicalIds(): void
    {
        $facts = self::factsFor('laravel-demo');
        $hit = null;
        foreach ($facts['calls'] as $call) {
            if (($call['from'] ?? '') === 'App\\Http\\Controllers\\OrderController::store'
                && ($call['to'] ?? '') === 'OrderRepository::findRaw') {
                $hit = $call;
            }
        }
        self::assertNotNull($hit, 'OrderController::store -> OrderRepository::findRaw 调用边缺失');
        self::assertSame('php:app/Http/Controllers/OrderController.php#store', $hit['callerLogicalId']);
        self::assertSame('php:app/Repositories/OrderRepository.php#findRaw', $hit['calleeLogicalId']);
    }

    public function testSymbolsCarryLogicalIds(): void
    {
        $facts = self::factsFor('laravel-demo');
        $hit = null;
        foreach ($facts['symbols'] as $symbol) {
            if (($symbol['fqcn'] ?? '') === 'App\\Http\\Controllers\\UserController::show') {
                $hit = $symbol;
            }
        }
        self::assertNotNull($hit);
        self::assertSame('php:app/Http/Controllers/UserController.php#show', $hit['logicalId']);
    }

    public function testSanitizerNamesRecordedOnFindings(): void
    {
        // §15.2 Sanitizer 名单：SANITIZED 行带生效名单；PROVEN 行带链上遇到但未覆盖该 Sink 档的名单
        $facts = self::factsFor('vanilla/false-positive');
        $findings = $facts['findings'];

        // 生效名单：intval 数字上下文（SANITIZED 证据行）
        $intval = self::findingsFor($findings, 'intval-numeric.php', 'SANITIZED');
        self::assertNotEmpty($intval, 'intval SANITIZED 证据行缺失');
        foreach ($intval as $row) {
            self::assertContains('intval', $row['sanitizers'] ?? [], 'intval 名单缺失');
        }

        // 生效名单：赋值后输出的 htmlspecialchars（SANITIZED 证据行）
        $escaped = self::findingsFor($findings, 'escaped-xss-assigned.php', 'SANITIZED');
        self::assertNotEmpty($escaped, '赋值后输出转义 SANITIZED 证据行缺失');
        foreach ($escaped as $row) {
            self::assertContains('htmlspecialchars', $row['sanitizers'] ?? [], 'htmlspecialchars 名单缺失');
        }
        self::assertSame([], self::provenFor($findings, 'escaped-xss-assigned.php'), '已转义输出不得报 PROVEN');

        // 未覆盖名单：htmlspecialchars 对 SQL 档无效（PROVEN 仍报，名单记录在案）
        $mismatch = self::provenFor($findings, 'escaped-html-not-sql.php');
        self::assertCount(1, $mismatch);
        self::assertContains('htmlspecialchars', $mismatch[0]['sanitizers'] ?? [], '未覆盖名单缺失');

        // 所有 finding 载荷统一携带 sanitizers 字段（list）
        foreach ($findings as $row) {
            self::assertIsArray($row['sanitizers'] ?? null, 'sanitizers 字段缺失');
        }
    }

    /**
     * @param list<array<string, mixed>> $findings
     * @return list<array<string, mixed>>
     */
    private static function findingsFor(array $findings, string $file, string $verdict): array
    {
        return array_values(array_filter($findings, static function (array $f) use ($file, $verdict): bool {
            return ($f['verdict'] ?? '') === $verdict && ($f['file'] ?? '') === $file;
        }));
    }

    public function testResourceLimitsDegradeWithParseErrors(): void
    {
        // §14.4：文件数与单文件大小上限——超限降级记录 parseErrors，不中断扫描
        $project = sys_get_temp_dir() . '/php-limits-' . uniqid('', true);
        mkdir($project . '/src', 0777, true);
        file_put_contents($project . '/src/normal.php',
            "<?php" . chr(10) . 'function ok(int $a): int { return $a + 1; }' . chr(10));
        $big = str_repeat("// padding line\n", 400000); // ~5MB > 2MB 默认上限
        file_put_contents($project . '/src/too-big.php', "<?php\n" . $big);

        putenv('PHP_WORKER_MAX_FILES=1');
        try {
            $facts = (new \AICodeaudit\PhpAnalysisWorker\AnalysisPipeline())->run($project, 'none');
        } finally {
            putenv('PHP_WORKER_MAX_FILES');
        }
        $messages = array_column($facts['parseErrors'], 'message');
        self::assertNotEmpty(array_filter($messages,
            static fn(string $m): bool => str_contains($m, '文件数超过上限')));
        // phpFileCount 是识别期的发现数（截断前）；截断只影响分析集——
        // 按排序 normal.php 先于 too-big.php，符号索引只含 normal.php
        self::assertSame(2, $facts['project']['phpFileCount'] ?? null);
        $analyzedFiles = array_unique(array_column($facts['symbols'] ?? [], 'file'));
        self::assertSame(['src/normal.php'], $analyzedFiles);

        putenv('PHP_WORKER_MAX_FILE_BYTES=1024');
        try {
            $factsSize = (new \AICodeaudit\PhpAnalysisWorker\AnalysisPipeline())->run($project, 'none');
        } finally {
            putenv('PHP_WORKER_MAX_FILE_BYTES');
        }
        $sizeErrors = array_filter($factsSize['parseErrors'], static function (array $e): bool {
            return str_contains(($e['file'] ?? ''), 'too-big.php')
                && str_contains(($e['message'] ?? ''), '文件大小超过上限');
        });
        self::assertNotEmpty($sizeErrors, '超大文件应记录 parseError 并跳过');
        $bigSymbols = array_filter($factsSize['symbols'] ?? [], static fn(array $s): bool
            => ($s['file'] ?? '') === 'src/too-big.php');
        self::assertSame([], $bigSymbols, '超大文件不得进入符号索引');
    }

    public function testEvalGapFixesHold(): void
    {
        // 评测集（eval/php-sast）暴露的五个引擎缺口回归锁定
        $facts = self::factsFor('vanilla/eval-gaps');

        // ①条件分支重赋值保污点
        $one = self::provenFor($facts['findings'], 'conditional-reassign.php');
        self::assertCount(1, $one, '条件分支内重赋值不得清污');

        // ②thinkphp param() Source；②' 用户同名函数遮蔽不产污点
        self::assertCount(1, self::provenFor($facts['findings'], 'thinkphp-param.php'));
        self::assertSame([], self::provenFor($facts['findings'], 'param-shadow.php'), '用户自定义 input() 遮蔽框架 Source');

        // ③$_FILES tmp_name 安全 / name 污点
        $upload = array_values(array_filter($facts['findings'], static function (array $f): bool {
            return ($f['file'] ?? '') === 'files-tmp-name.php'
                && ($f['verdict'] ?? '') === 'PROVEN';
        }));
        self::assertCount(1, $upload, 'tmp_name 安全、name 污点——仅后者报 PROVEN');
        self::assertStringContainsString('php-path-traversal-write', $upload[0]['ruleCode']);

        // ④标量变换截断污点
        self::assertSame([], self::provenFor($facts['findings'], 'scalar-transform.php'), 'strlen/count 透传误报');

        // ⑤单文件多类同名方法：logicalId 以 Class::method 限定且跨方法贯通
        $cross = self::provenFor($facts['findings'], 'same-file-collision.php');
        self::assertCount(1, $cross, '同名方法碰撞下跨方法链应贯通');
        self::assertSame('php:same-file-collision.php#GapRepo::store', $cross[0]['logicalId']);
        $ids = array_column(array_filter($facts['symbols'], static fn(array $s): bool
            => ($s['file'] ?? '') === 'same-file-collision.php' && isset($s['logicalId'])), 'logicalId');
        sort($ids);
        self::assertSame([
            'php:same-file-collision.php#GapController::store',
            'php:same-file-collision.php#GapRepo::store',
        ], $ids, '碰撞方法 logicalId 必须限定类名');
    }
}
