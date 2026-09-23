<?php

declare(strict_types=1);

namespace AICodeaudit\PhpAnalysisWorker\Tests;

use AICodeaudit\PhpAnalysisWorker\Ast\CompatiblePhpParser;
use AICodeaudit\PhpAnalysisWorker\Ast\IncludePathResolver;
use PHPUnit\Framework\TestCase;

/**
 * TODO-066 S1：include 路径求值器形态矩阵（ADR-A 白名单 + 越界/不存在拒绝）。
 */
final class IncludePathResolverTest extends TestCase
{
    private static string $root;

    public static function setUpBeforeClass(): void
    {
        self::$root = __DIR__ . '/fixtures/vanilla/include-scope/func-include';
    }

    private static function resolveExpr(string $code, string $currentFile = 'run.php'): ?string
    {
        $ast = CompatiblePhpParser::create()->parse('<?php ' . $code);
        $stmt = ($ast[0] ?? null) instanceof \PhpParser\Node\Stmt\Namespace_
            ? ($ast[0]->stmts[0] ?? null)
            : ($ast[0] ?? null);
        self::assertInstanceOf(\PhpParser\Node\Stmt\Expression::class, $stmt);
        self::assertInstanceOf(\PhpParser\Node\Expr\Include_::class, $stmt->expr);
        return IncludePathResolver::resolve($stmt->expr->expr, $currentFile, self::$root);
    }

    /** @return list<array{string, string|null}> */
    public static function provider(): array
    {
        return [
            "字面量相对" => ["include 'tpl.php';", 'tpl.php'],
            "__DIR__ 拼接" => ["include __DIR__ . '/tpl.php';", 'tpl.php'],
            "'.' 段跳过（__DIR__ 空 + ./）" => ["include __DIR__ . '/./tpl.php';", 'tpl.php'],
            "'..' 跳级出 fixture 根（不存在）" => ["include __DIR__ . '/../tpl.php';", null],
            "dirname(__FILE__)" => ["include dirname(__FILE__) . '/tpl.php';", 'tpl.php'],
            "双 dirname" => ["include dirname(dirname(__FILE__)) . '/include-scope-x/../func-include/tpl.php';", null],
            "__FILE__ 直取" => ["include __FILE__;", 'run.php'],
            "绝对路径出根拒绝" => ["include '/etc/hosts';", null],
            "越界字面量（不存在）" => ["include '../../../etc/hosts';", null],
            "不存在文件" => ["include 'nope.php';", null],
            "变量拼接拒绝" => ["include \$base . '/tpl.php';", null],
            "非白名单函数拒绝" => ["include strtoupper('tpl.php');", null],
            "require_once 同语义" => ["require_once __DIR__ . '/tpl.php';", 'tpl.php'],
        ];
    }

    /** @dataProvider provider */
    public function testMatrix(string $code, ?string $expected): void
    {
        self::assertSame($expected, self::resolveExpr($code));
    }

    public function testDirnameCaseInsensitive(): void
    {
        self::assertSame('tpl.php', self::resolveExpr("include DIRNAME(__FILE__) . '/tpl.php';"));
    }
}
