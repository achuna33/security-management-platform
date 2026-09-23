<?php

declare(strict_types=1);

namespace AICodeaudit\PhpAnalysisWorker\Tests;

use AICodeaudit\PhpAnalysisWorker\Ast\CompatiblePhpParser;
use PhpParser\Error;
use PhpParser\Node;
use PHPUnit\Framework\TestCase;

final class CompatiblePhpParserTest extends TestCase
{
    public function testParsesPhp7CurlyBraceStringOffset(): void
    {
        $code = <<<'PHP'
<?php
namespace think\db;
class Query
{
    public function partition($value, $num)
    {
        return (ord($value{0}) % $num) + 1;
    }
}
PHP;
        $ast = CompatiblePhpParser::create()->parse($code);
        self::assertNotNull($ast);
        self::assertInstanceOf(Node\Stmt\Namespace_::class, $ast[0]);
    }

    public function testStillParsesPhp8NamedArguments(): void
    {
        $code = <<<'PHP'
<?php
foo(bar: 1);
PHP;
        $ast = CompatiblePhpParser::create()->parse($code);
        self::assertNotNull($ast);
        self::assertInstanceOf(Node\Stmt\Expression::class, $ast[0]);
    }

    public function testBrokenSyntaxStillThrows(): void
    {
        $this->expectException(Error::class);
        CompatiblePhpParser::create()->parse('<?php function ( {');
    }
}
