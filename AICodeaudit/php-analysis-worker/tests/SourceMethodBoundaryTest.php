<?php

declare(strict_types=1);

namespace AICodeaudit\PhpAnalysisWorker\Tests;

use AICodeaudit\PhpAnalysisWorker\Ast\AstFactExtractor;
use AICodeaudit\PhpAnalysisWorker\Ast\CompatiblePhpParser;
use AICodeaudit\PhpAnalysisWorker\Schema\FactsDocument;
use PHPUnit\Framework\TestCase;

final class SourceMethodBoundaryTest extends TestCase
{
    public function testByteBoundariesIncludeUnicodeAndExcludeSameLineSuffix(): void
    {
        $source = "<?php // 中文😀\r\nclass Orders { public function load() { return '订单😀'; } public function other() {} }";
        $facts = new FactsDocument([]);
        $extractor = new AstFactExtractor('/unused');
        $extractor->extractAstInto('orders.php', CompatiblePhpParser::create()->parse($source), $facts, $source);
        $symbols = array_values(array_filter($facts->symbols(), static fn(array $symbol) => $symbol['name'] === 'load'));
        self::assertCount(1, $symbols);
        $boundary = $symbols[0]['sourceBoundary'];
        self::assertSame(2, $boundary['contractVersion']);
        self::assertSame('nikic/php-parser', $boundary['parser']);
        self::assertNotEmpty($boundary['parserVersion']);
        self::assertSame(hash('sha256', $source), $boundary['sourceSha256']);
        self::assertSame("public function load() { return '订单😀'; }", substr($source, $boundary['byteStart'], $boundary['byteEndExclusive'] - $boundary['byteStart']));
    }

    public function testOldAstOnlyCallsCannotEmitBoundaryAndAbstractMethodsAreSignatureOnly(): void
    {
        $source = '<?php abstract class Orders { abstract public function load(); }';
        $ast = CompatiblePhpParser::create()->parse($source);
        $extractor = new AstFactExtractor('/unused');
        $oldFacts = new FactsDocument([]);
        $extractor->extractAstInto('orders.php', $ast, $oldFacts);
        $oldMethod = array_values(array_filter($oldFacts->symbols(), static fn(array $symbol) => $symbol['name'] === 'load'))[0];
        self::assertNull($oldMethod['sourceBoundary']);
        $facts = new FactsDocument([]);
        $extractor->extractAstInto('orders.php', $ast, $facts, $source);
        $method = array_values(array_filter($facts->symbols(), static fn(array $symbol) => $symbol['name'] === 'load'))[0];
        self::assertSame('SIGNATURE_ONLY', $method['sourceBoundary']['bodyState']);
    }
}
