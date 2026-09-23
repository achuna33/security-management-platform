<?php

declare(strict_types=1);

namespace AICodeaudit\PhpAnalysisWorker\Tests;

use AICodeaudit\PhpAnalysisWorker\Inspect\InspectService;
use AICodeaudit\PhpAnalysisWorker\Server\ServerRouter;
use PHPUnit\Framework\TestCase;

/**
 * inspect.*（结构树/语法树/调用链路/属性图）单测：服务层语义 + HTTP 路由契约。
 */
final class InspectServiceTest extends TestCase
{
    private const SAMPLE = <<<'PHP'
<?php
namespace App;

use App\Db\UserRepo;

class UserController
{
    private UserRepo $repo;

    public function index(): array
    {
        $rows = $this->repo->findActive();
        return ['ok' => $rows, 'n' => strlen('x')];
    }

    public function show(int $id): array
    {
        return $this->index();
    }
}

function helper(): int
{
    return 42;
}
PHP;

    private InspectService $service;

    protected function setUp(): void
    {
        $this->service = new InspectService();
    }

    public function testAstDumpRendersCompactTreeWithNamesAndLines(): void
    {
        $body = $this->service->astDump('src/Controller/UserController.php', self::SAMPLE);
        self::assertFalse($body['parseError']);
        self::assertSame('php', $body['language']);
        self::assertStringContainsString('Stmt_Class class UserController', $body['astText']);
        self::assertStringContainsString('Stmt_ClassMethod name=index', $body['astText']);
        self::assertStringContainsString('Expr_MethodCall method=findActive on=$this->repo', $body['astText']);
        self::assertStringContainsString('(line ', $body['astText']);
    }

    public function testSyntaxTreeRendersPropertyLabelsAndScalarLeaves(): void
    {
        $body = $this->service->syntaxTree('UserController.php', self::SAMPLE);
        self::assertFalse($body['parseError']);
        self::assertStringContainsString('├─ ', $body['astText']);
        self::assertStringContainsString('name:', $body['astText']);
        self::assertStringContainsString('Scalar_String', $body['astText']);
    }

    public function testCallGraphResolvesSameFileMethodsAndCollectsExternalCalls(): void
    {
        $body = $this->service->callGraph('UserController.php', self::SAMPLE);
        self::assertFalse($body['parseError']);

        $ids = array_column($body['nodes'], 'id');
        self::assertContains('m:app\usercontroller::index', $ids);
        self::assertContains('m:app\usercontroller::show', $ids);
        self::assertContains('fn:helper', $ids);

        // show() -> index() 为文件内解析边
        $edges = array_column($body['edges'], null);
        $resolved = array_filter($edges, static fn (array $e): bool =>
            $e['from'] === 'm:app\usercontroller::show' && $e['to'] === 'm:app\usercontroller::index');
        self::assertNotEmpty($resolved);

        // strlen()/findActive() 落为 external 节点
        $names = array_column($body['nodes'], 'name');
        self::assertContains('strlen()', $names);
        self::assertContains('->findActive()', $names);
        self::assertStringContainsString('digraph', $body['dotText']);
    }

    public function testCpgBuildsContainAndCallsEdges(): void
    {
        $body = $this->service->cpg('UserController.php', self::SAMPLE);
        self::assertFalse($body['parseError']);
        $types = array_column($body['nodes'], 'type');
        self::assertContains('File', $types);
        self::assertContains('Class', $types);
        self::assertContains('Method', $types);
        self::assertContains('CallSite', $types);

        $edgeTypes = array_unique(array_column($body['edges'], 'type'));
        self::assertContains('CONTAINS', $edgeTypes);
        self::assertSame(count($body['nodes']), $body['nodeCount']);
    }

    public function testParseErrorReturnsInBand(): void
    {
        $body = $this->service->astDump('broken.php', '<?php function ( {');
        self::assertTrue($body['parseError']);
        self::assertStringContainsString('PHP 解析失败', $body['astText']);
    }

    public function testPhp7CurlyBraceOffsetIsNotParseError(): void
    {
        $source = <<<'PHP'
<?php
class Query
{
    public function seq($value, $num)
    {
        return (ord($value{0}) % $num) + 1;
    }
}
PHP;
        $body = $this->service->astDump('Query.php', $source);
        self::assertFalse($body['parseError']);
        self::assertStringNotContainsString('PHP 解析失败', $body['astText']);
    }

    public function testForwardDeclaredMethodResolvesViaTwoPassIndex(): void
    {
        // 先调用、后声明：$this->helper() 在 helper() 声明之前 —— 两遍索引必须解析成功
        $source = <<<'PHP'
<?php
class Demo
{
    public function run(): void
    {
        $this->helper();
        self::late();
    }
    public function helper(): void {}
    public function late(): void {}
}
PHP;
        $body = $this->service->callGraph('Demo.php', $source);
        self::assertFalse($body['parseError']);
        $names = array_column($body['nodes'], 'name');
        self::assertNotContains('->helper()', $names, '前向引用 $this->helper() 应解析为文件内方法而非外部节点');
        self::assertNotContains('self::late()', $names, '前向引用 self::late() 应解析为文件内方法而非外部节点');
        $edges = array_column($body['edges'], null);
        $toHelper = array_filter($edges, static fn (array $e): bool => $e['to'] === 'm:demo::helper');
        $toLate = array_filter($edges, static fn (array $e): bool => $e['to'] === 'm:demo::late');
        self::assertNotEmpty($toHelper);
        self::assertNotEmpty($toLate);
    }

    public function testRouterInspectRoutesAndCapabilities(): void
    {
        $router = new ServerRouter();

        [$status, $caps] = $router->handle('GET', '/worker/v2/capabilities', null);
        self::assertSame(200, $status);
        $ids = array_column($caps['capabilities'], 'id');
        self::assertContains('inspect.ast', $ids);
        self::assertContains('inspect.syntax_tree', $ids);
        self::assertContains('inspect.call_graph', $ids);
        self::assertContains('inspect.cpg', $ids);

        [$status2, $ast] = $router->handle('POST', '/worker/v2/inspect/ast', [
            'entryName' => 'a.php',
            'sourceText' => '<?php echo 1;',
        ]);
        self::assertSame(200, $status2);
        self::assertFalse($ast['parseError']);

        [$status3, $err] = $router->handle('POST', '/worker/v2/inspect/call-graph', ['entryName' => 'a.php']);
        self::assertSame(400, $status3);
        self::assertSame('VALIDATION_FAILED', $err['errorCode']);

        [$status4] = $router->handle('GET', '/worker/v2/inspect/ast', null);
        self::assertSame(405, $status4);
    }
}
