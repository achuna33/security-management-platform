<?php

declare(strict_types=1);

namespace AICodeaudit\PhpAnalysisWorker\Tests;

use AICodeaudit\PhpAnalysisWorker\AnalysisPipeline;
use AICodeaudit\PhpAnalysisWorker\Authorization\LaravelAuthorizationExtractor;
use AICodeaudit\PhpAnalysisWorker\Server\FactsSharder;
use PHPUnit\Framework\TestCase;

final class LaravelAuthorizationTest extends TestCase
{
    private string $directory;
    private string|false $previousCache;

    protected function setUp(): void
    {
        $this->directory = sys_get_temp_dir() . '/php-authz-' . bin2hex(random_bytes(8)); mkdir($this->directory);
        $this->previousCache = getenv('PHP_WORKER_CACHE_DIR'); putenv('PHP_WORKER_CACHE_DIR');
    }

    protected function tearDown(): void
    {
        putenv($this->previousCache === false ? 'PHP_WORKER_CACHE_DIR' : 'PHP_WORKER_CACHE_DIR=' . $this->previousCache);
        $iterator = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($this->directory, \FilesystemIterator::SKIP_DOTS), \RecursiveIteratorIterator::CHILD_FIRST);
        foreach ($iterator as $entry) { $entry->isDir() ? rmdir($entry->getPathname()) : unlink($entry->getPathname()); }
        rmdir($this->directory);
    }

    public function testActualMultiFileParserFactsPreserveGroupsPredicatesAndSeparateSources(): void
    {
        $facts = $this->analyze(); $business = $facts['businessRelationFacts'];
        self::assertSame(LaravelAuthorizationExtractor::SCHEMA, $business['schemaVersion']); self::assertSame('PARTIAL', $business['completeness']);
        self::assertCount(1, $business['resources']); self::assertCount(2, $business['operations']); self::assertCount(4, $business['routes']);
        $resource = $business['resources'][0]; self::assertSame('App\\Models\\Order', $resource['modelFqcn']);
        self::assertSame('orders', $resource['table']); self::assertSame('tenant-db', $resource['connection']);
        self::assertSame('app/Models/Order.php', $resource['tableSource']['file']);
        $read = $business['operations'][0]; self::assertSame('first', $read['api']); self::assertCount(2, $read['predicates']);
        self::assertSame(['where', 'where'], array_column($read['predicates'], 'operator'));
        self::assertSame('app/Http/Controllers/Orders.php', $read['source']['file']); self::assertSame('app/Http/Controllers/Orders.php', $read['modelImportSource']['file']);
        self::assertSame('update', $business['operations'][1]['api']); self::assertNotNull($business['operations'][1]['dataSource']);
        self::assertSame(['/api/orders/{id}', '/api/orders/{id}', '/internal/orders/{id}', '/internal/orders/{id}'], array_column($business['routes'], 'path'));
        self::assertCount(2, $business['routes'][0]['middlewareSources']); self::assertCount(1, $business['routes'][2]['bindingSources']);
        self::assertSame('routes/web.php', $business['routes'][0]['source']['file']);
        self::assertSame($read['handlerRef'], $business['routes'][0]['handlerRef']);
        self::assertCount(4, $facts['routes']); self::assertSame('GET', $facts['routes'][0]['method']);
        self::assertSame('app/Http/Controllers/Orders.php', $facts['routes'][0]['file']);
        self::assertSame($business['routes'][0]['handlerRef'], $facts['routes'][0]['handlerLogicalId']);
        $this->verifySources($business);
    }

    public function testPredicatePairAndScopeBypassRemainActualSourcesNotASafetyDecision(): void
    {
        $first = $this->analyze()['businessRelationFacts'];
        $changed = str_replace("where('tenant_id', \$tenant)", "orWhere('tenant_id', \$tenant)", $this->controller());
        $changed = str_replace('Order::query()', 'Order::query()->withoutGlobalScopes()', $changed);
        $second = $this->analyze(['app/Http/Controllers/Orders.php' => $changed])['businessRelationFacts'];
        self::assertSame(['where', 'orWhere'], array_column($second['operations'][0]['predicates'], 'operator'));
        self::assertCount(1, $second['operations'][0]['scopeSources']);
        self::assertNotSame($first['operations'][0]['source']['sourceSha256'], $second['operations'][0]['source']['sourceSha256']);
        self::assertContains('GLOBAL_SCOPES_BINDING_AND_MODEL_EVENTS_UNRESOLVED', $second['discoveryDebts']);
        self::assertSame('PARTIAL', $second['completeness']); $this->verifySources($second);
    }

    public function testCacheAndActualShardsPreserveIdenticalNewFactsWithoutASecondParse(): void
    {
        putenv('PHP_WORKER_CACHE_DIR=' . $this->directory . '/cache');
        $first = $this->analyze(); $second = (new AnalysisPipeline())->run($this->directory, 'laravel');
        self::assertSame($first['businessRelationFacts'], $second['businessRelationFacts']); self::assertSame($first['routes'], $second['routes']);
        $shards = (new FactsSharder(1))->shard($second); self::assertNotNull($shards); self::assertGreaterThan(1, count($shards));
        self::assertSame($second['businessRelationFacts'], $shards[0]['businessRelationFacts']);
        foreach (array_slice($shards, 1) as $shard) { self::assertArrayNotHasKey('businessRelationFacts', $shard); }
        self::assertSame($second['businessRelationFacts'], FactsSharder::merge($shards)['businessRelationFacts']);
        foreach ([null, [], ['not-an-object']] as $value) {
            $invalid = $shards; $invalid[0]['businessRelationFacts'] = $value;
            try { FactsSharder::merge($invalid); self::fail('Invalid authorization shard payload was accepted'); }
            catch (\InvalidArgumentException $expected) { self::assertStringContainsString('业务事实', $expected->getMessage()); }
        }
        $shards[1]['businessRelationFacts'] = $shards[0]['businessRelationFacts'];
        $this->expectException(\InvalidArgumentException::class); FactsSharder::merge($shards);
    }

    public function testWrongImportsAndDynamicQueryVariablesDoNotBecomeEloquentOperations(): void
    {
        $wrong = str_replace('Illuminate\\Database\\Eloquent\\Model', 'Other\\Model', $this->model());
        $facts = $this->analyze(['app/Models/Order.php' => $wrong])['businessRelationFacts'];
        self::assertSame([], $facts['resources']); self::assertSame([], $facts['operations']);
        self::assertContains('OPERATION_MODEL_UNRESOLVED', $facts['discoveryDebts']);
        $alias = str_replace("return Order::query()->where('id', \$id)->where('tenant_id', \$tenant)->first();",
            "\$query = Order::query()->where('id', \$id); return \$query->first();", $this->controller());
        $facts = $this->analyze(['app/Http/Controllers/Orders.php' => $alias])['businessRelationFacts'];
        self::assertCount(1, $facts['operations']); self::assertContains('QUERY_RECEIVER_OR_ALIAS_UNRESOLVED', $facts['discoveryDebts']);
    }

    public function testDynamicAndUnsupportedRegistrationsRemainDebtAndLegacyInventory(): void
    {
        $routes = str_replace("Route::prefix('api')", "Route::prefix(\$prefix)", $this->routes());
        $facts = $this->analyze(['routes/web.php' => $routes]);
        self::assertCount(2, $facts['businessRelationFacts']['routes']);
        self::assertContains('DYNAMIC_ROUTE_PREFIX', $facts['businessRelationFacts']['discoveryDebts']);
        self::assertGreaterThanOrEqual(4, count($facts['routes']));
        $routes = str_replace('Illuminate\\Support\\Facades\\Route', 'Other\\Route', $this->routes());
        self::assertSame([], $this->analyze(['routes/web.php' => $routes])['businessRelationFacts']['routes']);
    }

    public function testUnicodeCrLfByteAndUtf16CoordinatesAreReproducible(): void
    {
        $controller = str_replace("<?php\n", "<?php // 中文😀\n", $this->controller());
        $controller = str_replace("return Order::query()", "\$label = '😀'; return Order::query()", $controller);
        $facts = $this->analyze(['app/Http/Controllers/Orders.php' => str_replace("\n", "\r\n", $controller)])['businessRelationFacts'];
        self::assertCount(2, $facts['operations']); $this->verifySources($facts);
    }

    public function testNestedOperationsDuplicateModelAndImplicitTablesDoNotGainProof(): void
    {
        $nested = str_replace('return Order::query()', 'return (function () use ($id, $tenant) { return Order::query()', $this->controller());
        $nested = str_replace("->first();", "->first(); })();", $nested);
        $facts = $this->analyze(['app/Http/Controllers/Orders.php' => $nested])['businessRelationFacts'];
        self::assertCount(1, $facts['operations']); self::assertContains('NESTED_OPERATION_UNRESOLVED', $facts['discoveryDebts']);
        $facts = $this->analyze(['app/Models/Duplicate.php' => $this->model()])['businessRelationFacts'];
        self::assertSame([], $facts['resources']); self::assertContains('MODEL_AMBIGUOUS_OR_RESOURCE_LIMIT', $facts['discoveryDebts']);
    }

    public function testIncrementalAndInvalidEncodingCannotClaimACompleteScope(): void
    {
        $this->analyze(); $facts = (new AnalysisPipeline())->run($this->directory, 'laravel', ['app/Http/Controllers/Orders.php']);
        self::assertContains('INCREMENTAL_FACTS_NOT_A_COMPLETE_SCOPE', $facts['businessRelationFacts']['discoveryDebts']);
        $bad = $this->controller() . "\n//\xff";
        $facts = $this->analyze(['app/Http/Controllers/Orders.php' => $bad])['businessRelationFacts'];
        self::assertSame([], $facts['operations']); self::assertContains('SOURCE_ENCODING_OR_SIZE_UNSUPPORTED', $facts['discoveryDebts']);
    }

    public function testUnsupportedConnectionsAndRouteBudgetsRemainExplicit(): void
    {
        foreach (['', '   ', str_repeat('x', 257)] as $connection) {
            $model = str_replace("'tenant-db'", "'" . $connection . "'", $this->model());
            $business = $this->analyze(['app/Models/Order.php' => $model])['businessRelationFacts'];
            self::assertSame([], $business['resources']); self::assertContains('MODEL_TABLE_OR_IMPORT_UNRESOLVED', $business['discoveryDebts']);
        }
        $routes = "<?php\nuse Illuminate\\Support\\Facades\\Route;\nuse App\\Http\\Controllers\\Orders;\n";
        for ($depth = 0; $depth < 7; $depth++) { $routes .= "Route::prefix('api')->group(function () {\n"; }
        $routes .= "Route::get('/orders/{id}', [Orders::class, 'read']);\n" . str_repeat("});\n", 7);
        $business = $this->analyze(['routes/web.php' => $routes])['businessRelationFacts'];
        self::assertSame([], $business['routes']); self::assertContains('GROUP_DEPTH_LIMIT', $business['discoveryDebts']);
    }

    public function testCachedCandidateBudgetCannotRetainAnApparentlyUniquePartialScope(): void
    {
        $extractor = new \AICodeaudit\PhpAnalysisWorker\Authorization\LaravelAuthorizationExtractor();
        $candidate = ['version' => $extractor::ADAPTER, 'models' => [], 'methods' => [], 'routes' => [], 'debts' => []];
        $extractor->add($candidate);
        $work = new \ReflectionProperty($extractor, 'candidateWork'); $work->setValue($extractor, 2000000);
        $extractor->add($candidate); $extractor->add($candidate);
        $business = $extractor->finish([]);
        self::assertSame([], $business['resources']); self::assertSame([], $business['operations']); self::assertSame([], $business['routes']);
        self::assertContains('CANDIDATE_SCOPE_BUDGET', $business['discoveryDebts']);
    }

    public function testInheritedRouteSourceListsCannotExceedTheWireContract(): void
    {
        $chain = str_repeat("->middleware('auth')", 70);
        $routes = "<?php\nuse Illuminate\\Support\\Facades\\Route;\nuse App\\Http\\Controllers\\Orders;\n"
            . "Route::prefix('api')" . $chain . "->group(function () {\nRoute::prefix('nested')" . $chain
            . "->group(function () {\nRoute::get('/orders/{id}', [Orders::class, 'read']);\n});\n});\n";
        $business = $this->analyze(['routes/web.php' => $routes])['businessRelationFacts'];
        self::assertSame([], $business['routes']); self::assertContains('ROUTE_SOURCE_LIST_LIMIT', $business['discoveryDebts']);
    }

    public function testUnsupportedSourceExtensionsDoNotProduceAnInvalidAuthorizationDocument(): void
    {
        $parser = (new \PhpParser\ParserFactory())->createForNewestSupportedVersion();
        $extractor = new LaravelAuthorizationExtractor();
        $candidate = $extractor->collect('app/Models/Order.PHP', $parser->parse($this->model()), $this->model());
        self::assertSame([], $candidate['models']); self::assertContains('SOURCE_EXTENSION_UNSUPPORTED', $candidate['debts']);
    }

    public function testAsynchronousServerResultPreservesTheCliAuthorizationPayload(): void
    {
        $facts = $this->analyze();
        $store = new \AICodeaudit\PhpAnalysisWorker\Server\RunStore($this->directory . '/runs');
        $router = new \AICodeaudit\PhpAnalysisWorker\Server\ServerRouter(new AnalysisPipeline(), $store);
        [$status] = $router->handle('POST', '/worker/v2/analysis-runs', ['analysisRunId' => 'php-authz-native',
            'engine' => 'PHP_SAST', 'artifactPath' => $this->directory]);
        self::assertSame(202, $status);
        $completed = false;
        for ($attempt = 0; $attempt < 100; $attempt++) {
            [$status, $body] = $router->handle('GET', '/worker/v2/analysis-runs/php-authz-native', null);
            if ($status === 200 && ($body['state'] ?? '') === 'COMPLETED') { $completed = true; break; }
            if (($body['state'] ?? '') === 'FAILED') { self::fail(json_encode($body, JSON_THROW_ON_ERROR)); }
            usleep(100000);
        }
        self::assertTrue($completed);
        [$status, $body] = $router->handle('GET', '/worker/v2/analysis-runs/php-authz-native/result', null);
        self::assertSame(200, $status); self::assertSame($facts['businessRelationFacts'], $body['facts']['businessRelationFacts']);
        self::assertSame($facts['routes'], $body['facts']['routes']);
    }

    public function testRealHttpShardsRetainOnlyTheAuthoritativeAuthorizationPayload(): void
    {
        $extras = [];
        for ($index = 0; $index < 12; $index++) { $extras['extra/file' . $index . '.php'] = '<?php function extra' . $index . '() { return 1; }'; }
        $facts = $this->analyze($extras);
        $socket = stream_socket_server('tcp://127.0.0.1:0'); self::assertIsResource($socket);
        $address = stream_socket_get_name($socket, false); fclose($socket);
        $process = proc_open([PHP_BINARY, '-S', $address, dirname(__DIR__) . '/bin/php-server'],
            [0 => ['pipe', 'r'], 1 => ['file', $this->directory . '/http.log', 'a'], 2 => ['file', $this->directory . '/http.log', 'a']], $pipes);
        self::assertIsResource($process);
        $runId = 'php-authz-http-' . bin2hex(random_bytes(8));
        $path = '/worker/v2/analysis-runs/' . $runId;
        $request = static function (string $method, string $endpoint, ?array $body = null) use ($address): array {
            $context = stream_context_create(['http' => ['method' => $method, 'ignore_errors' => true, 'timeout' => 5,
                'header' => "Content-Type: application/json\r\n", 'content' => $body === null ? '' : json_encode($body, JSON_THROW_ON_ERROR)]]);
            $raw = file_get_contents('http://' . $address . $endpoint, false, $context); self::assertNotFalse($raw);
            preg_match('/\s(\d{3})\s/', $http_response_header[0] ?? '', $matches);
            return [(int) ($matches[1] ?? 0), json_decode($raw, true, flags: JSON_THROW_ON_ERROR)];
        };
        try {
            $ready = false;
            for ($attempt = 0; $attempt < 50; $attempt++) {
                $probe = @stream_socket_client('tcp://' . $address, $errorNumber, $errorText, 0.1);
                if (is_resource($probe)) { fclose($probe); $ready = true; break; }
                usleep(100000);
            }
            self::assertTrue($ready);
            [$status] = $request('POST', '/worker/v2/analysis-runs', ['analysisRunId' => $runId, 'engine' => 'PHP_SAST',
                'artifactPath' => $this->directory, 'analyzerOptions' => ['factsSharding' => ['enabled' => true, 'targetShardFiles' => 10]]]);
            self::assertSame(202, $status);
            $completed = false;
            for ($attempt = 0; $attempt < 100; $attempt++) {
                [$status, $body] = $request('GET', $path);
                if ($status === 200 && ($body['state'] ?? '') === 'COMPLETED') { $completed = true; break; }
                if (($body['state'] ?? '') === 'FAILED') { self::fail(json_encode($body, JSON_THROW_ON_ERROR)); }
                usleep(100000);
            }
            self::assertTrue($completed);
            [$status, $body] = $request('GET', $path . '/result'); self::assertSame(200, $status);
            self::assertGreaterThan(1, $body['factsShards']['count']); $shards = [];
            for ($index = 0; $index < $body['factsShards']['count']; $index++) {
                [$status, $shard] = $request('GET', $path . '/shards/' . $index); self::assertSame(200, $status);
                self::assertSame($index === 0, array_key_exists('businessRelationFacts', $shard)); $shards[] = $shard;
            }
            $merged = FactsSharder::merge($shards);
            self::assertSame($facts['businessRelationFacts'], $merged['businessRelationFacts']);
            self::assertCount(count($facts['routes']), $merged['routes']);
        } finally {
            fclose($pipes[0]); proc_terminate($process); proc_close($process);
            foreach (glob(sys_get_temp_dir() . '/aicodeaudit-php-worker-runs/' . $runId . '*.json') ?: [] as $file) { unlink($file); }
        }
    }

    private function analyze(array $overrides = []): array
    {
        $files = array_replace(['composer.json' => '{"require":{"laravel/framework":"^12.0"}}',
            'app/Models/Order.php' => $this->model(), 'app/Http/Controllers/Orders.php' => $this->controller(), 'routes/web.php' => $this->routes()], $overrides);
        foreach ($files as $file => $content) {
            $path = $this->directory . '/' . $file;
            if (!is_dir(dirname($path))) { mkdir(dirname($path), 0777, true); }
            file_put_contents($path, $content);
        }
        return (new AnalysisPipeline())->run($this->directory, 'laravel');
    }

    private function model(): string
    {
        return <<<'PHP'
<?php
namespace App\Models;
use Illuminate\Database\Eloquent\Model;
class Order extends Model {
    protected $table = 'orders';
    protected $connection = 'tenant-db';
}
PHP;
    }

    private function controller(): string
    {
        return <<<'PHP'
<?php
namespace App\Http\Controllers;
use App\Models\Order;
class Orders {
    public function read($id, $tenant) {
        return Order::query()->where('id', $id)->where('tenant_id', $tenant)->first();
    }
    public function write($id, $input) {
        return Order::where('id', $id)->update($input);
    }
}
PHP;
    }

    private function routes(): string
    {
        return <<<'PHP'
<?php
use Illuminate\Support\Facades\Route;
use App\Http\Controllers\Orders;
Route::prefix('api')->middleware('auth')->group(function () {
    Route::get('/orders/{id}', [Orders::class, 'read'])->middleware('can:view,order');
    Route::post('/orders/{id}', [Orders::class, 'write']);
});
Route::prefix('internal')->scopeBindings()->group(function () {
    Route::get('/orders/{id}', [Orders::class, 'read']);
    Route::post('/orders/{id}', [Orders::class, 'write']);
});
PHP;
    }

    private function verifySources(mixed $value): void
    {
        if (!is_array($value)) { return; }
        if (isset($value['byteStart'], $value['byteEndExclusive'], $value['sourceSha256'])) {
            $source = file_get_contents($this->directory . '/' . $value['file']);
            self::assertSame(hash('sha256', $source), $value['sourceSha256']);
            self::assertGreaterThan($value['byteStart'], $value['byteEndExclusive']); self::assertLessThanOrEqual(strlen($source), $value['byteEndExclusive']);
            foreach ([['byteStart', 'line', 'column'], ['byteEndExclusive', 'endLine', 'endColumnExclusive']] as [$offset, $line, $column]) {
                $prefix = substr($source, 0, $value[$offset]); $newline = strrpos($prefix, "\n");
                $tail = $newline === false ? $prefix : substr($prefix, $newline + 1);
                self::assertSame(substr_count($prefix, "\n") + 1, $value[$line]);
                self::assertSame(intdiv(strlen(iconv('UTF-8', 'UTF-16LE', $tail)), 2) + 1, $value[$column]);
            }
        }
        foreach ($value as $nested) { $this->verifySources($nested); }
    }
}
