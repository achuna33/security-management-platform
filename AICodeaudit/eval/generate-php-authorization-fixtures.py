#!/usr/bin/env python3
import argparse
import json
import os
from pathlib import Path
import subprocess
import zipfile


def sources():
    model = """<?php
namespace App\\Models;
use Illuminate\\Database\\Eloquent\\Model;
class Order extends Model {
    protected $table = 'orders';
    protected $connection = 'tenant-db';
}
"""
    controller = """<?php
namespace App\\Http\\Controllers;
use App\\Models\\Order;
class Orders {
    public function read($id, $tenant) {
        return Order::query()->where('id', $id)->first();
    }
    public function write($id, $tenant, $input) {
        return Order::where('id', $id)->where('tenant_id', $tenant)->update($input);
    }
}
"""
    routes = """<?php
use Illuminate\\Support\\Facades\\Route;
use App\\Http\\Controllers\\Orders;
Route::prefix('api')->middleware('auth')->group(function () {
    Route::get('/orders/{id}', [Orders::class, 'read'])->middleware('can:view,order');
    Route::post('/orders/{id}', [Orders::class, 'write']);
});
Route::prefix('internal')->scopeBindings()->group(function () {
    Route::get('/orders/{id}', [Orders::class, 'read']);
    Route::post('/orders/{id}', [Orders::class, 'write']);
});
"""
    base = {'composer.json': '{"require":{"laravel/framework":"^12.0"}}\n',
            'app/Models/Order.php': model, 'app/Http/Controllers/Orders.php': controller, 'routes/web.php': routes}
    def variant(**changes):
        return dict(base, **changes)
    return {
        'base': base,
        'object-fixed': variant(**{'app/Http/Controllers/Orders.php': controller.replace("where('id', $id)->first()", "where('id', $id)->where('owner_id', $tenant)->first()")}),
        'single': variant(**{'routes/web.php': routes[:routes.index("Route::prefix")] + "Route::get('/orders/{id}', [Orders::class, 'read']);\n"}),
        'coordinates': {path: ('<?php // 中文😀\r\n' + text[len('<?php\n'):].replace('\n', '\r\n')) if path.endswith('.php') else text for path, text in base.items()},
        'wrong-model-import': variant(**{'app/Models/Order.php': model.replace('Illuminate\\Database\\Eloquent\\Model', 'Other\\Model')}),
        'wrong-route-import': variant(**{'routes/web.php': routes.replace('Illuminate\\Support\\Facades\\Route', 'Other\\Route')}),
        'dynamic-path': variant(**{'routes/web.php': routes.replace("'/orders/{id}'", '$path')}),
        'query-alias': variant(**{'app/Http/Controllers/Orders.php': controller.replace("return Order::query()->where('id', $id)->first();", "$query = Order::query()->where('id', $id); return $query->first();")}),
        'or-predicate': variant(**{'app/Http/Controllers/Orders.php': controller.replace("where('tenant_id'", "orWhere('tenant_id'")}),
        'scope-bypass': variant(**{'app/Http/Controllers/Orders.php': controller.replace('Order::query()', 'Order::query()->withoutGlobalScopes()')}),
        'implicit-table': variant(**{'app/Models/Order.php': model.replace("    protected $table = 'orders';\n", '')}),
        'duplicate-model': variant(**{'app/Models/Duplicate.php': model}),
        'second-connection': variant(**{'app/Models/OtherOrder.php': model.replace('class Order', 'class OtherOrder').replace("'tenant-db'", "'other-db'"),
            'app/Http/Controllers/Orders.php': controller.replace('use App\\Models\\Order;', 'use App\\Models\\Order;\nuse App\\Models\\OtherOrder;').replace("return Order::where", "return OtherOrder::where")}),
        'nested-operation': variant(**{'app/Http/Controllers/Orders.php': controller.replace("return Order::query()->where('id', $id)->first();", "return (function () use ($id) { return Order::query()->where('id', $id)->first(); })();")}),
    }


def generate(output):
    root = Path(__file__).resolve().parents[2]
    output.mkdir(parents=True, exist_ok=False)
    environment = dict(os.environ)
    environment.pop('PHP_WORKER_CACHE_DIR', None)
    for variant, files in sources().items():
        directory = output / variant
        project = directory / 'project'
        for relative, text in files.items():
            path = project / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(text.encode('utf-8'))
        with zipfile.ZipFile(directory / 'source.zip', 'w', compression=zipfile.ZIP_STORED) as archive:
            for relative, text in sorted(files.items()):
                info = zipfile.ZipInfo(relative, date_time=(2026, 11, 18, 0, 0, 0))
                info.external_attr = 0o100644 << 16
                archive.writestr(info, text.encode('utf-8'))
        raw_path = directory / 'raw-worker-facts.json'
        subprocess.run(['php', str(root / 'AICodeaudit/php-analysis-worker/bin/php-analyze'), '--project', str(project),
                        '--output', str(raw_path), '--framework', 'laravel'], check=True, env=environment)
        facts = json.loads(raw_path.read_text())
        facts['project']['root'] = 'project'
        (directory / 'facts.json').write_text(json.dumps(facts, ensure_ascii=False, indent=2) + '\n')
        result = {'analysisRunId': 'actual-php-' + variant, 'state': 'COMPLETED', 'engine': 'PHP_SAST',
                  'facts': facts, 'businessRelationFacts': facts['businessRelationFacts']}
        (directory / 'worker-result.json').write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
        business = facts['businessRelationFacts']
        print(variant, 'resources=' + str(len(business['resources'])), 'operations=' + str(len(business['operations'])), 'routes=' + str(len(business['routes'])))


def main():
    parser = argparse.ArgumentParser(description='Generate controlled real PHP worker fixtures; does not execute audited PHP projects or live LLM calls.')
    parser.add_argument('--output', required=True, type=Path)
    arguments = parser.parse_args()
    try:
        generate(arguments.output.resolve())
    except FileExistsError:
        parser.exit(2, 'Output already exists; choose a new directory to preserve previous evidence.\n')


if __name__ == '__main__':
    main()
