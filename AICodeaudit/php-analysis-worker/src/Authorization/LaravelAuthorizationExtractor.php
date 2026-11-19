<?php

declare(strict_types=1);

namespace AICodeaudit\PhpAnalysisWorker\Authorization;

use PhpParser\Node;

final class LaravelAuthorizationExtractor
{
    public const SCHEMA = 'php-laravel-eloquent-facts/1';
    public const ADAPTER = 'php-laravel-eloquent/1';
    private const ROUTE = 'Illuminate\\Support\\Facades\\Route';
    private const MODEL = 'Illuminate\\Database\\Eloquent\\Model';
    private const TERMINALS = ['get', 'first', 'firstOrFail', 'find', 'findOrFail', 'count', 'update', 'delete', 'create'];
    private array $files = [];
    private array $debts = [];
    private int $work = 0;
    private int $coordinateWork = 0;
    private string $file = '';
    private string $code = '';
    private string $hash = '';
    private array $ranges = [];
    private int $candidateWork = 0;
    private int $candidateBytes = 0;
    private bool $candidateLimit = false;

    public function collect(string $file, array $ast, string $code): array
    {
        $this->file = $file; $this->code = $code; $this->hash = hash('sha256', $code); $this->ranges = [];
        $result = ['version' => self::ADAPTER, 'models' => [], 'methods' => [], 'routes' => [], 'debts' => []];
        if (!str_ends_with($file, '.php')) { $result['debts'][] = 'SOURCE_EXTENSION_UNSUPPORTED'; return $result; }
        if (strlen($code) > 2097152 || strlen($file) > 1024 || preg_match('//u', $code) !== 1) {
            $result['debts'][] = 'SOURCE_ENCODING_OR_SIZE_UNSUPPORTED'; return $result;
        }
        try {
            $this->statements($ast, '', [], $result, ['prefix' => '', 'groups' => [], 'middleware' => [], 'binding' => []], 0);
        } catch (\LengthException $limit) {
            $result['debts'][] = $limit->getMessage();
        }
        return $result;
    }

    public function add(array $candidates): void
    {
        if ($this->candidateLimit) { return; }
        if (($candidates['version'] ?? null) !== self::ADAPTER) {
            $this->gap('CACHE_CANDIDATES_VERSION_UNSUPPORTED'); return;
        }
        if (count($this->files) >= 20000 || !$this->chargeCandidates($candidates)) {
            $this->candidateLimit = true; $this->files = []; $this->gap('CANDIDATE_SCOPE_BUDGET'); return;
        }
        $this->files[] = $candidates;
    }

    public function gap(string $reason): void
    {
        if (count($this->debts) < 499) { $this->debts[$reason] = true; }
        else { $this->debts['DISCOVERY_DEBT_LIMIT'] = true; }
    }

    public function finish(array $symbols, bool $incremental = false): array
    {
        $result = ['schemaVersion' => self::SCHEMA, 'adapterVersion' => self::ADAPTER, 'completeness' => 'PARTIAL',
            'resources' => [], 'operations' => [], 'routes' => [], 'discoveryDebts' => []];
        $this->gap('RUNTIME_INSTANCE_PRINCIPAL_TENANT_POLICY_AND_CONTROL_EFFECT_UNRESOLVED');
        $this->gap('GLOBAL_SCOPES_BINDING_AND_MODEL_EVENTS_UNRESOLVED');
        $this->gap('FRAMEWORK_VERSION_AND_BOOTSTRAP_UNRESOLVED');
        if ($incremental) { $this->gap('INCREMENTAL_FACTS_NOT_A_COMPLETE_SCOPE'); }
        if ($this->candidateLimit || count($symbols) > 100000) {
            if (count($symbols) > 100000) { $this->gap('SYMBOL_SCOPE_BUDGET'); }
            $result['discoveryDebts'] = array_keys($this->debts); sort($result['discoveryDebts']); return $result;
        }
        $models = []; $methods = []; $routes = []; $byFqcn = [];
        foreach ($symbols as $symbol) {
            if (($symbol['kind'] ?? null) === 'method' && isset($symbol['fqcn'], $symbol['logicalId'])) {
                $byFqcn[strtolower($symbol['fqcn'])][] = $symbol;
            }
        }
        foreach ($this->files as $file) {
            foreach ($file['debts'] as $debt) { $this->gap($debt); }
            foreach ($file['models'] as $model) { $models[strtolower($model['modelFqcn'])][] = $model; }
            foreach ($file['methods'] as $method) { $methods[strtolower($method['fqcn'])][] = $method; }
            foreach ($file['routes'] as $route) {
                if (count($routes) < 5000) { $routes[] = $route; } else { $this->gap('ROUTE_LIMIT'); }
            }
        }
        $resourceByModel = [];
        foreach ($models as $key => $candidates) {
            if (count($candidates) !== 1 || count($result['resources']) >= 4096) { $this->gap('MODEL_AMBIGUOUS_OR_RESOURCE_LIMIT'); continue; }
            $resource = $candidates[0];
            $resource['resourceId'] = self::id('php-eloquent:', [$resource['modelFqcn'], $resource['declarationSource']]);
            $resourceByModel[$key] = $resource; $result['resources'][] = $resource;
        }
        $resolved = [];
        foreach ($methods as $key => $candidates) {
            if (count($candidates) !== 1 || count($byFqcn[$key] ?? []) !== 1) { $this->gap('HANDLER_SYMBOL_AMBIGUOUS'); continue; }
            $method = $candidates[0]; $symbol = $byFqcn[$key][0];
            if (!is_string($symbol['logicalId']) || trim($symbol['logicalId']) === '' || strlen($symbol['logicalId']) > 2048) {
                $this->gap('HANDLER_ID_UNSUPPORTED'); continue;
            }
            $boundary = $symbol['sourceBoundary'] ?? [];
            if (($boundary['file'] ?? null) !== $method['source']['file'] || ($boundary['byteStart'] ?? null) !== $method['source']['byteStart']
                || ($boundary['byteEndExclusive'] ?? null) !== $method['source']['byteEndExclusive'] || ($boundary['sourceSha256'] ?? null) !== $method['source']['sourceSha256']) {
                $this->gap('HANDLER_BOUNDARY_MISMATCH'); continue;
            }
            $resolved[$key] = ['handlerRef' => $symbol['logicalId'], 'handlerName' => $method['name'],
                'handlerLine' => $method['line'], 'handlerSource' => $method['source']];
            foreach ($method['operations'] as $operation) {
                $resource = $resourceByModel[strtolower($operation['modelFqcn'])] ?? null;
                if ($resource === null) { $this->gap('OPERATION_MODEL_UNRESOLVED'); continue; }
                if (count($result['operations']) >= 10000) { $this->gap('OPERATION_LIMIT'); break; }
                unset($operation['modelFqcn']); $operation['resourceId'] = $resource['resourceId'];
                $operation = array_merge($operation, $resolved[$key]);
                $operation['operationId'] = self::id('php-eloquent-op:', [$operation['handlerRef'], $operation['source']]);
                $operation['relationship'] = 'WORKER_REPORTED_ELOQUENT_CHAIN_NOT_OBJECT_OR_POLICY_PROOF';
                $result['operations'][] = $operation;
            }
        }
        foreach ($routes as $route) {
            $handler = $resolved[strtolower($route['handlerFqcn'])] ?? null;
            if ($handler === null) { $this->gap('ROUTE_HANDLER_UNRESOLVED'); continue; }
            unset($route['handlerFqcn']); $route = array_merge($route, $handler);
            $route['file'] = $handler['handlerSource']['file'];
            $route['routeId'] = self::id('php-route:', [$route['method'], $route['path'], $route['source'], $route['groupSources'], $handler['handlerRef']]);
            $route['resolution'] = 'WORKER_REPORTED_STATIC_REGISTRATION_NOT_MIDDLEWARE_OR_BINDING_EFFECT';
            $result['routes'][] = $route;
        }
        $references = 0;
        if (!$this->sourceBudget($result, $references)) {
            $result['resources'] = []; $result['operations'] = []; $result['routes'] = []; $this->gap('OUTPUT_SOURCE_REFERENCE_BUDGET');
        }
        $result['discoveryDebts'] = array_keys($this->debts); sort($result['discoveryDebts']); return $result;
    }

    public static function entryRoutes(array $facts): array
    {
        $result = [];
        foreach ($facts['routes'] as $route) {
            $result[] = ['framework' => 'LARAVEL', 'method' => $route['method'], 'path' => $route['path'],
                'handlerLogicalId' => $route['handlerRef'], 'file' => $route['file'], 'line' => $route['handlerLine'],
                'registrationFile' => $route['source']['file'], 'registrationLine' => $route['source']['line'],
                'authorizationRouteId' => $route['routeId'], 'authorizationContract' => self::ADAPTER];
        }
        return $result;
    }

    private function statements(array $statements, string $namespace, array $imports, array &$result, array $group, int $depth): void
    {
        if ($depth > 6) { $result['debts'][] = 'GROUP_DEPTH_LIMIT'; return; }
        foreach ($statements as $statement) {
            $this->charge();
            if ($statement instanceof Node\Stmt\Namespace_) {
                $this->statements($statement->stmts, $statement->name?->toString() ?? '', [], $result, $group, $depth); continue;
            }
            if ($statement instanceof Node\Stmt\Use_ && $statement->type === Node\Stmt\Use_::TYPE_NORMAL) {
                foreach ($statement->uses as $use) {
                    $alias = strtolower($use->getAlias()->toString());
                    if (array_key_exists($alias, $imports)) { $imports[$alias] = null; $result['debts'][] = 'IMPORT_AMBIGUOUS'; }
                    else { $imports[$alias] = ['name' => $use->name->toString(), 'source' => $this->source($statement)]; }
                }
                continue;
            }
            if ($statement instanceof Node\Stmt\GroupUse) { $result['debts'][] = 'GROUP_IMPORT_UNSUPPORTED'; continue; }
            if ($statement instanceof Node\Stmt\Class_ && $statement->name !== null) {
                $class = ltrim($namespace . '\\' . $statement->name->toString(), '\\');
                if (strlen($class) > 2048) { $result['debts'][] = 'CLASS_NAME_LIMIT'; continue; }
                if (strcasecmp($this->name($statement->extends, $namespace, $imports) ?? '', self::MODEL) === 0) {
                    $modelImport = $this->importSource($statement->extends, $imports);
                    $table = null; $tableSource = null; $connection = null; $connectionSource = null; $properties = [];
                    foreach ($statement->stmts as $member) {
                        if ($member instanceof Node\Stmt\TraitUse) { $result['debts'][] = 'MODEL_TRAITS_UNRESOLVED'; }
                        if (!$member instanceof Node\Stmt\Property) { continue; }
                        foreach ($member->props as $property) {
                            $propertyName = $property->name->toString();
                            if (!in_array($propertyName, ['table', 'connection'], true)) { continue; }
                            if (isset($properties[$propertyName]) || !$property->default instanceof Node\Scalar\String_) { $properties[$propertyName] = false; continue; }
                            $properties[$propertyName] = true;
                            if ($propertyName === 'table') { $table = $property->default->value; $tableSource = $this->source($member); }
                            else { $connection = $property->default->value; $connectionSource = $this->source($member); }
                        }
                    }
                    if ($modelImport !== null && $table !== null && trim($table) !== '' && strlen($table) <= 256 && ($properties['table'] ?? false)
                        && ($connection === null || (trim($connection) !== '' && strlen($connection) <= 256))
                        && (!array_key_exists('connection', $properties) || $properties['connection'])) {
                        $result['models'][] = ['modelFqcn' => $class, 'table' => $table, 'connection' => $connection,
                            'declarationSource' => $this->source($statement), 'tableSource' => $tableSource,
                            'connectionSource' => $connectionSource, 'modelImportSource' => $modelImport];
                    } else { $result['debts'][] = 'MODEL_TABLE_OR_IMPORT_UNRESOLVED'; }
                }
                foreach ($statement->getMethods() as $method) {
                    if ($method->stmts === null || $method->isStatic()) { continue; }
                    $operations = []; $this->expressions($method->stmts, $namespace, $imports, $operations, $result);
                    $result['methods'][] = ['fqcn' => $class . '::' . $method->name->toString(), 'name' => $method->name->toString(),
                        'line' => $method->getStartLine(), 'source' => $this->source($method), 'operations' => $operations];
                }
                continue;
            }
            if ($statement instanceof Node\Stmt\Expression) {
                $this->route($statement->expr, $namespace, $imports, $result, $group, $depth); continue;
            }
            if (!$statement instanceof Node\Stmt\Declare_ && !$statement instanceof Node\Stmt\Nop) { $result['debts'][] = 'DYNAMIC_OR_NESTED_REGISTRATION_UNRESOLVED'; }
        }
    }

    private function route(Node $expression, string $namespace, array $imports, array &$result, array $group, int $depth): void
    {
        $chain = $this->chain($expression);
        if ($chain === null) { return; }
        [$root, $calls] = $chain;
        if (strcasecmp($this->name($root->class, $namespace, $imports) ?? '', self::ROUTE) !== 0) { return; }
        $facade = $this->importSource($root->class, $imports);
        if ($facade === null) { $result['debts'][] = 'ROUTE_IMPORT_UNRESOLVED'; return; }
        $registration = null; $groupCall = null; $local = $group;
        foreach ($calls as $call) {
            $this->charge(); $name = $call->name instanceof Node\Identifier ? $call->name->toString() : '';
            $args = $this->arguments($call);
            if ($args === null) { $result['debts'][] = 'ROUTE_ARGUMENTS_UNSUPPORTED'; return; }
            if (in_array($name, ['get', 'post', 'put', 'patch', 'delete', 'head', 'options'], true)) {
                if ($registration !== null || count($args) !== 2) { $result['debts'][] = 'ROUTE_REGISTRATION_UNSUPPORTED'; return; }
                $registration = $call;
            } elseif ($name === 'prefix') {
                if (count($args) !== 1 || !$args[0] instanceof Node\Scalar\String_) { $result['debts'][] = 'DYNAMIC_ROUTE_PREFIX'; return; }
                $local['prefix'] .= '/' . trim($args[0]->value, '/'); $local['groups'][] = $this->source($call);
            } elseif ($name === 'middleware' || $name === 'can' || $name === 'withoutMiddleware') {
                $local['middleware'][] = $this->source($call);
            } elseif ($name === 'scopeBindings' || $name === 'withoutScopedBindings') {
                $local['binding'][] = $this->source($call);
            } elseif ($name === 'group') { $groupCall = $call;
            } elseif ($name !== 'name') { $result['debts'][] = 'ROUTE_CHAIN_UNSUPPORTED'; return; }
        }
        if ($groupCall !== null) {
            $args = $this->arguments($groupCall);
            if ($registration !== null || count($args) !== 1 || !$args[0] instanceof Node\Expr\Closure || $args[0]->params !== [] || $args[0]->uses !== []) {
                $result['debts'][] = 'DYNAMIC_ROUTE_GROUP'; return;
            }
            $local['groups'][] = $this->source($groupCall);
            $this->statements($args[0]->stmts, $namespace, $imports, $result, $local, $depth + 1); return;
        }
        if (count($local['groups']) > 128 || count($local['middleware']) > 128 || count($local['binding']) > 128) {
            $result['debts'][] = 'ROUTE_SOURCE_LIST_LIMIT'; return;
        }
        if ($registration === null) { $result['debts'][] = 'ROUTE_REGISTRATION_UNRESOLVED'; return; }
        $args = $this->arguments($registration);
        if (!$args[0] instanceof Node\Scalar\String_ || !$args[1] instanceof Node\Expr\Array_ || count($args[1]->items) !== 2) {
            $result['debts'][] = 'ROUTE_ACTION_OR_PATH_UNSUPPORTED'; return;
        }
        $items = $args[1]->items;
        if ($items[0] === null || $items[1] === null || $items[0]->unpack || $items[1]->unpack || $items[0]->key !== null || $items[1]->key !== null
            || !$items[0]->value instanceof Node\Expr\ClassConstFetch || !$items[0]->value->name instanceof Node\Identifier
            || strtolower($items[0]->value->name->toString()) !== 'class' || !$items[1]->value instanceof Node\Scalar\String_) {
            $result['debts'][] = 'ROUTE_ACTION_UNSUPPORTED'; return;
        }
        $class = $this->name($items[0]->value->class, $namespace, $imports);
        if ($class === null || $items[1]->value->value === '') { $result['debts'][] = 'ROUTE_HANDLER_UNRESOLVED'; return; }
        $path = '/' . trim($local['prefix'] . '/' . ltrim($args[0]->value, '/'), '/');
        if (strlen($path) > 2048 || count($result['routes']) >= 5000) { $result['debts'][] = 'ROUTE_LIMIT'; return; }
        $result['routes'][] = ['handlerFqcn' => $class . '::' . $items[1]->value->value,
            'method' => strtoupper($registration->name->toString()), 'path' => $path, 'source' => $this->source($registration),
            'facadeImportSource' => $facade, 'groupSources' => $local['groups'], 'middlewareSources' => $local['middleware'], 'bindingSources' => $local['binding']];
    }

    private function expressions(mixed $value, string $namespace, array $imports, array &$operations, array &$result, int $depth = 0): void
    {
        $this->charge();
        if ($depth > 128) { $result['debts'][] = 'EXPRESSION_DEPTH_LIMIT'; return; }
        if (is_array($value)) { foreach ($value as $child) { $this->expressions($child, $namespace, $imports, $operations, $result, $depth + 1); } return; }
        if (!$value instanceof Node) { return; }
        if ($value instanceof Node\Expr\Closure || $value instanceof Node\Expr\ArrowFunction || $value instanceof Node\Stmt\Class_ || $value instanceof Node\Stmt\Function_) {
            $result['debts'][] = 'NESTED_OPERATION_UNRESOLVED'; return;
        }
        $chain = $this->chain($value);
        if (($value instanceof Node\Expr\MethodCall || $value instanceof Node\Expr\NullsafeMethodCall) && $value->name instanceof Node\Identifier
            && in_array($value->name->toString(), self::TERMINALS, true) && $chain === null) { $result['debts'][] = 'QUERY_RECEIVER_OR_ALIAS_UNRESOLVED'; }
        if ($chain !== null && $value->name instanceof Node\Identifier && in_array($value->name->toString(), self::TERMINALS, true)) {
            [$root, $calls] = $chain; $model = $this->name($root->class, $namespace, $imports); $import = $this->importSource($root->class, $imports);
            if ($model !== null && $import !== null && $model !== self::ROUTE) {
                $predicates = []; $scopes = []; $valid = true;
                foreach ($calls as $index => $call) {
                    $name = $call->name instanceof Node\Identifier ? $call->name->toString() : ''; $args = $this->arguments($call);
                    if ($args === null) { $valid = false; break; }
                    if ($index === count($calls) - 1) { continue; }
                    if ($name === 'query' && $index === 0 && $args === []) { continue; }
                    if (in_array($name, ['where', 'orWhere', 'whereKey'], true)) {
                        if (count($args) < 1 || count($args) > 3 || count($predicates) >= 128) { $valid = false; break; }
                        $predicates[] = ['operator' => $name, 'source' => $this->source($call), 'arguments' => array_map(fn(Node $argument): array => $this->source($argument), $args)];
                    } elseif (in_array($name, ['withoutGlobalScope', 'withoutGlobalScopes'], true)) { $scopes[] = $this->source($call);
                    } else { $valid = false; break; }
                }
                if ($valid && count($operations) < 10000) {
                    $args = $this->arguments($value); $api = $value->name->toString();
                    $operations[] = ['modelFqcn' => $model, 'api' => $api, 'source' => $this->source($value), 'modelImportSource' => $import,
                        'argumentSources' => array_map(fn(Node $argument): array => $this->source($argument), $args),
                        'predicates' => $predicates, 'scopeSources' => $scopes,
                        'dataSource' => in_array($api, ['update', 'create'], true) ? (isset($args[0]) ? $this->source($args[0]) : null) : null];
                } else { $result['debts'][] = 'QUERY_CHAIN_UNSUPPORTED_OR_LIMIT'; }
                foreach ($calls as $call) foreach ($this->arguments($call) ?? [] as $argument) {
                    $this->expressions($argument, $namespace, $imports, $operations, $result, $depth + 1);
                }
                return;
            }
        }
        foreach ($value->getSubNodeNames() as $key) { $this->expressions($value->$key, $namespace, $imports, $operations, $result, $depth + 1); }
    }

    private function chain(Node $expression): ?array
    {
        $calls = []; $current = $expression;
        while ($current instanceof Node\Expr\MethodCall) {
            $this->charge(); if (count($calls) >= 128) { throw new \LengthException('QUERY_CHAIN_DEPTH_LIMIT'); }
            $calls[] = $current; $current = $current->var;
        }
        if (!$current instanceof Node\Expr\StaticCall || !$current->class instanceof Node\Name) { return null; }
        $calls[] = $current; return [$current, array_reverse($calls)];
    }

    private function arguments(Node $call): ?array
    {
        $result = [];
        foreach ($call->args as $argument) {
            if (!$argument instanceof Node\Arg || $argument->unpack || $argument->name !== null || count($result) >= 128) { return null; }
            $result[] = $argument->value;
        }
        return $result;
    }

    private function name(mixed $name, string $namespace, array $imports): ?string
    {
        if (!$name instanceof Node\Name) { return null; }
        $parts = $name->getParts(); $alias = strtolower($parts[0]);
        if ($name instanceof Node\Name\FullyQualified) { return $name->toString(); }
        if (array_key_exists($alias, $imports)) {
            return $imports[$alias] === null ? null : $imports[$alias]['name'] . (count($parts) > 1 ? '\\' . implode('\\', array_slice($parts, 1)) : '');
        }
        return ltrim($namespace . '\\' . $name->toString(), '\\');
    }

    private function importSource(mixed $name, array $imports): ?array
    {
        if (!$name instanceof Node\Name || $name instanceof Node\Name\FullyQualified || count($name->getParts()) !== 1) { return null; }
        return $imports[strtolower($name->toString())]['source'] ?? null;
    }

    private function source(Node $node): array
    {
        $start = $node->getStartFilePos(); $end = $node->getEndFilePos() + 1; $kind = str_replace('_', '', $node->getType());
        $key = $start . ':' . $end . ':' . $kind;
        if (isset($this->ranges[$key])) { return $this->ranges[$key]; }
        $this->coordinateWork += $start + $end;
        if ($start < 0 || $end <= $start || $end > strlen($this->code) || $this->coordinateWork > 67108864 || count($this->ranges) >= 100000) {
            throw new \LengthException('SOURCE_COORDINATE_BUDGET');
        }
        $before = substr($this->code, 0, $start); $through = substr($this->code, 0, $end);
        $column = static function (string $prefix): int {
            $newline = strrpos($prefix, "\n"); $tail = $newline === false ? $prefix : substr($prefix, $newline + 1);
            return intdiv(strlen(iconv('UTF-8', 'UTF-16LE', $tail)), 2) + 1;
        };
        return $this->ranges[$key] = ['file' => $this->file, 'sourceSha256' => $this->hash, 'byteStart' => $start, 'byteEndExclusive' => $end,
            'line' => substr_count($before, "\n") + 1, 'column' => $column($before), 'endLine' => substr_count($through, "\n") + 1,
            'endColumnExclusive' => $column($through), 'nodeKind' => $kind];
    }

    private function charge(): void
    {
        if (++$this->work > 2000000) { throw new \LengthException('AST_WORK_BUDGET'); }
    }

    private function chargeCandidates(mixed $value, int $depth = 0): bool
    {
        if (++$this->candidateWork > 2000000 || $depth > 24) { return false; }
        if (is_string($value)) { $this->candidateBytes += strlen($value); }
        if ($this->candidateBytes > 67108864) { return false; }
        if (is_array($value)) {
            foreach ($value as $nested) { if (!$this->chargeCandidates($nested, $depth + 1)) { return false; } }
        }
        return true;
    }

    private function sourceBudget(array $value, int &$references): bool
    {
        if (isset($value['sourceSha256']) && ++$references > 100000) { return false; }
        foreach ($value as $nested) {
            if (is_array($nested) && !$this->sourceBudget($nested, $references)) { return false; }
        }
        return true;
    }

    private static function id(string $prefix, array $identity): string
    {
        return $prefix . hash('sha256', json_encode($identity, JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES));
    }
}
