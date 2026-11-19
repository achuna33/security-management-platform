# PHP Analysis Worker

`php-analysis-worker` is the AST fact extractor and taint engine for the `PHP_SAST` engine.
It parses PHP source with `nikic/php-parser`, resolves a cross-file symbol index,
and proves source→sink taint paths, writing a JSON facts document
that the Java backend imports into call graph persistence and finding persistence.

Heartbeat is a companion CLI (`bin/heartbeat.php`) because `php -S` has no timer.
The container entry `bin/php-worker-entry` starts both the HTTP server and the heartbeat loop.
Empty `ENGINE_HEARTBEAT_SERVER_URL` skips the loop.

The worker only parses source code. It must not include or execute files from
the audited project. Zip artifacts (the platform's `artifactPath` form) are
safely extracted first: Zip-Slip entry skipping, entry-count and total-size
caps, single-root wrapper unwrapping, temp-dir cleanup (aligned with
go-analysis-worker). First-class callables (`strlen(...)`) are value
references, not calls — `CallArgs::of()` guards every argument read.

## Output

The output contract is `php-facts-v1`; see:

```text
../docs/php-facts-schema-v1.json
```

Top-level sections:

- `project`: detected language, framework, Composer and PSR-4 metadata
- `symbols`: classes, methods and functions (`logicalId` = `php:相对路径#符号名`; class rows carry resolved `traits`; PHP 8.1 enums as `kind='class'` + `isEnum` — TODO-065)
- `routes`: framework route entries, starting with Laravel `Route::*`
- `calls`: function, static, instance and include edges with
  `callerLogicalId` / `calleeLogicalId` (deterministic resolution: function
  unique name, static class map incl. short-name fallback and one-level
  parent, `$this->method()` incl. trait merge; nullsafe `$obj?->m()` /
  `$this?->m()` normalized to plain instance edges — TODO-065)
- `findings`: taint engine output (intra-procedural flow-sensitive +
  cross-method param propagation and return-value propagation, depth ≤ 8;
  return taint resolved via a fixpoint over callee return statements;
  array index-sensitive taint via literal-index slot keys `$var[k][k2]`
  with a conservative `[*]` marker for dynamic indices; path-sensitive
  NOT_REACHABLE — sinks proven only in methods unreachable from entries
  (routes / controller public actions / file top-level) are downgraded to
  evidence rows; `@` error-suppression is transparent — `@include`,
  `@file_get_contents` etc. are analyzed like their unsuppressed forms;
  SSRF discrimination for `file_get_contents`: URL-scheme evidence
  (string literals in the arg subtree or the variable origin trace,
  e.g. `$_GET['url'] ?? 'http://…'`) reports `php-ssrf`, otherwise the
  path-read rule. Code-execution sinks report on sink hit alone
  (CANDIDATE 0.45, §7.3) and upgrade to PROVEN when taint reaches them.
  Closures are analyzed inline: `use (...)` captures carry taint
  (allow-listed, array slots included), arrow functions auto-capture by
  value, and closure parameters are treated as untainted; Symfony request
  bags (`$request->query->get()` etc.) are sources. The root `.env` with
  `APP_DEBUG=true` reports `php-debug-enabled` (CANDIDATE).
  P2 pattern rules (`php-weak-crypto`: password-context md5/sha1,
  ECB/DES/RC4 ciphers, mcrypt; `php-hardcoded-secret`: secret-named
  literals with length ≥ 16 and Shannon entropy ≥ 3.5) emit CANDIDATE
  0.45 findings from pure AST matching. Five-level verdict
  (`PROVEN`/`CANDIDATE`/`SANITIZED`/`NOT_REACHABLE`/`INCONCLUSIVE`),
  context-typed sanitizer model (numeric→sql, escaping→xss only,
  escapeshellarg→cmd, basename→file, `in_array(..., true)` clears all),
  `ruleCode` aligned with `sast_rules.rule_name`, and a full
  source→propagation→param→sink `trace`
- `parseErrors`: per-file parse failures

## Install

```bash
cd php-analysis-worker
composer install
```

## Run

CLI（本地兜底）：

```bash
php bin/php-analyze \
  --project /path/to/unpacked/php-project \
  --output /tmp/php-facts.json \
  --framework auto
```

`--framework` accepts `auto`, `laravel`, `thinkphp`, `symfony`, `yii`, or `none`.

HTTP server（worker-v2 契约，与 CLI 共享同一分析管线）：

```bash
php -S 0.0.0.0:18087 bin/php-server
```

Docker（生产形态，`docker-compose.php-deep.yml` 叠加即启用）：

```bash
docker compose -f docker-compose.yml -f docker-compose.php-deep.yml up -d php-analysis-worker
# 或独立构建运行：
docker build -t aicodeaudit/php-analysis-worker:dev php-analysis-worker
docker run -p 18087:18087 -v /path/to/uploads:/app/uploads:ro aicodeaudit/php-analysis-worker:dev
```

Endpoints: `GET /worker/v2/capabilities`, `POST /worker/v2/analysis-runs`
(body = platform `AnalysisRequest` shape, `artifactPath` must be a directory
readable by the worker), `GET /worker/v2/analysis-runs/{id}`,
`GET .../{id}/result` (facts envelope), `POST .../{id}/cancel`.
Errors follow the unified worker-v2 error contract
(`contracts/worker-v2/schema/error.schema.json`); run records are
file-backed (runId whitelisted to `[A-Za-z0-9._-]`, 1h TTL).

## Test

```bash
composer test
```

Tests require PHP, Composer dependencies and the extensions declared in `composer.json`.

## Restricted Laravel authorization source candidates

The worker additionally emits `businessRelationFacts` with schema
`php-laravel-eloquent-facts/1`, adapter `php-laravel-eloquent/1` and fixed
`completeness=PARTIAL`. This payload is independent of Java/JPA facts and does
not prove authorization or a vulnerability.

- The same nikic AST pass collects explicit imports, Eloquent models with an
  explicit `$table` (and optional string `$connection`), direct static query
  chains in named controller methods, predicate argument sources and terminal
  read/write argument sources. Supported terminal names are `get`, `first`,
  `firstOrFail`, `find`, `findOrFail`, `count`, `update`, `delete` and `create`.
- Explicitly imported Laravel Route facade calls support static paths,
  `[Controller::class, 'method']` actions and restricted static groups. Prefix,
  middleware, `can`, binding and scope-bypass syntax is recorded as source,
  not as proof that controls execute or bind the right subject/object.
- Sources retain original UTF-8 SHA-256, half-open byte ranges, UTF-16 line
  columns and nikic node kinds. Cross-file model/controller/registration
  sources remain distinct. Supported routes add exact handler fields to the
  legacy inventory without deleting unsupported routes from its denominator.
- Cache candidates use engine version
  `php-facts-engine-v8-laravel-authorization-budgets`. CLI, asynchronous HTTP
  and sharded HTTP retain the same payload; only authoritative shard zero
  carries it. Both PHP and Java merge reject a duplicate payload on later shards.
- Producer limits include 20,000 candidate files, 2,000,000 AST-work steps,
  2,000,000 cumulative cached-candidate values / 64 MiB of candidate strings,
  100,000 symbols, 4,096 resources, 10,000 operations, 5,000 routes and
  100,000 emitted source references. Individual source files are limited to
  2 MiB, cumulative coordinate scanning to 64 MiB, query chains to 128 calls,
  group nesting to six, source lists to 128 and debt kinds to 500. Budget
  exhaustion remains explicit; a candidate-scope overflow discards the partial
  candidate scope rather than presenting it as unique or complete.
- Incremental facts are explicitly incomplete and do not enable executable
  PHP business scopes in the consumer. Dynamic paths/actions, query aliases,
  grouped imports, nested operations, trait effects, implicit tables and
  ambiguous symbols are not upgraded to resolved semantics. This source
  contract currently accepts lowercase `.php` filenames; other scanned casing
  is retained in the legacy inventory but leaves an explicit extension debt.

The Java consumer (`php-laravel-eloquent-source-consumer/1`) verifies frozen
artifact identity, unique method boundaries, source hashes, bytes and coordinates
before creating source obligations. It does not independently parse PHP or prove
database instance, principal, tenant, object, policy, global-scope, middleware or
model-binding behavior. Reading all required sources is not semantic closure.
The deployed framework version/bootstrap remains unresolved: fixture
`composer.json` constraints do not imply that Laravel was installed or executed.

Reproducible native fixtures are generated with
`python3 ../eval/generate-php-authorization-fixtures.py --output NEW_DIRECTORY`.
The generator retains raw worker output and only normalizes `project.root` in
the comparison facts. Fixture mutation names are not independent vulnerability
labels or recall measurements. PHPUnit covers AST coordinates, cache parity,
real TCP HTTP/shards, ambiguity, unsupported cases and budget behavior;
backend tests separately cover freezing, Native source delivery, independent
review sessions and H2 persistence/recovery with a scripted provider.
