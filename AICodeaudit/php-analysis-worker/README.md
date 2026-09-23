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

The current Codex development machine does not have PHP or Composer installed,
so tests are provided for the deployment/runtime environment.
