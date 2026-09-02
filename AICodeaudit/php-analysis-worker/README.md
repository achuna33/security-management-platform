# PHP Analysis Worker

`php-analysis-worker` is the AST fact extractor for the `PHP_SAST` engine.
It parses PHP source with `nikic/php-parser` and writes a JSON facts document
that the Java backend can import into symbol indexes, route models, call graph
builders, and later taint tracking.

The worker only parses source code. It must not include or execute files from
the audited project.

## Output

The output contract is `php-facts-v1`; see:

```text
../docs/php-facts-schema-v1.json
```

Top-level sections:

- `project`: detected language, framework, Composer and PSR-4 metadata
- `symbols`: classes, methods and functions
- `routes`: framework route entries, starting with Laravel `Route::*`
- `calls`: function, static, instance and include edges
- `parseErrors`: per-file parse failures

## Install

```bash
cd php-analysis-worker
composer install
```

## Run

```bash
php bin/php-analyze \
  --project /path/to/unpacked/php-project \
  --output /tmp/php-facts.json \
  --framework auto
```

`--framework` accepts `auto`, `laravel`, `thinkphp`, `symfony`, `yii`, or `none`.

## Test

```bash
composer test
```

The current Codex development machine does not have PHP or Composer installed,
so tests are provided for the deployment/runtime environment.
