# PHP profile

Apply this profile in addition to the generic audit contract for PHP source,
Composer applications, PHP-FPM/Apache deployments, and extension boundaries.

## Inventory and entrypoints

- Inventory Composer manifests/locks, autoload maps, PHP/runtime and extension
  versions, `php.ini` overrides, FPM/Apache/nginx rewrites, opcache/cache files,
  writable/uploaded/web-served directories, and the actual document root.
- Enumerate plain scripts and Laravel, Symfony, WordPress, Drupal, ThinkPHP,
  Yii, CodeIgniter and Slim routes, hooks, jobs, queues, magic fallbacks and
  CLI commands. Resolve middleware/guards/policies and rewrite behavior before
  claiming reachability or authentication state.

## High-value sinks and PHP semantics

- Trace process functions, `eval`/`assert`, dynamic callbacks, variable
  variables, `include`/`require`, stream wrappers, uploads/moves, archive APIs,
  raw SQL, XML, templates, outbound HTTP, `extract`, `parse_str`, mass
  assignment and dynamic property writes.
- Inspect `unserialize`, PHAR metadata/object activation and magic methods
  (`__wakeup`, `__destruct`, `__toString`, `__invoke`) as a complete path. A
  magic method or PHAR string alone is only candidate evidence.
- Check strict/loose comparisons, numeric-string and array coercion only against
  the deployed PHP version; prove the security-relevant branch and effect.

## Native and deployment boundaries

- Separate PHP wrapper and native extension coverage. Confirm the loaded exact
  `.so`, version/architecture, dispatcher/handler, validation and zval flow;
  never infer native capability from a wrapper name.
- Record SAPI, startup/config precedence, worker identity, mounts, symlinks and
  web roots. HTTP errors or malformed responses do not prove a sink did not run;
  check observable file, log, database, cache or timing side effects.
- Preserve every unresolved dispatcher, parser, path-normalization and caller
  branch in `unresolved`; do not mark a partially read script clean.
