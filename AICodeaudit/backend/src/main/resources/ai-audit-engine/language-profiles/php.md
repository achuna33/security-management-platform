<!-- Generated from workflow sources by scripts/sync_client_workflow.py; do not edit directly. -->

# PHP Profile

Apply this file only to PHP source, packages, runtimes and PHP extension
boundaries in addition to the generic profile.

## Runtime, framework and sinks

- Detect Composer manifests/locks, autoload maps, PHP/runtime and extension
  versions, FPM/Apache/nginx config, `php.ini` overrides, opcache artifacts,
  framework caches and front-controller rewrites. Include uploaded/public and
  writable directories in the deployment map.
- Enumerate plain scripts plus Laravel, Symfony, WordPress, Drupal, ThinkPHP,
  Yii, CodeIgniter and Slim routes/hooks/commands/queues. Resolve middleware,
  guards/policies, route groups, magic fallback methods and web-server rewrite
  behavior before claiming HTTP reach.
- Trace command/process functions, `eval`/`assert`, dynamic callbacks, variable
  variables, `include`/`require`, stream wrappers, file upload/move, archive
  APIs, raw SQL, XML, templates and outbound HTTP. Track `extract`, `parse_str`,
  mass assignment and dynamic property writes.
- Inspect `unserialize`, PHAR metadata/object activation and magic methods
  (`__wakeup`, `__destruct`, `__toString`, `__invoke`) as a complete chain.
  Require attacker control of the activating operation, usable classes and
  deployed PHP/library behavior; a magic method or PHAR string alone is intel.
- Test strict-versus-loose comparison, numeric-string and array coercion only
  on the deployed PHP version and prove impact on auth, signatures or lookup.

## Native-extension and runtime evidence gates

1. **Prioritize runtime evidence.** Treat a confirmed read, write, command,
   query or other observable side effect as strong execution evidence. When
   static reasoning conflicts, reconcile artifact/version, entrypoint, request
   shape, SAPI, configuration, extensions, process identity and filesystem.
2. **Enumerate every dispatch operation.** Extract every `type`, `action`,
   `method`, opcode or equivalent selector from PHP and native artifacts:

   `selector → PHP wrapper → native dispatcher → handler → validation → sink → auth/reachability → return/error/side effects`

3. **Separate PHP and extension trust boundaries.** Prove the extension is
   loaded, locate and hash the exact `.so`, record architecture/build/version,
   inspect exports/symbols/strings and targeted disassembly, then trace zvals
   through bindings to each native handler. Load a matching named profile when
   available, otherwise apply the generic profile; rate wrapper and native code
   independently.
4. **Work sink-first for dangerous operations.** Reverse from file, process,
   SQL, deserialization and similar sinks through construction, parameter
   sources and handler selection to HTTP/RPC/job reachability.
5. **Prove validators dominate sinks.** Enumerate every caller and parallel
   handler; follow false, exception and parse-error branches. A late check,
   ignored result or unchecked sibling does not mitigate the operation.
6. **Separate execution from response success.** An `errCode`, encoding error,
   HTTP 500 or malformed response cannot prove the sink did not run. Check file,
   timing, log, callback, database and cache side effects.
7. **Fingerprint the real runtime.** Record SAPI/startup arguments, loaded and
   scanned ini files, modules/functions, extension paths/hashes, worker user,
   mounts, symlinks and web roots. A reduced CLI/container cannot falsify the
   full deployed system.
8. **Do explicit path arithmetic.** Write the complete path formula and compute
   normalization, traversal, absolute-path rules, symlinks, mounts, chroot and
   container roots instead of counting `..` tokens.
9. **Raise the bar for negative conclusions.** Prove the real entry blocks the
   primitive, no alternate entry reaches it, validation covers every relevant
   branch, the environment matches, and no execution-before-error occurred.
10. **Use a hypothesis stop-loss.** After bounded same-shaped failures, recheck
    entrypoint, artifact, extension, dispatcher, path formula, encoding and
    runtime configuration before mutating the payload again.

**Hard rule:** Never infer a native extension's capability from its PHP wrapper.
Enumerate the native dispatcher and prove each handler's validation-to-sink
relationship.

## Confirmation gates

- A historical framework CVE requires the deployed version, enabling config
  and reachable first-party call path.
- File inclusion, upload and archive findings must prove effective path,
  wrapper/protocol permissions, extension/content checks and executable impact.
- Loose comparison and dynamic dispatch require controlled input plus a
  security-relevant branch or callable target.
