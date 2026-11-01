# Language Profiles

Use this index between the language-agnostic audit core and language-specific
procedures. Apply the generic profile to every target, then load only the
matching named profiles. Named profiles add detection, framework, sink,
recovery, and false-positive guidance; they never weaken the core evidence,
coverage, reachability, checkpoint, or authorization gates.

## Profile selection

- Use `target_language=auto` when the language is unknown before the start
  checkpoint. Inventory it immediately afterward.
- Normalize detected labels and aliases. Examples: `js` → `javascript`, `ts`
  → `typescript`, `cs` → `csharp`, `cpp` → `c++`, and `objc` →
  `objective-c`. Preserve runtime/framework detail in `map-*`.
- Use `mixed` or a comma-separated list for polyglot repositories and service
  bundles. Track every first-party language, generated artifact, native/FFI
  boundary, and independently deployed service as separate `cover-*` units.
- Load every matching profile for a polyglot target. For example, a Java
  service calling a PHP worker and a C# management service uses `java.md`,
  `php.md`, and `csharp.md`.
- If no named profile exists, continue with the generic profile and record the
  missing specialization in the round summary. Never default an unknown target
  to Java or refuse it solely because of language.

## Profile routing

| Languages / runtimes | Load |
|---|---|
| Java source, Java bytecode, Java web/server applications | [language-profiles/java.md](language-profiles/java.md) |
| PHP source, Composer packages, PHP web applications and extensions | [language-profiles/php.md](language-profiles/php.md) |
| C# source, C# assemblies/IL and ASP.NET applications | [language-profiles/csharp.md](language-profiles/csharp.md) |
| Python source, pip/poetry projects, Flask/Django/FastAPI applications | [language-profiles/python.md](language-profiles/python.md) |

Framework names route by the language that actually executes. Do not route
Kotlin/Scala/Groovy/Clojure to Java or F#/VB.NET to C# merely because they share
a runtime. For JNI, P/Invoke, PHP extensions, WebAssembly and subprocess/RPC
hops, apply a named profile only when that exact language has one; otherwise use
the generic profile and record the missing specialization and boundary in
coverage.

## Generic profile — all languages

1. Inventory first-party source, generated code, templates, scripts, binaries,
   bytecode, bundles, manifests, lockfiles, build files, configs, migrations,
   container/deployment files, and externally routed services.
2. Separate first-party code from dependencies, vendored libraries, runtime
   files, generated output, and test fixtures. Record versions and dangerous
   library usage without treating dependency internals as first-party coverage.
3. Identify entrypoints across HTTP/RPC/WebSocket, CLI, jobs, queues, plugins,
   deserializers, file parsers, callbacks, and native/foreign-function bridges.
4. Map authentication, authorization, signing, tenant boundaries, validation,
   canonicalization, and proxy/gateway behavior before rating reachability.
5. Trace attacker-controlled data from each entrypoint through conversions,
   wrappers, serialization, IPC, database/cache calls, and cross-language
   boundaries to dangerous sinks.
6. For compiled, bytecode, minified, or packaged targets, recover first-party
   behavior with the least destructive suitable method: symbols/source maps,
   archive extraction, decompilation, disassembly, or targeted dynamic probes.
   Do not mass-reverse third-party dependencies without a concrete trail.
7. Record exact runtime, framework, dependency version, build flags/features,
   target OS/architecture, and deployment config whenever they change a
   candidate's behavior. A dangerous API name alone is not confirmation.
8. Keep clean modules visible in `cover-*`; use the same HTTP PoC, capability,
   chain-gap, graph, and finish-checkpoint gates regardless of language.

## Named profile extension contract

Only Java, PHP, C# and Python currently have named profiles. Keep them additive and
focused on language-specific deltas:

- detection signals and package/build layouts;
- framework entrypoints, route composition, and auth middleware;
- dangerous APIs, parsers, loaders, templates, reflection, FFI, and exec sinks;
- source recovery, build, test, and runtime-probing approaches;
- dependency/version checks, common false positives, and evidence requirements.

Do not duplicate the generic workflow. When adding a new profile, link it from
this index, from every installed Skill adapter, and from synchronization tests.
