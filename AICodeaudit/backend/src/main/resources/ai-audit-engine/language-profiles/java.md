# Java profile

Apply this profile in addition to the generic audit contract for Java source,
JAR/WAR bytecode, and Java-hosted services. It adds detection and sink guidance;
it never relaxes evidence, branch, caller, or coverage requirements.

## Inventory and entrypoints

- Inventory Maven/Gradle descriptors, effective profiles, dependency locks,
  `META-INF`, `WEB-INF`, servlet descriptors, Spring/Micronaut/Quarkus/JAX-RS
  registrations, templates, generated routes, and the shipped classpath.
- Enumerate servlet filters/listeners, Spring MVC/WebFlux controllers,
  security chains, method annotations, WebSocket/RPC/GraphQL handlers, scheduled
  jobs, message consumers, JMX/RMI, plugin/ServiceLoader and reflection paths.
- Resolve filter/interceptor order, path/method matcher semantics, anonymous
  defaults, method-level authorization, tenant/object checks, and exception or
  fallback branches. A route name, `permitAll`, or skipped guard is only a
  candidate observation until the selected handler and operation are traced.

## High-value sinks and transformations

- `Runtime.exec`, `ProcessBuilder`, scripting/expression/template evaluators,
  JNDI, reflection/class loading, native/JNI, raw SQL/ORM queries, URL clients,
  filesystem/archive APIs, XML parsers, and deserializers.
- Check command-vs-argument semantics, shell invocation, URL canonicalization,
  SQL parameter binding, archive traversal, parser feature flags, class/type
  restrictions, and all wrappers/helpers before rating a sink safe.
- Treat Java serialization, XMLDecoder, XStream, SnakeYAML, Jackson default
  typing, Fastjson auto-type, Kryo/Hessian and framework session formats as
  version/configuration-sensitive. An API name or gadget class alone is not a
  finding.

## Bytecode and dynamic dispatch

- For missing source, decompile the exact deployed class and read the complete
  method body; retain class, method, descriptor, artifact and line identity.
  `javap` signatures or a call graph are discovery only.
- Resolve generated bridges, interface/virtual implementations, reflection,
  `ServiceLoader`, proxies, `invokedynamic`, and configuration-selected beans.
  Unresolved targets remain `unresolved` debt, never clean coverage.
- Keep effective authentication separate from credential-free reachability and
  synthesized principals. Follow each entry to its first-party sink and every
  sibling branch/caller before closing a row.
