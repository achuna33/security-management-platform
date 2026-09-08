<!-- Generated from workflow sources by scripts/sync_client_workflow.py; do not edit directly. -->

# Java Profile

Apply this file only to Java source, Java bytecode and Java-hosted applications
in addition to the generic profile.

## Runtime, build and entrypoints

- Detect Maven/Gradle layouts, multi-module builds,
  `META-INF`, `WEB-INF`, fat/layered JAR and WAR files, application-server
  descriptors, bytecode target level, shaded dependencies, and runtime
  profiles. Resolve the effective dependency graph, active property sources,
  actual classpath and shipped archive rather than trusting one manifest.
- Enumerate Servlet filters/listeners, Spring MVC/WebFlux and Spring Security,
  Shiro, JAX-RS, Struts, Ktor, Micronaut, Quarkus, Vert.x, GraphQL, WebSocket,
  scheduled jobs, message consumers, JMX/RMI, and plugin/script entrypoints.
  Resolve filter/interceptor/security-chain order, dispatcher types, path
  matcher semantics, method-level authorization and object ownership checks.
- Trace into `Runtime.exec`, `ProcessBuilder`, scripting engines,
  expression evaluators (SpEL/OGNL/MVEL/EL), JNDI, reflection/class loading,
  template compilation, filesystem/archive APIs, URL clients, raw SQL, and
  native/JNI calls. Distinguish string commands from argument arrays and prove
  whether a shell or interpreter is involved.
- Treat Java serialization, `XMLDecoder`, XStream, SnakeYAML, Jackson default
  typing, Fastjson auto-type, Kryo/Hessian and framework session formats as
  version-and-configuration-sensitive. Prove the concrete parser, enabled type
  resolution, available gadget classes, attacker input and reachable call path.
- Recover first-party bytecode from the exact deployed archive. Read hit
  classes through a decompiler (CFR, Procyon, Fernflower) as the primary
  source — bare `javap` prints only signatures and `javap -c` prints raw
  bytecode, so neither can substitute for reading the logic. Reserve
  `javap -p -c` for targeted verification: exact method descriptors, constant
  pool entries, erased types, `invokedynamic`/lambda targets, and any spot
  where decompiler output is ambiguous or silently wrong (switches,
  generics, synthetic bridge methods). Always preserve the original class
  files so disputed output can be re-checked against the bytes. Include JSPs,
  templates, generated route metadata and config.
- When JAR/WAR/Class artifacts dominate, source is incomplete, or an existing
  call-graph database can materially reduce search cost, load
  [the Java bytecode index backend](../java-bytecode-index.md). Treat it as an
  optional discovery backend and candidate generator. Start with ai-mem's
  `java_index_build(mode="auto")`; it deliberately leaves small source-complete
  projects on direct navigation and does not depend on Jar Analyzer. Preserve
  complete method identity and require targeted code/bytecode/runtime
  confirmation before promoting a finding.

## Component-driven triage vs business-code findings

- Split Java findings into two queues: **component-driven** (a vulnerable
  dependency version ships with the target) and **business-code** (first-party
  code reaches a dangerous sink on its own). Triage the component queue
  first: a known-exploitable component with a reachable entry usually closes
  the path to server control faster than auditing business code line by line.
  This is a value ranking, not a mandatory order — pivot whenever evidence
  favors a business trail.
- Inventory the shipped dependency set from the deployed artifact
  (`WEB-INF/lib`, `BOOT-INF/lib`, `lib/`, shaded JAR contents, and the
  resolved Maven/Gradle graph) and flag versions with known exploitable
  issues (e.g. Fastjson auto-type, XStream, Log4j JNDI, SnakeYAML, Jackson
  default typing, Hessian/Kryo, Shiro rememberMe). Match against the exact
  deployed version and configuration, not the source-tree manifest.
- For each flagged component, locate its exploitable entry functions in the
  deployed archive — `JSON.parseObject`/`JSON.parse`, `XStream.fromXML`,
  `ObjectInputStream.readObject`, `Yaml.load`, `ObjectMapper.readValue` with
  default typing, Hessian/Kryo deserializers — enumerate every call site, and
  prove whether a web entrypoint (controller, filter, interceptor, message
  consumer, JMX/JAX-RS endpoint) can drive attacker-controlled bytes into it.
  A vulnerable version with no attacker-reachable call site is an inventory
  note, not a finding: record it in `intel-*` with the exact blocker in
  `needs` instead of reporting a vulnerability.
- When a call site is reachable, confirm the enabling configuration
  (auto-type on, empty whitelist, security mode off) and the gadget surface
  against the exact deployed version, then promote through the normal
  evidence/exploit gates below.
- Then work the business-code queue: first-party calls to `Runtime.exec`/
  `ProcessBuilder`, raw SQL and MyBatis `${}` interpolation, arbitrary file
  read/write and archive extraction (`File`, `Files`, `ZipEntry`), template
  compilation, and expression evaluation — each still traced
  entry → validation → sink under the same confirmation gates.

## Java middleware and multi-stage URL semantics

- Model the deployed HTTP stack as a sequence of path transformations, not as
  one framework string:

  `raw request-target → CDN/proxy → Tomcat/Jetty/Undertow connector → Servlet
  request views → Filter/Security/Zuul → forwarded request-target → backend
  connector → Spring HandlerMapping → controller`

  Include every actual hop, even when gateway and application are packaged in
  one process. At each boundary record the exact input/output bytes or string,
  decode count and charset, semicolon/path-parameter removal, slash/backslash
  and dot-segment normalization, context/servlet-path composition, rejection,
  and forwarding behavior.
- Identify the exact path API used by every decision. Do not treat
  `getRequestURI()`, `getServletPath()`, `getPathInfo()`, a Zuul
  `RequestContext` URI, Spring Security matchers, `UrlPathHelper` lookup paths,
  and `PathPatternParser` paths as interchangeable. The authentication guard
  and router may evaluate different representations of the same request.
- Prove a path-confusion bypass as two independent predicates for the same
  payload `P`: `AuthView(P)` must take the unauthenticated branch, and
  `RouteView(P)` must resolve to the protected handler. Authentication bypass
  followed only by 404 is not an exploitable endpoint bypass. Conversely, a
  successful route says nothing about which authentication representation ran.
- For the common semicolon/suffix pattern, split the reasoning explicitly:

  1. **Authentication layer:** a filter such as `ZuulAccessFilter` may call
     `getServletPath()` and skip authentication when the result
     `.contains(".js")`. In affected Tomcat/configuration combinations, raw
     `;.js` can be recognized and removed as path-parameter content before the
     filter sees the servlet path, so the predicate stays false. Encoding the
     delimiter as `%3b.js` can defer semicolon recognition until a later decode,
     leaving `/protected;.js` in the filter's view and making the suffix check
     true. The unsafe substring predicate performs the authentication skip;
     do not attribute that decision to Spring's semicolon removal.
  2. **Routing layer:** Spring MVC `UrlPathHelper` (or the corresponding
     downstream/gateway route preparation) may decode and then apply
     `removeSemicolonContent`, turning `/protected;.js` back into `/protected`
     so the real protected controller matches. This normalization supplies the
     bridge from the auth-bypass representation to the real route. Without
     that bridge, the skipped-auth request may simply end as 404.

  Treat this as a version/configuration-sensitive example, not a universal
  Tomcat rule. Reproduce the value at both layers on the exact deployed stack.
- Build a compact differential probe matrix around each delimiter or suffix:
  raw `;`, `%3b`/case variants, `%253b` only when a proven second decoder
  exists, raw/encoded slash and backslash where allowed, duplicate slashes,
  dot segments, matrix parameters, context paths, and a query-string control.
  Preserve the request target with raw HTTP or a client option such as
  `curl --path-as-is`; otherwise the test client may erase the difference.
  Derive variants from an identified transformation boundary instead of
  broadening the payload set blindly.
- Pin the middleware versions and effective settings that change the result:
  proxy normalization/rewrite rules; connector encoded-delimiter and relaxed
  character policy; Spring Boot/MVC generation; `UrlPathHelper` settings such
  as `urlDecode`, `removeSemicolonContent`, and `alwaysUseFullPath` versus
  `PathPatternParser`; servlet mappings; Zuul prefix/forwarding behavior; and
  filter/security-chain order. Source defaults are insufficient when deployment
  configuration or framework upgrades can replace them.
- Prefer layer-specific runtime evidence: log or break on the raw request
  target, Servlet API values, auth predicate/result, forwarded URI,
  HandlerMapping lookup path, selected controller, and a controller side
  effect. A 401/404/500 response alone cannot prove which stage transformed or
  executed the request.

## Confirmation and false-positive gates

- Do not confirm a gadget/deserialization issue from a dependency or API name
  alone. Require an attacker-controlled serialized boundary and the enabling
  runtime/configuration.
- Do not treat route annotations as reachable until global filters, every
  matching `SecurityFilterChain`, method security, hosting path and reverse
  proxy mappings agree. Check `REQUEST`, `FORWARD`, `INCLUDE`, `ERROR`, and
  `ASYNC` dispatch behavior when internal dispatch can cross an auth boundary.
- Do not report a middleware path bypass from one layer alone. Require the same
  request to bypass the auth view and reach the intended handler after all
  connector, gateway and framework transformations; name the component that
  causes each transition rather than assigning the chain to one option.
- Validate expression/template context and exposed objects; many evaluators are
  constrained, parsed as data, or used only at build time.
- Do not report XXE from an XML parser call alone. Identify the concrete
  parser (`DocumentBuilderFactory`, `SAXParser`, `XMLReader`, `Unmarshaller`,
  `XMLDecoder`) and prove which features are actually enabled/disabled
  (`disallow-doctype-decl`, external-general/parameter-entities,
  `load-external-dtd`, XInclude) on the deployed path; a hardened or
  feature-disabled parser refutes the claim.
- Do not report SSRF from a URL-taking parameter alone. Prove which schemes
  and redirects the client follows (`HttpURLConnection` follows 30x by
  default, Apache HttpClient/OkHttp differ), whether DNS rebinding or
  `0.0.0.0`/IPv6/decimal-IP forms bypass the check, and that the response or
  a side effect is observable by the attacker.
- Do not report SQL injection from string concatenation alone. For MyBatis
  distinguish `${}` interpolation from `#{}` binding and check `ORDER BY`,
  `LIKE`, and dynamic-table-name positions where `#{}` cannot bind; for
  JPA/Hibernate prove the query is native or concatenated. Reach the
  database with attacker-controlled input or record the exact blocker.
- Do not report arbitrary file read/write from a path-joining call alone.
  Prove the attacker controls a traversal-effective segment after
  normalization/`getCanonicalPath` checks, name the reachable entry
  (upload, download/preview, export, archive extraction), and for writes
  state the achievable extension/content/location — a `.txt` in a temp
  directory is not the same severity as a JSP in the web root.
- Record JVM-to-native transitions as separate cover units and apply the native
  profile to the called library rather than extrapolating from Java wrappers.
