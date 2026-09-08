<!-- Generated from workflow sources by scripts/sync_client_workflow.py; do not edit directly. -->

# Java Bytecode Index Backend

Load this reference only for Java targets dominated by JAR/WAR/Class artifacts,
missing or unreliable source, very large bytecode sets, or an existing
call-graph SQLite database. ai-mem has a built-in managed index, so it does not
depend on Jar Analyzer or another third-party analyzer. The index is an
optional discovery backend for the Java profile, not a replacement for source
review, middleware analysis, runtime evidence, or the normal finding gates.

## Backend selection and provenance

- Start with `java_index_build(target_path=..., mode="auto")`. Auto mode keeps a
  small source-complete tree on direct source navigation, because an index adds
  stale state and loses branch/data-flow semantics without reducing search
  enough to justify it. It builds a managed index when the selected input is a
  shipped archive/class, source is absent/incomplete, or compiled artifacts
  dominate a large tree. Use `mode="index"` only to force indexing available
  bytecode; it cannot manufacture a bytecode graph from source files alone.
- The managed index uses only the ai-mem class-file reader and Python standard
  library. It does not download, execute, or require Jar Analyzer. A returned
  `index_id` is bound to the target digest and build options. Use
  `java_index_status(index_id)` before reusing it; stale or failed integrity
  checks require a rebuild.
- Use `java_index_query` for typed `overview`, `classes`, `methods`, `calls`,
  `annotations`, `strings`, `resources`, `jsp`, `routes`, or `issues` queries.
  Use `java_index_trace` for bounded callers/callees paths. Do not ask for or
  read the managed SQLite path directly, and do not substitute raw SQL for the
  typed tools.
- `include_dependencies=true` indexes nested dependencies; use
  `first_party_only=true` at query/trace time to narrow output without losing
  dependency coverage. `max_archive_depth` is safety-bounded. Skipped encrypted,
  oversized, malformed, duplicate, or over-depth entries appear under
  `kind="issues"` and are coverage debt.
- Inventory the archive independently (`jar tf`, WAR layout, nested JARs,
  shaded packages, multi-release classes, JSP/templates/configuration) when a
  count looks surprising. The built-in inventory recursively reads JAR/WAR/EAR
  without extracting them, separates top-level/`WEB-INF/classes` code from
  nested `WEB-INF/lib`/`BOOT-INF/lib` dependencies, indexes JSP references and
  text configuration, and parses Servlet `web.xml` mappings.
- Treat `java_index_status` integrity and row counts as the machine check, then
  reconcile them with the independent archive inventory. Do not infer that a
  zero count proves absence when `issues` contains a skipped or unparsed unit.

## Identity and query correctness

Treat every method node as the exact tuple:

```text
(jar_id, class_name, method_name, method_desc)
```

Preserve all four fields in selections, joins, recursion, deduplication,
visited sets, exported evidence, and decompilation lookup. Class/name/descriptor
without `jar_id` can merge duplicate or shaded classes; method name without a
descriptor merges overloads. Keep JVM `/` class names in database queries and
convert to `.` only for tools whose CLI explicitly requires source notation.

For any imported external schema, a reverse call-chain step must join the next
edge's complete callee tuple to the current caller tuple:

```sql
ON next.callee_jar_id      = current.node_jar_id
AND next.callee_class_name = current.node_class
AND next.callee_method_name = current.node_method
AND next.callee_method_desc = current.node_desc
```

The initial external sink edge may have a sentinel `callee_jar_id` such as
`-1`; after selecting it, recurse from its complete caller tuple. Use
parameterized SQL, a depth bound, cycle detection on the complete tuple, and a
result limit. Preserve individual paths rather than returning a depth-sorted
bag of methods that can be mistaken for one executable chain.

Intersect candidate paths with entries using the same tuple wherever the
route table exposes it. Expand interface/override edges only with the concrete
implementation table and runtime bean/classpath evidence; label each expanded
edge as inferred until confirmed. Do not silently bridge missing reflection,
dynamic proxies, dependency injection, `invokedynamic`, generated code,
serialization callbacks, JNI, RPC, messaging, or framework lifecycle edges.

## Discovery, not vulnerability confirmation

- Use route/component tables to seed entry-first searches and a broad,
  version-aware sink taxonomy to seed sink-first searches. A bundled sink list
  is a convenience sample, never proof of coverage or a complete vulnerability
  ontology.
- A dangerous API call is only a candidate. `prepareStatement`, parser APIs,
  URL clients, file constructors, deserializers, expression engines, JNDI and
  command APIs remain configuration-, overload-, argument- and data-flow-
  sensitive.
- A bytecode call graph proves neither attacker control nor value propagation.
  It also does not prove route exposure, authentication state, object
  authorization, validator dominance, branch feasibility, runtime classpath,
  side effects, or exploitability.
- Search strings and annotations as supporting leads. Never promote a secret,
  route, SQL fragment, gadget class, or library presence to a vulnerability
  without its real use and reachability.

## Targeted confirmation loop

For each high-value candidate:

1. Export the exact entry and sink tuples plus every edge and whether it is
   direct, implementation-expanded, or otherwise inferred.
2. Recover only the first-party hit classes from the exact target digest.
   Decompile them and use `javap -c -p -s` or raw bytecode when descriptors,
   branches, exception flow, synthetic methods, or decompiler output are
   ambiguous.
3. Reconstruct source/parameter binding → transformations → validation → auth
   and reachability → sink argument → observable side effect. Inspect every
   meaningful hop; a graph edge alone is insufficient.
4. Check the deployed middleware, configuration, classpath and version. Use
   runtime probes when static and observed behavior differ.
5. Keep `evidence_status=candidate` while any critical edge, input control,
   guard, runtime dispatch, or side effect is inferred. Promote only after the
   normal Java and generic evidence gates are satisfied.

## Coverage and ai-mem output

- Put the managed `index_id`, target digest, build options, table counts,
  first-party scope and parser limitations in `map-*` or the relevant
  `cover-*` item. Do not copy the managed database into memory.
- Track every reported index issue, unindexed nested archive, excluded
  dependency, duplicate/multi-release class, reflection/proxy/dynamic dispatch,
  native boundary, missing debug metadata and decompiler ambiguity as named
  coverage debt.
- Save a vulnerability candidate only after locating a concrete entry/sink
  trail worth preserving. State that the index generated the lead and include
  code/bytecode/runtime confirmation separately; never describe a SQL result
  as an exploit.
- Apply the normal HTTP request-packet gate to HTTP findings. An indexed Spring
  route is not a request packet and does not waive that requirement.
- Keep useful non-RCE findings, while RCE/server control remains the default
  prioritization target. Do not let a fixed sink catalog suppress business
  authorization, sensitive-data, persistence, or denial-of-service trails.
