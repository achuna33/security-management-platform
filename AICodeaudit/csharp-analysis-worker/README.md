# csharp-analysis-worker

`csharp-analysis-worker` is the multi-IR SAST worker for `CSHARP_SAST`.

It analyzes:

- `.cs` via Roslyn (L1) + worklist/IFDS-style taint (L2)
- `bin/*.dll` via dnlib (L3)
- `.aspx/.ascx/.master` markup + code-behind links (L4)
- Classic `.asp` VBScript/include graph (L5)

Output contract: `csharp-facts-v1` — see `../docs/csharp-facts-schema-v1.json`.

## Cross-platform

The worker is **.NET 8**. Same code runs on **macOS (Intel/Apple Silicon)**, **Linux**, and **Windows**. Facts paths are always POSIX (`bin/App.dll`). `bin/` is matched case-insensitively (`Bin/` on Linux). PE/DLL analysis uses dnlib (no Windows-only APIs). Docker image is multi-arch (`mcr.microsoft.com/dotnet`).

### macOS

```bash
# Apple Silicon
brew install --cask dotnet-sdk
# or the official installer: https://dot.net/download  (sets /usr/local/share/dotnet)

cd csharp-analysis-worker
dotnet run -- analyze --project tests/fixtures/m2-taint --output /tmp/csharp-facts.json
```

Orchestrator CLI looks up `dotnet` in `PATH`, `DOTNET_ROOT`, Homebrew (`/opt/homebrew/bin/dotnet`), and `/usr/local/share/dotnet/dotnet`.

### Docker (any host OS)

```bash
docker compose -f docker-compose.yml -f docker-compose.csharp-deep.yml up -d csharp-analysis-worker
```

Linux containers; Apple Silicon uses the arm64 aspnet image. Gateway read timeout must be ≥ 600s if HTTP overlay is on.

## Run (HTTP)

```bash
cd csharp-analysis-worker
dotnet run
# listens on :18088 — worker-v1 endpoints
```

## Run (CLI)

```bash
dotnet run -- analyze --project /path/to/project --output /tmp/csharp-facts.json --framework auto
```

## Contract

- `GET /worker/v1/capabilities`
- `POST /worker/v1/analysis-runs`
- `GET /worker/v1/analysis-runs/{id}`
- `GET /worker/v1/analysis-runs/{id}/result` → `{ analysisRunId, engine, state, facts }`
- `POST /worker/v1/analysis-runs/{id}/cancel`

## Engine heartbeat

Empty `ENGINE_HEARTBEAT_SERVER_URL` disables the heartbeat client (one log line). Compose points it at `http://backend:8082` by default; the token matches backend `engine.registry.heartbeat-token` (`ENGINE_HEARTBEAT_TOKEN`), engineCode is fixed `CSHARP_SAST`. An `IHostedService` posts every 15s (±20% jitter); `ApplicationStopping` sends a final heartbeat with `shuttingDown=true`. Failures back off (60s cap) and never affect scans.

## Restricted ASP.NET / Declared DbSet Source Candidates

Source-mode Roslyn analysis additionally emits independent `businessRelationFacts`:
`csharp-aspnet-ef-facts/1`, adapter `csharp-aspnet-ef/1`, fixed `PARTIAL`.
The extractor reuses the existing parsed trees. It does not install, compile or
execute the audited application or acquire Java/PHP proof identity.

- Explicit `using Microsoft.EntityFrameworkCore`, a directly declared `DbContext`
  subclass and unique `DbSet<Entity>` properties bind cross-file entity/context
  source candidates. An explicitly typed controller field/property supplies the
  declared receiver candidate, not a runtime database instance or table.
- Direct receiver chains retain terminal API arguments, actual `Where` argument
  expressions, `IgnoreQueryFilters` / tracking syntax and same-method
  `SaveChanges[Async]` sources. Predicate boolean syntax is retained in the source;
  it is not reduced to a true tenant/object condition. Save syntax is not a proof
  of awaiting, ordering, transactions, persistence or all-path execution.
- Explicit MVC imports, direct `Controller`/`ControllerBase`, public named methods,
  static `[Route]` prefixes and `[Http*]` templates support controller/action tokens
  and multiple registrations. Authorization/anonymous attributes remain source
  metadata, not effective endpoint authorization or inheritance precedence.
  Exact handler fields are added to legacy route rows without deleting their
  `uri`, `action`, HTTP method, ordering or unsupported inventory denominator.
- Sources preserve original UTF-8 SHA-256 and half-open bytes, Roslyn UTF-16
  columns and node kinds. Invalid UTF-8, BOM/source mismatch, unsupported filename
  casing, parse errors, duplicate/partial/nested types, overloaded handler IDs,
  shadowed receiver locals and unresolved aliases remain explicit debts.
- Limits include 20,000 files, 100,000 symbols, 64 MiB input and coordinate work,
  2 MiB per file, 2,000,000 AST/binding work steps, 4,096 resources, 10,000 operations,
  5,000 routes, 100,000 emitted source references, 128 calls/imports/source-list
  entries and 500 debt kinds. A global budget failure clears partial business
  candidates rather than promoting truncated uniqueness. Incremental facts carry
  a fixed gap and cannot activate complete C# business scopes in the consumer.

CLI and real worker-v1 TCP HTTP use the same pipeline and payload. The existing
HTTP submit endpoint synchronously returns terminal state with status 200; this
change does not introduce an asynchronous 202 contract or sharding. Configured
`CSHARP_WORKER_TOKEN` remains enforced. Source-mode business extraction is not
driven by a SAST finding or selected rule. Binary-only facts gain no source proof.

The server consumer (`csharp-aspnet-ef-source-consumer/1`) rechecks frozen artifact,
unique Roslyn method boundary, source hash/bytes/coordinates and nested ranges
before creating source obligations. Model/controller/context source delivery and
independent review sessions are required separately. This source recheck is not
an independent C# parser, EF method-binding oracle, principal/tenant/object or
policy proof. Deployed framework/bootstrap, global filters/tracking/configuration
and control effects stay unresolved. Minimal API/MapGroup, aliases/dynamic chains,
resource authorization execution, transaction/concurrency semantics and all-path
state invariants remain on the overall roadmap, not silently supported.

Generate reproducible native fixtures with
`python3 ../eval/generate-csharp-authorization-fixtures.py --output NEW_DIRECTORY --worker-dll BUILT_WORKER_DLL`.
Raw worker facts are retained; comparison facts normalize only `project.root`.
Mutation names such as `object-predicate` are not independent vulnerability labels.
The fixtures declare a target framework but do not install EF or run the audited
application. Native ASP.NET worker HTTP execution is not audited-application proof.

For isolated builds use `dotnet test tests/CsharpAnalysisWorker.Tests.csproj --artifacts-path TEMP_DIRECTORY -p:EnableDefaultContentItems=false`.
Existing fixture/contract tests expect their historical relative directory layout;
copy fixture text and the taxonomy contract into the equivalent isolated layout.
The explicit `Specs` content remains copied, and its digest must match source:
old tracked `tests/bin` can contain a stale rules file. Loopback heartbeat tests
also require a proxy-free local environment. Do not exclude those tests and call
the result a complete suite; record build layout, effective specs, environment
and any exclusions with validation evidence.
