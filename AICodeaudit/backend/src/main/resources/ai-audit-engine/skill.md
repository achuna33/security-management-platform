---
name: ctf-audit-memory
description: Run evidence-driven security code audits for authorized targets in any programming language, with ai-mem checkpoints, persistent coverage, capability chains, HTTP PoCs, and honest completion gates. Use implicitly only when the current user message both identifies an authorized audit target and explicitly requests a security or vulnerability code audit; explicit /ctf-audit-memory invocation also qualifies. Never trigger for ordinary code analysis/review, quality review, bug fixing, refactoring, MCP/Skill/tool development or maintenance, memory/status/log/session inspection, deployment, installation, cleanup, or previous audit/vulnerability context alone; when the request is ambiguous, ask whether a security audit is wanted instead of starting one.
---

# Security Audit Memory for Grok

After the user confirms the shared project name, read
[references/playbook.md](references/playbook.md) completely before taking
further audit actions. It is the concise shared contract. Do not load every
tactic or language profile up front.

## Mandatory Grok startup choreography

Before using `read_file`, `list_dir`, grep/search, shell, browser, or another
tool on target artifacts:

1. Verify that the user explicitly invokes `/ctf-audit-memory`, or that the
   current message both identifies an authorized audit target and explicitly
   requests a security/vulnerability code audit. Ordinary code
   analysis/review, quality review, bug fixing, refactoring, and MCP/Skill/tool
   development or maintenance never qualify, even if they contain "code audit",
   "代码分析", "代码审查", "代码评审", or "代码审计". If the request is ambiguous,
   handle it as an ordinary review or ask whether a security audit is wanted;
   never enter the audit workflow on a guess. Otherwise stop using this Skill
   without calling MCP audit tools.
2. After the intent gate passes, ask the user and wait for an answer or
   confirmation before any MCP call or target-artifact access:

   ```text
   本次审计使用什么项目名称？请提供一个稳定名称；同一套代码在不同 AI 或会话中请复用完全相同的名称。
   ```

   Ask this even if the request, directory, repository, package, client, or
   challenge metadata contains a plausible name. Do not infer, translate,
   normalize, slugify, or append a client/model/directory suffix. Until the
   user explicitly confirms a name, do not call `search_tool`, `use_tool`, or
   any other audit MCP tool, and do not read target source/deployment/runtime
   artifacts. Use the confirmed string verbatim as `project` on every MCP
   call and in every project-scoped memory field/name. Different AI clients
   and sessions auditing the same code must use that exact project name.
3. Resolve the exact `project` from the confirmed user-provided
   name, requested mode, and any language label known from user-provided scope
   or package metadata. Use `auto` when unknown, a detected language, or
   `mixed` / a comma-separated language list for polyglot targets.
   Never assume Java from context alone.
   Use `fresh` for a clean-room/fairness test,
   `continue` for an explicit resume, and `auto` otherwise.
4. Call `search_tool` for the connected `ai-mem-ctf` tool named
   `audit_checkpoint`.
5. Call it through `use_tool` with
   `{"project":"<project>","stage":"start","mode":"<mode>","target_language":"<auto|detected|mixed>"}`. The fully-qualified name is
   normally `ai-mem-ctf__audit_checkpoint`; use the name returned by
   `search_tool` rather than guessing.
6. If this older MCP server has no checkpoint tool, discover and call
   `ai-mem-ctf` `list_memories` through `search_tool` → `use_tool`, passing the
   strict `project` filter.
7. After the start checkpoint, read
   [references/language-profiles.md](references/language-profiles.md), apply its
   generic profile, and use its routing table. Inventory every first-party language, runtime,
   framework, manifest, generated artifact, and independently deployed service.
   Read every matching named profile below completely; for mixed targets load
   all applicable profiles and cover each cross-language boundary separately.
8. For `mode=fresh-blocked`, stop before historical recall and request a
   project reset or new project id. For `mode=continue`, discover/call
   `read_memory`, `list_memories`, and
   `search_memory` through the same wrapper to load the required map, cover,
   latest summary, active capabilities, and vetoes. Also discover/call
   `find_chain_gaps` to inherit `next_gap_priorities` and provider details from
   the previous round. For `mode=fresh`, do not search for historical analysis.
9. Load [references/audit-tactics.md](references/audit-tactics.md) only for
   trail selection/reprioritization, gate testing, RCE chaining, or failed
   hypotheses. Load
   [references/deployment-reachability.md](references/deployment-reachability.md)
   only for proxies, deployment manifests, containers/registries,
   multi-service packages, or first-party binary/source recovery.
   For Java targets only, load
   [references/java-bytecode-index.md](references/java-bytecode-index.md) when
   JAR/WAR/Class artifacts, missing source, a very large bytecode set, or an
   existing call-graph SQLite database makes structured indexing useful. It is
   a discovery backend, not a vulnerability-confirmation shortcut.

Do not replace MCP calls with generic file access. Never inspect
`AI_MEM_DIR`, backups, graphs/dashboard HTML, Grok or other model session
history, cached audit logs, old reports, copied PoCs, or earlier-model analysis
as prior-audit evidence. MCP is authoritative. If MCP is unavailable, label
the round unsynchronized, keep a pending-save list, and continue on current
target evidence only.

## Named profile references

Load only the files selected by the routing index:

- [Java](references/language-profiles/java.md)
- [PHP](references/language-profiles/php.md)
- [C#](references/language-profiles/csharp.md)

Other languages continue with the generic profile and explicit missing-profile
coverage debt; do not substitute Java, PHP or C# instructions for them.

## Work with freedom inside the gates

Choose hypotheses, source-reading order, tools, exploit techniques, dynamic
tests, and pivots from the evidence. Work toward the user's stated objective;
when none is stated, RCE/server control is the default endgame. There is no
mandatory Phase 0–4 order. Gates constrain provenance and durable artifacts;
they do not prescribe the model's reasoning path or what to investigate next.

Persist decisive trails and coverage changes through the discovered
`save_memory` / revision-safe `update_memory` tools. The server auto-records
the producing client session into each memory's `session` field; never set or
overwrite it manually. Recompute chains
immediately only when an edge changes the current decision; otherwise batch
chain/graph refresh at a decisive checkpoint or before finish, using
`render_graph` with `{"project":"<project>","lang":"both"}`.
`find_chains` reports closed paths; `find_chain_gaps` reports
missing exact capabilities for the next round. These priorities guide the
questions to verify but do not prescribe Grok's hypothesis or pivot.
For every vulnerability, keep `evidence_status` separate from
`exploit_status`; candidate evidence cannot close a chain even when it already
lists `provides`.
## Mandatory finish choreography

Before stopping, persist the cumulative draft round summary. The server binds
the summary to the current evidence digest: any later map, cover, finding, or
status edit makes it stale, so refresh the summary after the last change and
before `audit_doctor`. Discover/call `audit_doctor` and resolve every ERROR.
Then discover/call `audit_checkpoint` through `search_tool` → `use_tool` with
`{"project":"<project>","stage":"finish"}`. Obey the finish result's claim
boundary:

- `READY`: a full-completion claim is allowed only if the cover evidence is
  also truthful.
- `PARTIAL`: stopping is allowed, but name remaining `todo`, `shallow`, and
  blocked work (blocked coverage rows also prevent READY); do not say the
  audit is complete or fully covered.

If the old server lacks this tool, manually apply the playbook's finish
gates (truthful coverage, refreshed summary, no known inconsistencies) and
state that the finish checkpoint was unavailable.

## Platform Web result contract

For the platform adapter, the final `submit_findings` payload is the Web-facing
contract. Submit `{"findings":[...],"auditSummary":{...}}` (or an empty findings
array with a PARTIAL summary when clean but coverage is incomplete). Each
finding must contain `title`, `type`, `severity`, `file`, `line`, `methodName`,
`description`, `recommendation`, `ruleCode`, `proofStatus`, `confidence`,
`evidence`, and `httpRequests`; use `0`, an empty string, or an empty array for
unknown values. `confidence` is in `[0,1]`. `httpRequests` is always an array;
real HTTP packets require a complete origin-form `raw` request (`/path` or `*`)
with `Host: target.invalid`; `verified` is omitted or false because the model
cannot claim runtime verification. No-HTTP findings use `[]` and explain the missing entry. Optional
structured fields are `rulePattern`, `degradationReason`, `scoreBreakdown`,
`chains`, and `entryReach`. The top-level `auditSummary` is required for a
COMPLETE claim and reports file/entry/branch/Sink/caller coverage plus unresolved
debt. The platform appends receipt-backed `passLedger` and `semanticCoverage`
data; the latter correlates every finding/evidence file and line with an actual
`read` range, so a grep hit cannot be presented as source proof. An open
correlation keeps the result `PARTIAL`. The platform generates IDs, engine
metadata, timestamps, and workflow status.
When a provider cannot execute tools, the compatibility path emits deterministic
`ONE_SHOT` source shards and adds `auditSummary.shardProgress` version 2
(`nextOffset`, `totalCandidates`, `hasMore`, `inventoryFingerprint`). The cursor
is persisted with the artifact hash, inventory fingerprint and the excerpt that
was sent; a retry of the same `analysisRunId` resumes from `nextOffset`. A
changed artifact invalidates the cursor and its findings. All-shards-processed
remains `PARTIAL` until cross-shard callers and sinks are reconciled by a
tool-capable agent.

Required-field note: evidence must contain text or at least one structured step; other unknown values use 0, an empty string, or an empty array.

The repository-level machine-readable contract is
contracts/ai-audit-v1/schema/skill-submit-findings-request.schema.json.
Required text fields must not be null, unknown line numbers use 0, unknown
method names use an empty string, and file is a relative /target path without .. .
