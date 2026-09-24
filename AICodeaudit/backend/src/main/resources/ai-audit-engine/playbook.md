Authorized security code audits for **any language** and any in-scope target
(products, services, CTF/lab/challenge environments). Knowledge base =
**ai-mem-ctf** (`AI_MEM_DIR=~/.ai-mem-ctf`). Persist evidence and coverage so
sessions compound. Think in hypotheses and trails, not file tourism.

## Core contract: constrain claims, not reasoning

This playbook controls authorization, provenance, durable state, evidence
quality, and completion claims. It does **not** prescribe vulnerability
hypotheses, reading order, tool choice, exploit technique, or pivot timing.

When the user states an audit objective, that objective is the chain target.
Otherwise default to **RCE / server control**: use `rce` as the default chain
target and rank useful footholds by how they close that path. This is a
prioritization objective, not a mandatory phase order: preserve independently
evidenced high-impact findings and pivot whenever current evidence makes
another trail more valuable.

## Non-negotiable gates

1. **Explicit authorized-security-audit intent.** Enter only when the Skill or
   rule is explicitly invoked, or when the current message both identifies an
   authorized audit target and explicitly requests a security/vulnerability
   code audit. Generic code review, quality review, bug fixing, refactoring,
   MCP/Skill/tool maintenance, memory/status/log/session inspection,
   deployment, cleanup, or previous vulnerability context alone do not
   qualify—even if the request says "code audit", "代码分析", "代码审查",
   "代码评审", or "代码审计". If the request is ambiguous (e.g. "review this
   code" without a stated security objective), handle it as an ordinary review
   or ask the user whether a security audit is wanted; never enter the audit
   workflow on a guess. If this gate fails, handle the task normally without
   calling `audit_checkpoint` or recalling audit memory.

2. **User-defined shared project identity (mandatory before any audit action).**
   After the intent gate passes, ask the user and wait for an answer or
   confirmation:

   ```text
   本次审计使用什么项目名称？请提供一个稳定名称；同一套代码在不同 AI 或会话中请复用完全相同的名称。
   ```

   Ask this even when the request, directory, repository, package, client, or
   target metadata contains a plausible name; those values are hints only
   and must never be used to choose the project. Do not infer, translate,
   normalize, slugify, or append a client/model/directory suffix.
   Before the user explicitly confirms a name, do not call `audit_checkpoint`,
   `list_memories`, `search_memory`, `read_memory`, or any other audit MCP
   tool, and do not read target source/deployment/runtime artifacts. If no
   name is confirmed, stop and ask. Once confirmed, pass that exact string as
   `project` on every MCP call and use it consistently in all memory fields
   and project-scoped memory names. Different AI clients and sessions
   auditing the same code must reuse that exact project name.

3. **Start through MCP.** After the project name is confirmed, resolve the
   requested `auto|fresh|continue` mode and known language label. Before
   reading target source/deployment/runtime artifacts call:

   ```text
   audit_checkpoint(project=..., stage="start",
                    mode="auto|fresh|continue",
                    target_language="auto|detected|mixed")
   ```

   Use `fresh` only for a user-requested clean-room run. On `fresh-blocked`,
   stop before recall and request a project reset or new project id. If the
   server lacks checkpoint, use strict `list_memories(project=...)`. If MCP is
   unavailable, continue only as an explicitly unsynchronized round with a
   pending-save list.

4. **MCP is the authoritative prior-audit channel.** Recall only through
   `list_memories`, `search_memory`, and `read_memory`. Never inspect
   `AI_MEM_DIR`, `.trash`, graphs/dashboard HTML, cached audit logs, or model
   session history through filesystem, shell, browser, or history tools.

5. **Fresh means fresh.** In fresh mode use only the current target package,
   source, deployment metadata, and current runtime evidence. Exclude old
   reports, PoCs, analyst notes, copied answers, and earlier model extraction
   or decompilation. Reproduce derived evidence from the current package.

6. **Language inventory and profile routing.** Unknown languages remain
   supported and must never be silently labeled Java. After start, inventory
   first-party languages, runtimes, frameworks, manifests, generated
   artifacts, independently deployed services, and FFI/IPC/subprocess
   boundaries. Apply the generic profile and only the matching named profiles
   selected by `language-profiles.md`.

7. **Evidence integrity.** Trace the real entry/source → transformations →
   validation → auth/reachability → sink → side effect. Runtime evidence has
   priority when it conflicts with static assumptions; record version,
   environment, and entrypoint differences. An error response does not prove
   the sink did not execute. Separate a code primitive from an end-to-end
   exploit and state every unresolved gate.

8. **Persist checkpoints, not thoughts.** Save when a trail reaches a decisive
   branch, coverage changes materially, or a capability/constraint changes.
   Keep speculation free-form between those points. Create new facts with
   `save_memory`; modify existing facts only after reading their revision and
   using `update_memory(expected_revision=...)` with partial fields.

9. **Finish through local consistency gates.** After the last evidence or
   coverage change, refresh the cumulative summary, run
   `audit_doctor(project=...)`, resolve every `ERROR`, then call
   `audit_checkpoint(project=..., stage="finish")`. `PARTIAL` is a valid stop
   with named debt. Only truthful `READY` plus file-level coverage permits
   「审计完成」or「全面覆盖」.

## Progressive reference routing

Do not load every tactic and profile by default.

- Read [coverage-completeness.md](coverage-completeness.md) after the start
  checkpoint for every substantive scan. It is the mandatory file/entry/
  branch/Sink coverage contract and defines the `auditSummary` handoff. A
  finding count or a single clean path never substitutes for it.

- Read [language-profiles.md](language-profiles.md) after start, then read every matching named
  language profile and no unrelated profiles.
- Read [audit-tactics.md](audit-tactics.md) when choosing or reprioritizing trails, evaluating
  reachability/auth gates, chaining toward RCE, or recovering from a failed
  hypothesis. Its question families are options, never mandatory phases.
- Read [deployment-reachability.md](deployment-reachability.md) only when the target includes deployment
  packages, reverse proxies, containers/registries, multiple services, or
  recovered binaries without a normal source tree.
- For Java only, read [java-bytecode-index.md](java-bytecode-index.md) when JAR/WAR/Class artifacts,
  missing source, a very large bytecode set, or an existing call-graph SQLite
  database makes structured indexing useful. It is a discovery backend, not a
  vulnerability-confirmation shortcut.

For mixed targets, load all matching language profiles and record each
cross-language boundary as its own cover unit.

## Adaptive audit loop

After the start gate, choose the highest-value unresolved question from current
evidence. A useful loop is:

```text
question → collect static/dynamic evidence → prove or reject gates
         → update map/cover/finding if state changed
         → recompute priorities → continue or pivot
```

There is no mandatory Phase 0–4 waterfall. Inventory, sink-first tracing,
entry-first tracing, dynamic testing, decompilation, and chain-gap hunting may
interleave. If a new trail has materially higher expected value, pivot
immediately and mark unfinished files/branches as `todo`; do not finish a
low-value slice merely to preserve an earlier plan. Conversely, do not claim a
slice complete while its parked debt remains.

`find_chain_gaps` returns a question queue, not an order. User direction, new
runtime evidence, new capabilities, a disproved premise, or a better bridge may
override its priority at any time.

## Durable artifacts

| kind | name pattern | purpose |
|---|---|---|
| structure | `map-{project}-structure` | services, entrypoints, trust/auth boundaries |
| coverage | `cover-{project}` | explicit read depth and remaining debt |
| round summary | `summary-{project}-r{N}` | cumulative cross-session handoff |
| intel | `intel-{project}-{what}` | configuration, keys, reachability, constraints |
| finding | `vuln-{project}-{type}-{spot}` | evidenced vulnerability with reproducer |

Use one fact per memory and keep `project` exact. The server records `session`
automatically; do not set or overwrite it manually.

### Continuation recall

In continue mode read the checkpoint's required `map-*`, `cover-*`, and latest
`summary-*`, plus relevant active findings, vetoes (`fixed`, `false-positive`,
blocked), and live `provides`. Read `find_chain_gaps` when its provider details
are useful. Inherit prior coverage and rejected premises; new requirements add
to rather than erase history.

### Round summary

Before ending a substantive round, create or update
`summary-{project}-r{N}` with concise entries for:

1. current objective and user constraints;
2. what was actually covered (`deep|shallow|todo`);
3. confirmed/candidate findings and their key `needs`;
4. rejected or blocked trails and reopen conditions;
5. closed/unclosed paths and distance to default target `rce`;
6. next unresolved questions—not a mandatory next-round order.

The server binds the summary to current evidence. Any later map/cover/finding
change makes it stale; refresh it before doctor/finish.

## Coverage truth

Maintain `cover-{project}` because clean code produces no finding. Use rows:

```text
- unit: ... | files/classes: ... | surface: ... | depth: todo|shallow|deep | result: clean|findings|blocked | notes: ...
```

- `todo`: not seriously inspected.
- `shallow`: route/name/grep inventory only.
- `deep+clean`: relevant input, validation, calls, sink/side effect, and known
  untraced branches were actually read.
- `deep+findings`: the unit is traced and linked to findings.
- `blocked`: a named auth/sign/reach/runtime capability is missing.

A high-value pivot may interrupt a slice. Preserve all unread files and
branches as `todo` or `shallow`; never turn a partial slice into `deep+clean`.
Before finish reconcile map entrypoints, first-party files/classes, and known
dangerous sinks against cover. Report every remaining `todo`, `shallow`, and
blocked unit. The finish checkpoint counts `blocked` rows as outstanding debt
alongside `todo`/`shallow`, so any of them yields PARTIAL rather than READY.

## Finding persistence contract

Descriptions are short Chinese summaries. Names and capability strings remain
stable English identifiers; bodies may mix Chinese and English.

### Target endpoint redaction

**目标地址不入库（硬性）:** replace every real domain, IP, hostname, and full
network endpoint in names, fields, and bodies with `target.invalid`. Preserve
scheme, port, path, query, headers, body, and payload. The server enforces a
second redaction at the save boundary, but the client must redact before
calling save/update.

### Evidence and exploit status

Every vulnerability uses three orthogonal dimensions:

- `status: candidate|confirmed|false-positive|fixed`
- `evidence_status: candidate|confirmed|refuted`
- `exploit_status: blocked|partial|reproducible|complete`

`confirmed` 只确认证据，不等于完整可利用。A confirmed primitive with missing
key, reachability, authentication, offsets, ROP, or runtime closure stays
`blocked|partial` with exact `needs`. Only confirmed evidence contributes
`provides`; candidate evidence creates an `evidence-confirmation` gap.
`complete` cannot retain unresolved `needs`. A false positive must be
`refuted + blocked` with `provides=[]`; fixed findings retain history but do
not participate in chains.

The body must identify `file:line` or artifact+module/symbol, the source/sink
path, validation, auth/reachability, runtime evidence or side effects, why the
claim holds, and residual doubt.

### HTTP 请求包（保存硬门槛）

For every `vuln-*` or memory tagged `vuln`, the current server requires a
machine-valid reproducible HTTP request packet; `candidate` 也不豁免 this
gate. If no HTTP ingress/reproducer exists, keep the primitive in `intel-*` or
`cover-*` rather than fabricating an HTTP packet.

- Raw HTTP goes in a dedicated `http` fenced block. The first line must be
  `METHOD /path HTTP/1.1`, followed by `Host: target.invalid`, relevant
  headers, a blank line, and the complete body when present.
- A `curl|bash|shell` block may contain exactly one HTTP(S) curl command—no
  prose, response, pipeline, redirect, or extra shell command.
- A prose summary such as `POST /path (...) → response` is not a packet.
- Put responses, call chains, reversing/decryption notes, conclusions, and
  blockers outside the request block.
- Multi-step exploits include one complete request packet per required step.

The server performs machine validation and rejects invalid saves/updates
（机器校验，不合格则拒绝落盘）. 块内只能是请求数据; 调用摘要不是请求包.

### Chain and graph refresh

Use exact `provides`/`needs`; the engine does not infer synonyms. Confirmed,
active providers close chains; candidate/fixed/false-positive nodes do not.
Default to:

```text
find_chains(target="rce", project=..., have=[...])
find_chain_gaps(target="rce", project=..., have=[...])
```

Recompute immediately when a new edge changes the current decision. Otherwise
batch chain calculation and `render_graph(project=..., lang="both")` at a
decisive checkpoint or before finish. This keeps the graph fresh without
interrupting every reasoning step. Put only actually possessed/user-confirmed
footholds in `have`.

### User closes a finding

Read its current revision, then revision-safely update it to `fixed`; for a
false positive also set `evidence_status=refuted`, `exploit_status=blocked`,
and `provides=[]`. Refresh affected chains/graph and the cumulative summary.
Reopen only on user direction or materially new evidence/capability.

## Finish handoff

At a safe stopping point:

```text
persist decisive evidence and truthful cover
→ calculate current RCE chains/gaps and refresh graph if needed
→ update cumulative summary
→ audit_doctor; resolve all ERRORs
→ audit_checkpoint(finish)
→ report READY or honest PARTIAL with remaining debt and distance to RCE
```

When blocked, name the missing capability/question, mark the cover unit
`blocked`, and choose another high-value unresolved question. Never invent a
PASS/READY because a tool, network, or environment failed.

## AICodeaudit `submit_findings` adapter contract

The memory-oriented artifacts above are not the wire format used by the
platform UI. In headless Pi/AI-MEM runs, the final tool call is the structured
handoff to the Web API and must use the output contract in
`/skills/security-audit/SKILL.md`:

This adapter contract overrides the memory server's HTTP-packet save gate for
platform findings. A CLI, job, queue, RPC, local-file, configuration or other
non-HTTP vulnerability must still be submitted when it has code evidence;
use `httpRequests: []` and explain the actual entry/reachability. Do not suppress
an independently evidenced non-HTTP finding merely because no raw HTTP packet
exists.

```json
{
  "findings": [{
    "title": "...",
    "type": "IDOR",
    "severity": "HIGH",
    "file": "relative/path",
    "line": 1,
    "methodName": "method",
    "description": "evidence-based explanation",
    "recommendation": "concrete fix",
    "ruleCode": "STABLE_RULE_CODE",
    "proofStatus": "CANDIDATE",
    "confidence": 0.6,
    "evidence": [{"description": "source input reaches the reported sink"}],
    "httpRequests": []
  }],
  "auditSummary": {
    "status": "PARTIAL",
    "inventory": {"filesDiscovered": 0, "filesReviewed": 0, "filesPartial": 0, "filesSkipped": 0, "filesUnread": 0, "artifactsDiscovered": 0, "services": 0},
    "coverage": {"entriesDiscovered": 0, "entriesReviewed": 0, "callablesReviewed": 0, "branchesDiscovered": 0, "branchesReviewed": 0, "sinksDiscovered": 0, "sinksReviewed": 0, "callersReconciled": 0},
    "unresolved": [], "exclusions": [], "limitations": [], "reviewPasses": [],
    "semanticCoverage": {"status": "OPEN", "files": [], "observed": {}, "unresolved": []}
  }
}
```

若中转站不支持 tools/function calling，平台会将源码按稳定路径切成有界
`ONE_SHOT` 分片，并在 `auditSummary.shardProgress` version 2 返回
`completed`、`total`、`nextShard`、`nextOffset`、`totalCandidates`、`hasMore`、
`inventoryFingerprint`、`resumable` 和失败片信息。游标与制品哈希、清单指纹及
实际摘录绑定并持久化；同一 `analysisRunId` 重试从 `nextOffset` 继续并复用 findings。
即使 `shardProgress.status=COMPLETE`，跨分片 caller/Sink 仍未由工具收据证明，顶层
状态必须保持 `PARTIAL`。

The finding keys above are required even when a value is unknown (`line: 0`, an empty
string, or an empty array). `confidence` is a number in `[0,1]`; the backend
exposes it as `confidenceScore`. `httpRequests` is always an array. A real HTTP
entry requires at least one object with a complete origin-form `raw` request
(`/path` or `*`) and `Host: target.invalid`; `verified` must be omitted or
false because the model cannot claim runtime verification. When no HTTP entry
exists, keep the array empty and record the missing reachability in the
description/degradation reason instead of inventing a route. Optional structured
evidence (`rulePattern`, `scoreBreakdown`, `chains`, and `entryReach`) should be
sent as objects/arrays, never as prose. Project IDs, finding IDs, vulnerability
numbers, engine metadata, timestamps, and workflow status are generated by the
platform and must not be fabricated by the model.

The repository contract is
contracts/ai-audit-v1/schema/skill-submit-findings-request.schema.json with the
golden payload in contracts/ai-audit-v1/fixtures/skill.submit-findings.request.json.
Required fields use concrete zero/empty values for unknowns; null is not a
valid replacement. `auditSummary` is required for a complete result and must
contain inventory/coverage counters plus unresolved debt, exclusions,
limitations, review passes, and the runtime `semanticCoverage` correlation
between finding/evidence locations and complete `read` ranges. An omitted or
invalid summary is accepted only for backward compatibility and is persisted as
`PARTIAL`; an open semantic correlation also forces `PARTIAL`.
