# Optional audit tactics — evidence chooses the order

Use this reference when selecting trails, chaining toward RCE, evaluating
gates, or recovering from a failed hypothesis. These are heuristics, not a
waterfall. Skip irrelevant families, reorder freely, and pivot on new evidence.

## Contents

- Default endgame and value ranking
- Choosing inventory, entry-first, or sink-first
- Reachability and internal bridges
- Question families, not phases
- Trail transformations and stop-loss
- Stable capability vocabulary

## Default endgame and value ranking

The default target remains **RCE / server control**: command or code execution,
webshell/writable executable path, scheduled-job execution, rule/template
engine execution, deserialization-to-execution, or equivalent server authority.

Prefer evidence-backed footholds that shorten the path to RCE. File read/write,
SQLi, SSRF, auth bypass, ATO, business-logic abuse, data disclosure, or
persistence may be valuable nodes or independent findings. Do not suppress a
well-supported high-impact issue merely because its RCE bridge is not yet
known; record it honestly and keep RCE as the default chaining target.

Deprioritize cosmetic browser-policy issues such as CORS/CSP unless the
challenge makes them relevant. Avoid mass-reversing third-party dependencies
without a concrete trail.

## Choose the method from evidence

Use any mixture of these methods:

- **Inventory:** enumerate services, entrypoints, auth boundaries, secrets,
  dangerous owners, and first-party files quickly enough to create truthful
  map/cover debt.
- **Sink-first:** start from a dangerous file/command/SQL/deserialization/
  template/network operation, climb callers to a real external entry, then
  push attacker control down the same path.
- **Entry-first:** start from a public HTTP/RPC/WS/job/MQ/CLI entry and follow
  transformations, authorization, and side effects end to end.
- **Dynamic-first:** use runtime side effects, errors, delays, logs, and state
  changes to select the static path worth tracing.
- **Gap-first:** choose a missing capability from `find_chain_gaps` and search
  for any provider; the returned ordering is advisory.

When uncertain, inventory only enough to compare expected value, then take the
best trail. Do not force completion of a low-value slice after a stronger trail
appears; preserve the interrupted work as cover debt.

## Reachability is part of the claim

A dangerous primitive becomes a usable finding only after its real trigger and
gates are described. Distinguish HTTP from RPC, WebSocket, MQ, scheduled jobs,
CLI, native protocols, and internal-only calls; do not force every source into
an HTTP mental model.

For each trail ask:

- Which component and deployed instance owns the sink?
- Which external or server-side actor invokes it?
- What authN, authZ, signing, role, object, path, or network gate applies?
- Which representation reaches each layer after decoding/normalization?
- What side effect proves execution when the response fails?

## Internal assets and bridge realism

Treat DB/Redis/MQ/ES/internal admin services as unreachable by default unless
deployment evidence proves direct reach or another target component acts as a
bridge. Credentials are not reachability.

Useful bridges include SSRF, a server-side SQL/reporting API, same-host
execution, file inclusion, plugin/job execution, a proxy endpoint, or a user-
confirmed network foothold. When a direct path fails, ask “which server-side
surface can perform this operation for me?” and record the actual capability
that bridge provides.

Do not equate:

- `db-creds` with `db-reach`, `db-read`, or `db-write`;
- `redis-creds` with `redis-reach`;
- `server-side-sql` with direct database reach.

Without a bridge, retain confirmed code evidence as blocked with a precise
`needs`; do not promote it to a current pre-auth exploit.

## Question families, not phases

Choose whichever family has the best evidence/value now.

### Public footholds

- registration, reset, invite, OTP, magic link, account binding;
- SSO/OAuth/CAS callbacks and token exchanges;
- public download/preview/object lookup;
- debug/actuator/admin documentation/heap or config exposure;
- accidentally public RPC, WS, jobs, or signed APIs;
- direct command/template/deserialization/file-write primitives.

### Server-control sinks

- upload or archive extraction to executable/writable paths;
- command/script/process execution;
- SSTI, expression, rule, workflow, or plugin execution;
- unsafe deserialization and native/FFI memory corruption;
- SQL/file primitives only with real reach and platform capability;
- scheduled tasks, import/export hooks, or admin extensibility.

### Gate providers

- auth/filter/path mismatch, duplicate routes, annotation gaps;
- JWT/key/signature confusion, replay, unsigned fields, failure-open verify;
- IDOR or business logic yielding auth/admin/object capability;
- reset/binding/OAuth ATO, default/backdoor credentials;
- keys or secrets recovered from current target evidence;
- SSRF or server-side proxying that unlocks internal services.

Finding a post-auth RCE may justify immediately hunting its auth/admin provider;
finding an auth bypass may justify immediately scanning for the highest-impact
post-auth sink. Neither direction is mandatory.

## Trail transformations

Consider only transformations supported by the actual stack, including:

- URL decode count, path normalization, semicolon/matrix content, slash and
  backslash treatment, proxy/application path disagreement;
- Base64/JSON/XML/YAML wrappers and charset/order differences;
- multipart filenames, archive paths, extension/MIME confusion;
- duplicate parameters/headers, alternate verbs, content-type dispatch;
- client-controlled “verification succeeded” flags or partially signed data;
- native extension/FFI dispatch and wrapper-to-native parameter changes.

Payload construction follows proven layer transitions. Do not pile on encoding
without identifying the decoder that consumes it.

## Hypothesis stop-loss

After repeated failure on one direction, recheck the premise rather than
micro-tuning the same payload: target version, entrypoint, extension/module
loading, proxy mapping, request format, path arithmetic, runtime user, key,
architecture, or deploy topology. Park or reject the trail when evidence no
longer supports its expected value.

Reopen a rejected/blocked trail only when a new capability, route, runtime
fact, user direction, or bridge changes its premises.

## Stable capability vocabulary

Reuse exact strings when they match the proven meaning:

`auth`, `admin`, `auth-bypass`, `account-takeover`, `sign-bypass`,
`jwt-key`, `app-secret`, `db-creds`, `db-reach`, `db-read`, `db-write`,
`server-side-sql`, `keypair-theft`, `redis-reach`, `file-read`, `file-write`,
`ssrf`, `ssrf-internal`, `http-reach`, `valid-refid`, `object-key`, `rce`,
`info-leak`.

Add a more precise capability when the vocabulary does not fit; do not distort
evidence to reuse a familiar label. The engine matches exact strings and does
not infer equivalence.
